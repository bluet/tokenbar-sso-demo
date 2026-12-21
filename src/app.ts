// "Sign in with Tokenbar" (GA v0.5.0): exchange a one-time token (OTK) for a session using Tokenbar's public POST /verify.
import { Hono, type Context, type Next } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { parseAudience, parseOrigin, type Config } from "./config.ts";

const COOKIE = "cs_session";
const LOGIN_LIMIT = 30; // attempts per client IP per minute
const MAX_TRACKED_IPS = 10_000;
const JSON_TYPE = "application/json";
const FORM_TYPE = "application/x-www-form-urlencoded";
const SSO_DISCOVERY_PATH = "/.well-known/tokenbar-sso.json";
const OPENAPI_SPEC = "https://tokenbar.me/openapi.json";
const REFERENCE = "https://tokenbar.me/llms/identity.md";
const SSO_GUIDE = "https://tokenbar.me/sso";
const CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'";
const HARDENING = { "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "same-origin" };
const ROBOTS = "User-agent: *\nAllow: /\nAllow: /llms.txt\nDisallow: /me\nDisallow: /login\nDisallow: /logout\n";

/** Strict GA v0.5.0 scope requirements sent to POST /verify: identity is required; extra display scopes are optional. */
export const VERIFY_SCOPES = {
  identity: "required",
  capabilities: "optional",
  represents: "optional",
  activity: "optional",
} as const;

/** Every error status: its problem+json title and its meaning (rendered into the agent guide). */
const ERRORS: Record<number, [title: string, meaning: string]> = {
  400: ["Bad Request", "`tokenbar_otk` missing, or a malformed body"],
  401: ["Unauthorized", "invalid, expired, or mismatched token (valid unconsumed OTK mismatch burns the OTK and Tokenbar returns HTTP 200 bare `{active: false}`; no reason is echoed), or no valid session"],
  403: ["Forbidden", "the verified response did not disclose a valid required `identity` scope (`permanent_address` and `created_epoch`), or a browser post came from another origin"],
  413: ["Content Too Large", "body over 8 KiB"],
  415: ["Unsupported Media Type", "`POST /login` takes only `application/json` or `application/x-www-form-urlencoded`"],
  429: ["Too Many Requests", `more than ${LOGIN_LIMIT} login attempts per minute from one IP; wait \`Retry-After\` seconds`],
  502: ["Bad Gateway", "Tokenbar unreachable, timed out, answered non-200 (including `400` bad verification request or `5xx`), or returned malformed JSON; retry later"],
};
const ENDPOINTS: [route: string, does: string][] = [
  ["POST /login", "`{\"tokenbar_otk\": \"tbo_...\"}` as JSON (or the HTML form) -> 200 `{session, account_key, address, permanent_address, alias, account_type, created_epoch, login_count, first_seen_epoch, expires_epoch, capabilities, represents, activity}`"],
  ["GET /me", "the signed-in account -> 200 `{account_key, address, permanent_address, alias, account_type, name, created_epoch, login_count, first_seen_epoch, capabilities, represents, activity, verified_epoch, expires_epoch}`"],
  ["POST /logout", "ends the session -> 204 (a cookie logout must come from this site; Bearer needs no Origin)"],
  ["GET /llms.txt", "this guide (`GET /` serves it too, or JSON or HTML by `Accept`)"],
];
const ENTITIES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** Lightweight SSO discovery document served at `GET /.well-known/tokenbar-sso.json` (GA v0.5.0). */
export interface SsoDiscovery {
  api_version: string | null;
  issuer_origin: string;
  identity_domain: string | null;
  verify_endpoint: string;
  jwks_uri: string | null;
  changelog_url: string | null;
  supported_scopes: string[];
}

/**
 * Canonical composite account identity key: `(permanent_address, created_epoch)`.
 * Because `created_epoch` is a non-negative integer (digits only, no `:`), `${permanentAddress}:${createdEpoch}`
 * is collision-free for every permanent address and never depends on mutable display aliases.
 */
export function accountKey(permanentAddress: string, createdEpoch: number): string {
  return `${permanentAddress}:${createdEpoch}`;
}

/** Service-side account record keyed strictly on composite `(permanent_address, created_epoch)`. */
export interface AccountRecord {
  account_key: string;
  permanent_address: string;
  created_epoch: number;
  address: string;
  alias: string | null;
  account_type: string | null;
  name: string | null;
  first_seen_epoch: number;
  last_seen_epoch: number;
  login_count: number;
}

/** What the service remembers about a signed-in account. Every identity/profile field comes from Tokenbar's /verify answer. */
export interface Session {
  account_key: string;
  address: string;
  permanent_address: string;
  alias: string | null;
  account_type: string | null;
  name: string | null;
  created_epoch: number;
  login_count: number;
  first_seen_epoch: number;
  capabilities: unknown;
  represents: string[] | null;
  activity: { last_active_epoch: number | null } | null;
  verified_epoch: number;
  expires_epoch: number;
}

interface Verdict {
  active?: unknown;
  partial?: unknown;
  error?: unknown;
  scope?: Record<string, unknown>;
}
type VerifyResult =
  | { kind: "ok"; verdict: Verdict }
  | { kind: "bad_request"; status: 400 }
  | { kind: "upstream_error"; status?: number };
type BunEnv = { requestIP?: (req: Request) => { address: string } | null } | undefined;

const enc = new TextEncoder();
const esc = (v: unknown) => String(v ?? "").replace(/[&<>"']/g, (ch) => ENTITIES[ch] ?? ch);
/** Escapes HTML and converts Markdown inline `code` spans to <code>...</code> safely. */
const inlineCodeHtml = (text: string) => esc(text).replace(/`([^`]+)`/g, "<code>$1</code>");
const str = (v: unknown) => (typeof v === "string" && v.length > 0 ? v : null);
const epochSec = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);
const isPlainObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const isScopeError = (v: unknown) => isPlainObject(v) && "error" in v;
const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function unb64url(s: string): Uint8Array<ArrayBuffer> {
  try { return Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0)); } catch { return new Uint8Array(); }
}
/** Drops the oldest entries (Map keeps insertion order) until there is room for one more. */
const capTo = (map: Map<string, unknown>, max: number) => { for (const key of map.keys()) { if (map.size < max) break; map.delete(key); } };
const problem = (status: number, type: string, detail: string, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify({ type, title: ERRORS[status]?.[0], status, detail }), { status, headers: { "content-type": "application/problem+json", ...headers } });
const mediaType = (c: Context) => (c.req.header("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
const bearer = (c: Context) => c.req.header("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1];
const host = (c: Context) => new URL(c.req.url).host;
const isLocal = (c: Context) => ["localhost", "127.0.0.1", "[::1]"].includes(new URL(c.req.url).hostname);
const markdown = (c: Context, text: string) => c.body(text, 200, { "content-type": "text/markdown; charset=utf-8" });

function parseRepresents(raw: unknown): string[] | null {
  if (isScopeError(raw)) return null;
  if (Array.isArray(raw)) return raw.filter((v): v is string => typeof v === "string" && v.length > 0);
  if (isPlainObject(raw) && Array.isArray(raw.represents)) {
    return raw.represents.filter((v): v is string => typeof v === "string" && v.length > 0);
  }
  return null;
}

function parseActivity(raw: unknown): { last_active_epoch: number | null } | null {
  if (!isPlainObject(raw) || isScopeError(raw)) return null;
  if (!("last_active_epoch" in raw)) return null;
  return { last_active_epoch: epochSec(raw.last_active_epoch) };
}

/**
 * Fetches `GET <tokenbarOrigin>/.well-known/tokenbar-sso.json` (GA v0.5.0 lightweight SSO discovery).
 * Fails closed on invalid origins, redirects, non-200 responses, or cross-origin/credentialed `verify_endpoint`,
 * returning null so callers can fall back cleanly to `${tokenbarOrigin}/verify`.
 */
export async function discoverSso(tokenbarOrigin: string, timeoutMs = 5_000): Promise<SsoDiscovery | null> {
  let expectedOrigin: string;
  try {
    expectedOrigin = parseOrigin(tokenbarOrigin);
  } catch {
    return null;
  }
  try {
    const res = await fetch(`${expectedOrigin}${SSO_DISCOVERY_PATH}`, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(timeoutMs),
      headers: { accept: JSON_TYPE },
    });
    if (res.status !== 200) return null;
    const raw = (await res.json()) as unknown;
    if (!isPlainObject(raw)) return null;
    const verifyRaw = str(raw.verify_endpoint);
    if (!verifyRaw || !URL.canParse(verifyRaw)) return null;
    const verifyUrl = new URL(verifyRaw);
    if (verifyUrl.origin !== expectedOrigin) return null; // fail closed: never let discovery redirect /verify off-origin
    if (verifyUrl.username || verifyUrl.password || verifyUrl.search || verifyUrl.hash) return null;
    const scopes = Array.isArray(raw.supported_scopes)
      ? raw.supported_scopes.filter((s): s is string => typeof s === "string" && s.length > 0)
      : [];
    return {
      api_version: str(raw.api_version),
      issuer_origin: str(raw.issuer_origin) ?? expectedOrigin,
      identity_domain: str(raw.identity_domain),
      verify_endpoint: verifyUrl.toString(),
      jwks_uri: str(raw.jwks_uri),
      changelog_url: str(raw.changelog_url),
      supported_scopes: scopes,
    };
  } catch {
    return null;
  }
}

/** Builds the app with its own in-memory state, so every instance (and every test) starts clean. */
export function createApp(cfg: Config) {
  const tokenbarOrigin = parseOrigin(cfg.tokenbarOrigin);
  const audience = parseAudience(cfg.audience);
  const key = crypto.subtle.importKey("raw", cfg.secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  // Service accounts keyed strictly by composite (permanent_address, created_epoch) so alias changes never split or hijack accounts.
  const accounts = new Map<string, AccountRecord>();
  // Same TTL for every entry, so insertion order is expiry order: sweeping only ever pops from the front.
  const sessions = new Map<string, { accountKey: string; session: Session; expires: number }>();
  const windows = new Map<string, { count: number; reset: number }>();
  const sweep = (now = Date.now()) => {
    for (const [id, s] of sessions) { if (s.expires > now) break; sessions.delete(id); }
    for (const [ip, w] of windows) { if (w.reset > now) break; windows.delete(ip); }
  };

  // Behind one trusted proxy (Caddy) the rightmost X-Forwarded-For entry is the address that proxy saw. Otherwise the TCP
  // peer: Bun.serve hands Hono its Server as c.env, with requestIP on the prototype (an own-property check would miss it).
  const clientIp = (c: Context) => {
    const forwarded = cfg.trustProxy ? c.req.header("x-forwarded-for")?.split(",").pop()?.trim() : undefined;
    const env = c.env as BunEnv;
    return forwarded || (typeof env?.requestIP === "function" && env.requestIP(c.req.raw)?.address) || "unknown"; // fail closed: one shared bucket
  };
  /** Login rate limit per client IP. Runs before the body is read, while c.req.raw is still the request Bun received. */
  async function limitLogins(c: Context, next: Next) {
    const now = Date.now(), ip = clientIp(c);
    sweep(now);
    const w = windows.get(ip);
    if (!w) { capTo(windows, MAX_TRACKED_IPS); windows.set(ip, { count: 1, reset: now + 60_000 }); }
    else if (w.count < LOGIN_LIMIT) w.count++;
    else return problem(429, "rate_limited", "too many login attempts; retry later", { "retry-after": String(Math.ceil((w.reset - now) / 1000)) });
    await next();
  }

  /** The origin browsers and agents use to reach us: explicit PUBLIC_ORIGIN wins, else loopback http, else https://<Host>. */
  const selfOrigin = (c: Context) => cfg.publicOrigin ?? (isLocal(c) ? `http://${host(c)}` : `https://${host(c)}`);
  const isSecure = (c: Context) => selfOrigin(c).startsWith("https://");
  /** Sent from one of our own pages (scheme + host)? Accepts same-origin Origin or Sec-Fetch-Site. */
  const sameOrigin = (c: Context) => c.req.header("sec-fetch-site") === "same-origin" || c.req.header("origin") === selfOrigin(c);

  // The session token is `<random id>.<HMAC(id)>`, sent as the cookie or as `Authorization: Bearer`.
  const sign = async (id: string) => `${id}.${b64url(new Uint8Array(await crypto.subtle.sign("HMAC", await key, enc.encode(id))))}`;
  async function sessionId(c: Context): Promise<string | null> {
    const token = bearer(c) ?? getCookie(c, COOKIE) ?? "";
    const [id, sig, extra] = token.split(".");
    if (!id || !sig || extra !== undefined) return null;
    if (!(await crypto.subtle.verify("HMAC", await key, unb64url(sig), enc.encode(id)))) return null; // constant time
    sweep();
    return sessions.has(id) ? id : null;
  }

  /**
   * Calls Tokenbar `POST /verify` with strict HTTP 200 checking.
   * Distinguishes `400` bad request (zero OTK burn) vs other non-200 / network failures vs `200` JSON verdicts.
   */
  async function verify(otk: string, address?: string): Promise<VerifyResult> {
    const payload: Record<string, unknown> = {
      otk,
      scopes: VERIFY_SCOPES,
      audience,
      require_audience: true,
      include_custom: false,
      ...(address !== undefined ? { address } : {}),
    };
    let res: Response;
    try {
      res = await fetch(`${tokenbarOrigin}/verify`, {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(cfg.verifyTimeoutMs),
        headers: { "content-type": JSON_TYPE, accept: JSON_TYPE },
        body: JSON.stringify(payload),
      });
    } catch {
      return { kind: "upstream_error" };
    }
    if (res.status === 400) return { kind: "bad_request", status: 400 };
    if (res.status !== 200) return { kind: "upstream_error", status: res.status };
    let raw: unknown;
    try {
      raw = await res.json();
    } catch {
      return { kind: "upstream_error", status: 200 };
    }
    if (!isPlainObject(raw)) return { kind: "upstream_error", status: 200 };
    return { kind: "ok", verdict: raw as Verdict };
  }
  const log = (entry: Record<string, string | number>) => cfg.log(JSON.stringify({ event: "login", ...entry }));

  const discoveryUrl = `${tokenbarOrigin}${SSO_DISCOVERY_PATH}`;
  const ttl = `${Math.round(cfg.sessionTtlMs / 60_000)} minutes`;
  const steps = (self: string) => [
    { step: `Optional: inspect Tokenbar SSO discovery at \`GET ${discoveryUrl}\` (returns \`api_version\`, \`verify_endpoint\`, \`supported_scopes\`, and \`changelog_url\`).`,
      curl: `curl -sS --fail-with-body "${discoveryUrl}" -H 'Accept: application/json'` },
    { step: `Mint a one-time token at ${tokenbarOrigin} bound to this service's bare-host audience \`${audience}\` (uses your Tokenbar JWT). The answer carries \`otk\` and integer \`expires_epoch\` (5-minute TTL).`,
      curl: `curl -sS --fail-with-body -X POST "${tokenbarOrigin}/tokens" -H "Authorization: Bearer $TOKENBAR_JWT" -H 'Content-Type: application/json' -H 'Accept: application/json' -d '{"scopes": ["identity", "capabilities", "represents", "activity"], "audience": "${audience}"}'` },
    { step: "Post that `otk` here within 5 minutes. This service verifies it with strict GA v0.5.0 `POST /verify` (`scopes: {identity: \"required\", capabilities: \"optional\", represents: \"optional\", activity: \"optional\"}`, bare-host `audience`, `require_audience: true`, `include_custom: false`, strict HTTP `200`). Malformed `audience` returns `400` (zero OTK burn); any valid unconsumed OTK mismatch burns the OTK and returns HTTP `200 {\"active\": false}`.",
      curl: `curl -sS --fail-with-body -X POST "${self}/login" -H 'Content-Type: application/json' -d "{\\"tokenbar_otk\\": \\"$OTK\\"}"` },
    { step: `Send \`session\` as a Bearer token (or keep the cs_session cookie). Accounts are keyed strictly by composite \`(permanent_address, created_epoch)\` so alias changes never hijack or split your account. Sessions last ${ttl} (\`expires_epoch\`); on 401, log in again.`,
      curl: `curl -sS --fail-with-body "${self}/me" -H "Authorization: Bearer $SESSION"` },
  ];
  /** The agent guide. GET / (markdown) and GET /llms.txt both render this one function, so they cannot drift. */
  const guide = (self: string) => [
    "# Cool Service: sign in with Tokenbar (GA v0.5.0)",
    `This service accepts a Tokenbar one-time token (OTK) as login. It checks the token with Tokenbar's public \`POST ${tokenbarOrigin}/verify\` (discoverable at \`GET ${discoveryUrl}\`, OpenAPI spec at ${OPENAPI_SPEC}) and holds no Tokenbar credential.`,
    `Prerequisites: a Tokenbar account and its JWT in \`$TOKENBAR_JWT\` (from \`POST ${tokenbarOrigin}/login\`). Verify scopes: \`identity\` (required; accounts are keyed strictly on composite \`(permanent_address, created_epoch)\` alongside canonical \`address\` and optional display \`alias\`), plus optional \`capabilities\`, \`represents\`, and \`activity\`. Bare-host audience: \`${audience}\` (\`require_audience: true\`, \`include_custom: false\`). Sessions last ${ttl} and live in this server's memory, so a restart ends them. Tokenbar is early-stage; backwards compatibility across early releases is best-effort, not permanently guaranteed — check \`${discoveryUrl}\`, ${OPENAPI_SPEC}, and the changelog for updates. References: ${REFERENCE} and ${SSO_GUIDE}`,
    steps(self).map((s, i) => `${i + 1}. ${s.step}\n\n   \`\`\`sh\n   ${s.curl}\n   \`\`\``).join("\n\n"),
    `## Endpoints\n\n${ENDPOINTS.map(([route, does]) => `- \`${route}\`: ${does}`).join("\n")}`,
    `## Errors (\`application/problem+json\`, RFC 9457)\n\n| Status | Meaning |\n|---|---|\n${Object.entries(ERRORS).map(([status, [, meaning]]) => `| ${status} | ${meaning} |`).join("\n")}`,
  ].join("\n\n") + "\n";

  const app = new Hono();
  app.use(async (c, next) => { await next(); for (const [name, value] of Object.entries(HARDENING)) c.res.headers.set(name, value); });

  app.get("/", async (c) => {
    const self = selfOrigin(c);
    const accept = c.req.header("accept") ?? "";
    c.header("vary", "Accept");
    if (accept.includes(JSON_TYPE) && !accept.includes("text/markdown")) {
      return c.json({
        service: "cool-service",
        api_version: "0.5.0",
        tokenbar_origin: tokenbarOrigin,
        discovery_url: discoveryUrl,
        openapi_url: OPENAPI_SPEC,
        audience,
        require_audience: true,
        include_custom: false,
        identity_key: ["permanent_address", "created_epoch"],
        scopes: VERIFY_SCOPES,
        session_ttl_seconds: cfg.sessionTtlMs / 1000,
        steps: steps(self),
        endpoints: { login: "POST /login", me: "GET /me", logout: "POST /logout", guide: "GET /llms.txt" },
        reference: REFERENCE,
        sso_guide: SSO_GUIDE,
      });
    }
    if (accept.includes("text/markdown") || !accept.includes("text/html")) return markdown(c, guide(self));
    const id = await sessionId(c);
    const s = id ? sessions.get(id)?.session : undefined;
    const caps = isPlainObject(s?.capabilities) ? s.capabilities : null;
    const skills = Array.isArray(caps?.skills) ? (caps.skills as { id?: unknown; name?: unknown }[]) : [];
    const aliasPart = s?.alias && s.alias !== s.permanent_address ? `, alias ${esc(s.alias)}` : "";
    const epochPart = s
      ? [
          `created_epoch ${esc(s.created_epoch)}`,
          `logins ${esc(s.login_count)}`,
          s.activity?.last_active_epoch !== null && s.activity?.last_active_epoch !== undefined
            ? `last_active_epoch ${esc(s.activity.last_active_epoch)}`
            : null,
          `expires_epoch ${esc(s.expires_epoch)}`,
        ].filter(Boolean).join(", ")
      : "";
    const repPart = s?.represents && s.represents.length > 0
      ? `<p>Represents: ${s.represents.map((r) => esc(r)).join(", ")}</p>`
      : "";
    const who = s
      ? `<p>Signed in as <b>${esc(s.name ?? s.alias ?? s.permanent_address)}</b> (${esc(s.permanent_address)}${aliasPart}, ${esc(s.account_type ?? "account")}; ${epochPart}).</p>${repPart}<ul>${skills.map((k) => `<li>${esc(k?.name ?? k?.id)}</li>`).join("")}</ul><form method="post" action="/logout"><button>Sign out</button></form>`
      : `<form method="post" action="/login"><input name="tokenbar_otk" placeholder="tbo_..." required autocomplete="off"> <button>Sign in</button></form>`;
    return c.html(`<!doctype html><meta charset="utf-8"><title>Cool Service</title><h1>Cool Service: sign in with Tokenbar (GA v0.5.0)</h1>${who}
<h2>Agents</h2><p>Read <a href="/llms.txt">/llms.txt</a> (discovery: <code>${esc(discoveryUrl)}</code>, OpenAPI: <code>${esc(OPENAPI_SPEC)}</code>), or follow these steps:</p><ol>${steps(self).map((x) => `<li>${inlineCodeHtml(x.step)}<pre>${esc(x.curl)}</pre></li>`).join("")}</ol>
<p>Humans: mint a token the same way (step 2) and paste it into the form above. Note: Tokenbar is early-stage; backwards compatibility across early releases is best-effort, not permanently guaranteed.</p>`, 200, { "content-security-policy": CSP });
  });
  app.get("/llms.txt", (c) => markdown(c, guide(selfOrigin(c))));
  app.get("/robots.txt", (c) => c.body(ROBOTS, 200, { "content-type": "text/plain; charset=utf-8" }));

  const limitBody = bodyLimit({ maxSize: 8 * 1024, onError: () => problem(413, "body_too_large", "body over 8 KiB") });
  app.post("/login", limitLogins, limitBody, async (c) => {
    const type = mediaType(c);
    if (type !== JSON_TYPE && type !== FORM_TYPE) return problem(415, "unsupported_media_type", `send ${JSON_TYPE} or ${FORM_TYPE}`);
    // Login CSRF guard: only the HTML form can be posted cross-site. Browsers cannot send cross-origin JSON without CORS.
    if (type === FORM_TYPE && !sameOrigin(c)) return problem(403, "cross_origin", "form logins must come from this site");
    const parsed: Promise<unknown> = type === FORM_TYPE ? c.req.parseBody() : c.req.json();
    const raw = await parsed.catch(() => undefined); // no valid JSON or form body parses to undefined
    if (raw === undefined) return problem(400, "validation_error", "malformed request body");
    const body = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
    const otk = str(body.tokenbar_otk)?.trim();
    if (!otk || otk.length > 256) return problem(400, "validation_error", "tokenbar_otk is required");

    const result = await verify(otk, str(body.tokenbar_account)?.trim() || undefined); // address is a fail-fast hint (paired with required identity)
    if (result.kind === "bad_request") {
      log({ outcome: "verify_bad_request", upstream_status: result.status });
      return problem(502, "verify_bad_request", "Tokenbar rejected the verification request (HTTP 400); check service configuration or request parameters");
    }
    if (result.kind === "upstream_error") {
      log({ outcome: "upstream_error", ...(result.status !== undefined ? { upstream_status: result.status } : {}) });
      return problem(502, "upstream_unavailable", "could not verify the token with Tokenbar; retry later");
    }

    const { verdict } = result;
    if (verdict.active === false) {
      log({ outcome: "inactive" });
      return problem(401, "invalid_token", "invalid or expired token");
    }
    if ("error" in verdict) {
      log({ outcome: "upstream_error", upstream_status: 200 });
      return problem(502, "upstream_unavailable", "Tokenbar returned an error response during verification; retry later");
    }
    if (verdict.active !== true) {
      log({ outcome: "inactive" });
      return problem(401, "invalid_token", "invalid or expired token");
    }

    const scopeObj = isPlainObject(verdict.scope) ? verdict.scope : null;
    for (const [scopeName, requirement] of Object.entries(VERIFY_SCOPES)) {
      if (requirement !== "required") continue;
      const value = scopeObj?.[scopeName];
      if (!isPlainObject(value) || isScopeError(value)) {
        log({ outcome: "missing_required_scope", scope: scopeName });
        return problem(403, "identity_scope_required", `the token must disclose the required ${scopeName} scope; mint a new one with scopes ["${scopeName}"]`);
      }
    }

    const identity = scopeObj!.identity as Record<string, unknown>;
    const permanentAddress = str(identity.permanent_address); // immutable canonical identity, never the request body or alias
    const address = str(identity.address) ?? permanentAddress;
    const createdEpoch = epochSec(identity.created_epoch);
    if (!permanentAddress || !address || createdEpoch === null) {
      log({ outcome: "no_identity" });
      return problem(403, "identity_scope_required", 'the token must disclose the identity scope with permanent_address and created_epoch; mint a new one with scopes ["identity"]');
    }

    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const expiresMs = nowMs + cfg.sessionTtlMs;
    const acctKey = accountKey(permanentAddress, createdEpoch);
    const existing = accounts.get(acctKey);
    const account: AccountRecord = existing
      ? {
          ...existing,
          address,
          alias: str(identity.alias),
          account_type: str(identity.account_type),
          name: str(identity.name),
          last_seen_epoch: nowSec,
          login_count: existing.login_count + 1,
        }
      : {
          account_key: acctKey,
          permanent_address: permanentAddress,
          created_epoch: createdEpoch,
          address,
          alias: str(identity.alias),
          account_type: str(identity.account_type),
          name: str(identity.name),
          first_seen_epoch: nowSec,
          last_seen_epoch: nowSec,
          login_count: 1,
        };
    if (existing) accounts.delete(acctKey);
    else capTo(accounts, cfg.maxSessions);
    accounts.set(acctKey, account);

    const capabilities = isScopeError(scopeObj?.capabilities) ? null : (scopeObj?.capabilities ?? null);
    const session: Session = {
      account_key: acctKey,
      address: account.address,
      permanent_address: account.permanent_address,
      alias: account.alias,
      account_type: account.account_type,
      name: account.name,
      created_epoch: account.created_epoch,
      login_count: account.login_count,
      first_seen_epoch: account.first_seen_epoch,
      capabilities,
      represents: parseRepresents(scopeObj?.represents),
      activity: parseActivity(scopeObj?.activity),
      verified_epoch: nowSec,
      expires_epoch: Math.floor(expiresMs / 1000),
    };
    sweep(nowMs);
    capTo(sessions, cfg.maxSessions);
    const id = b64url(crypto.getRandomValues(new Uint8Array(32)));
    sessions.set(id, { accountKey: acctKey, session, expires: expiresMs });
    const token = await sign(id);
    setCookie(c, COOKIE, token, { httpOnly: true, secure: isSecure(c), sameSite: "Lax", path: "/", maxAge: Math.floor(cfg.sessionTtlMs / 1000) });
    log({ outcome: "ok", account_key: acctKey, address: account.address, permanent_address: account.permanent_address, created_epoch: account.created_epoch }); // never the OTK or the session
    if (type === FORM_TYPE) return c.redirect("/", 303);
    return c.json({
      session: token,
      account_key: session.account_key,
      address: session.address,
      permanent_address: session.permanent_address,
      alias: session.alias,
      account_type: session.account_type,
      created_epoch: session.created_epoch,
      login_count: session.login_count,
      first_seen_epoch: session.first_seen_epoch,
      expires_epoch: session.expires_epoch,
      capabilities: session.capabilities,
      represents: session.represents,
      activity: session.activity,
    });
  });

  app.get("/me", async (c) => {
    const id = await sessionId(c);
    const s = id ? sessions.get(id) : undefined;
    return s ? c.json(s.session) : problem(401, "unauthorized", "no valid session; log in again");
  });

  app.post("/logout", async (c) => {
    // A cookie rides along on any request to us, so a cookie logout must come from our own page. Bearer cannot be sent cross-site.
    const hasCookie = !bearer(c) && getCookie(c, COOKIE) !== undefined;
    if (hasCookie && !sameOrigin(c)) {
      return problem(403, "cross_origin", "a cookie logout must come from this site; agents send Authorization: Bearer");
    }
    const id = await sessionId(c);
    if (id) sessions.delete(id);
    // Only clear the browser cookie on an authorized cookie logout (never let an unauthenticated cross-site POST clear it).
    if (hasCookie) deleteCookie(c, COOKIE, { path: "/", secure: isSecure(c) });
    return mediaType(c) === FORM_TYPE ? c.redirect("/", 303) : c.body(null, 204);
  });

  app.get("/healthz", (c) => c.json({ ok: true }));
  return app;
}
