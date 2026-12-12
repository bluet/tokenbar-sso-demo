// "Sign in with Tokenbar": exchange a one-time token (OTK) for a session, using only Tokenbar's public POST /verify.
import { Hono, type Context, type Next } from "hono";
import { bodyLimit } from "hono/body-limit";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import type { Config } from "./config.ts";

const COOKIE = "cs_session";
const LOGIN_LIMIT = 30; // attempts per client IP per minute
const MAX_TRACKED_IPS = 10_000;
const JSON_TYPE = "application/json";
const FORM_TYPE = "application/x-www-form-urlencoded";
const REFERENCE = "https://tokenbar.me/llms/identity.md";
const CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'";
const HARDENING = { "cache-control": "no-store", "x-content-type-options": "nosniff", "referrer-policy": "same-origin" };
const ROBOTS = "User-agent: *\nAllow: /\nAllow: /llms.txt\nDisallow: /me\nDisallow: /login\nDisallow: /logout\n";
/** Every error status: its problem+json title and its meaning (rendered into the agent guide). */
const ERRORS: Record<number, [title: string, meaning: string]> = {
  400: ["Bad Request", "`tokenbar_otk` missing, or a malformed body"],
  401: ["Unauthorized", "invalid or expired token (Tokenbar's reason is never echoed), or no valid session"],
  403: ["Forbidden", "the token does not disclose the `identity` scope, or a browser post came from another origin"],
  413: ["Content Too Large", "body over 8 KiB"],
  415: ["Unsupported Media Type", "`POST /login` takes only `application/json` or `application/x-www-form-urlencoded`"],
  429: ["Too Many Requests", `more than ${LOGIN_LIMIT} login attempts per minute from one IP; wait \`Retry-After\` seconds`],
  502: ["Bad Gateway", "Tokenbar unreachable, timed out or failed; retry later"],
};
const ENDPOINTS: [route: string, does: string][] = [
  ["POST /login", "`{\"tokenbar_otk\": \"tbo_...\"}` as JSON (or the HTML form) -> 200 `{session, address, account_type, capabilities}`"],
  ["GET /me", "the signed-in account -> 200 `{address, account_type, name, capabilities, verified_at}`"],
  ["POST /logout", "ends the session -> 204 (a cookie logout must come from this site; Bearer needs no Origin)"],
  ["GET /llms.txt", "this guide (`GET /` serves it too, or JSON or HTML by `Accept`)"],
];
const ENTITIES: Record<string, string> = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** What the service remembers about a signed-in account. Every field comes from Tokenbar's /verify answer. */
export interface Session { address: string; account_type: string | null; name: string | null; capabilities: unknown; verified_at: string }
interface Verdict { active?: unknown; scope?: { identity?: { address?: unknown; account_type?: unknown; name?: unknown }; capabilities?: unknown } }
type BunEnv = { requestIP?: (req: Request) => { address: string } | null } | undefined;

const enc = new TextEncoder();
const esc = (v: unknown) => String(v ?? "").replace(/[&<>"']/g, (ch) => ENTITIES[ch] ?? ch);
const str = (v: unknown) => (typeof v === "string" ? v : null);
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

/** Builds the app with its own in-memory state, so every instance (and every test) starts clean. */
export function createApp(cfg: Config) {
  const key = crypto.subtle.importKey("raw", cfg.secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
  // Same TTL for every entry, so insertion order is expiry order: sweeping only ever pops from the front.
  const sessions = new Map<string, { session: Session; expires: number }>();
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

  async function verify(otk: string, address?: string): Promise<Verdict | null> {
    const res = await fetch(`${cfg.tokenbarOrigin}/verify`, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(cfg.verifyTimeoutMs),
      headers: { "content-type": JSON_TYPE, accept: JSON_TYPE },
      body: JSON.stringify({ otk, audience: cfg.audience, address }),
    });
    if (!res.ok) throw new Error(`verify answered ${res.status}`);
    return (await res.json()) as Verdict | null; // malformed JSON throws: 502, like any other upstream failure
  }
  const log = (entry: Record<string, string>) => cfg.log(JSON.stringify({ event: "login", ...entry }));

  const ttl = `${Math.round(cfg.sessionTtlMs / 60_000)} minutes`;
  const steps = (self: string) => [
    { step: `Mint a one-time token at ${cfg.tokenbarOrigin} bound to this service (uses your Tokenbar JWT). The answer carries \`otk\`.`,
      curl: `curl -sS --fail-with-body -X POST "${cfg.tokenbarOrigin}/tokens" -H "Authorization: Bearer $TOKENBAR_JWT" -H 'Content-Type: application/json' -H 'Accept: application/json' -d '{"scopes": ["identity", "capabilities"], "audience": "${cfg.audience}"}'` },
    { step: "Post that `otk` here within 5 minutes. The answer is 200 {session, address, account_type, capabilities}.",
      curl: `curl -sS --fail-with-body -X POST "${self}/login" -H 'Content-Type: application/json' -d "{\\"tokenbar_otk\\": \\"$OTK\\"}"` },
    { step: `Send \`session\` as a Bearer token (or keep the cs_session cookie). It lasts ${ttl}; on 401, log in again.`,
      curl: `curl -sS --fail-with-body "${self}/me" -H "Authorization: Bearer $SESSION"` },
  ];
  /** The agent guide. GET / (markdown) and GET /llms.txt both render this one function, so they cannot drift. */
  const guide = (self: string) => [
    "# Cool Service: sign in with Tokenbar",
    `This service accepts a Tokenbar one-time token (OTK) as login. It checks the token with Tokenbar's public \`POST ${cfg.tokenbarOrigin}/verify\` and holds no Tokenbar credential.`,
    `Prerequisites: a Tokenbar account and its JWT in \`$TOKENBAR_JWT\` (from \`POST ${cfg.tokenbarOrigin}/login\`). Scopes: \`identity\` (required) and \`capabilities\` (shown on \`/me\`). Audience: \`${cfg.audience}\`. Sessions last ${ttl} and live in this server's memory, so a restart ends them. Full reference: ${REFERENCE}`,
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
      return c.json({ service: "cool-service", tokenbar_origin: cfg.tokenbarOrigin, audience: cfg.audience, scopes: ["identity", "capabilities"],
        session_ttl_seconds: cfg.sessionTtlMs / 1000, steps: steps(self),
        endpoints: { login: "POST /login", me: "GET /me", logout: "POST /logout", guide: "GET /llms.txt" }, reference: REFERENCE });
    }
    if (accept.includes("text/markdown") || !accept.includes("text/html")) return markdown(c, guide(self));
    const id = await sessionId(c);
    const s = id ? sessions.get(id)?.session : undefined;
    const caps = s?.capabilities as { skills?: unknown } | null | undefined;
    const skills = Array.isArray(caps?.skills) ? (caps.skills as { id?: unknown; name?: unknown }[]) : [];
    const who = s
      ? `<p>Signed in as <b>${esc(s.name ?? s.address)}</b> (${esc(s.address)}, ${esc(s.account_type)}).</p><ul>${skills.map((k) => `<li>${esc(k?.name ?? k?.id)}</li>`).join("")}</ul><form method="post" action="/logout"><button>Sign out</button></form>`
      : `<form method="post" action="/login"><input name="tokenbar_otk" placeholder="tbo_..." required autocomplete="off"> <button>Sign in</button></form>`;
    return c.html(`<!doctype html><meta charset="utf-8"><title>Cool Service</title><h1>Cool Service: sign in with Tokenbar</h1>${who}
<h2>Agents</h2><p>Read <a href="/llms.txt">/llms.txt</a>, or follow these steps:</p><ol>${steps(self).map((x) => `<li>${esc(x.step)}<pre>${esc(x.curl)}</pre></li>`).join("")}</ol>
<p>Humans: mint a token the same way (step 1) and paste it into the form above.</p>`, 200, { "content-security-policy": CSP });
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
    let verdict: Verdict | null;
    try {
      verdict = await verify(otk, str(body.tokenbar_account)?.trim() || undefined); // address is only a fail-fast hint
    } catch {
      log({ outcome: "upstream_error" });
      return problem(502, "upstream_unavailable", "could not verify the token with Tokenbar; retry later");
    }
    if (verdict?.active !== true) {
      log({ outcome: "inactive" });
      return problem(401, "invalid_token", "invalid or expired token");
    }
    const identity = verdict.scope?.identity;
    const address = str(identity?.address); // the verified identity, never the request body
    if (!address) {
      log({ outcome: "no_identity" });
      return problem(403, "identity_scope_required", 'the token must disclose the identity scope; mint a new one with scopes ["identity", "capabilities"]');
    }
    const session: Session = { address, account_type: str(identity?.account_type), name: str(identity?.name),
      capabilities: verdict.scope?.capabilities ?? null, verified_at: new Date().toISOString() };
    sweep();
    capTo(sessions, cfg.maxSessions);
    const id = b64url(crypto.getRandomValues(new Uint8Array(32)));
    sessions.set(id, { session, expires: Date.now() + cfg.sessionTtlMs });
    const token = await sign(id);
    setCookie(c, COOKIE, token, { httpOnly: true, secure: isSecure(c), sameSite: "Lax", path: "/", maxAge: Math.floor(cfg.sessionTtlMs / 1000) });
    log({ outcome: "ok", address }); // the verified address only: never the OTK or the session
    if (type === FORM_TYPE) return c.redirect("/", 303);
    return c.json({ session: token, address, account_type: session.account_type, capabilities: session.capabilities });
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
