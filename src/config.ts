// Configuration from the environment (twelve-factor). Invalid config refuses to boot.

export interface Config {
  tokenbarOrigin: string; // e.g. https://tokenbar.me (bare origin, no trailing slash)
  audience: string; // canonical bare host agents must bind their OTK to (e.g. cool-service.tokenbar.io)
  publicOrigin: string | null; // the origin browsers use; null = derive it from each request's Host
  port: number;
  secret: Uint8Array<ArrayBuffer>; // HMAC key for session tokens, >= 32 bytes
  trustProxy: boolean; // key the login rate limit on the rightmost X-Forwarded-For entry
  verifyTimeoutMs: number;
  sessionTtlMs: number;
  maxSessions: number;
  log: (line: string) => void;
}

const DEFAULT_AUDIENCE = "cool-service.tokenbar.io";
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const isLoopbackHost = (hostname: string) => hostname === "localhost" || hostname === "127.0.0.1";

function isValidAudienceHost(hostname: string): boolean {
  if (isLoopbackHost(hostname)) return true;
  if (hostname.length === 0 || hostname.length > 253 || hostname.endsWith(".")) return false;
  const labels = hostname.split(".");
  if (labels.length < 2) return false;
  if (!labels.every((label) => DNS_LABEL.test(label))) return false;
  return !/^\d+$/.test(labels[labels.length - 1]!);
}

/** Returns the bare origin; throws unless https, or plain http on localhost / 127.0.0.1. */
export function parseOrigin(raw: string, name = "TOKENBAR_ORIGIN"): string {
  const url = URL.canParse(raw) ? new URL(raw) : null;
  const local = url?.protocol === "http:" && isLoopbackHost(url.hostname);
  if (!url || (url.protocol !== "https:" && !local)) {
    // The value is never echoed: a misplaced secret must not end up in the logs.
    throw new Error(`${name} must be an https URL (plain http only for localhost/127.0.0.1)`);
  }
  return url.origin;
}

/**
 * Validates and normalizes an audience to a canonical lowercase bare host (`host` or `host:port`).
 * Accepts either a bare hostname (e.g. `cool-service.tokenbar.io`) or a normalized `https://` origin
 * (plain `http://` only for `localhost`/`127.0.0.1`). Rejects paths, query/fragment, credentials, and malformed hosts.
 */
export function parseAudience(raw: string, name = "SERVICE_AUDIENCE"): string {
  function fail(): never {
    // Never echo the rejected value in case a secret was placed in the variable.
    throw new Error(`${name} must be a valid bare hostname or https origin (no path, query, fragment, or credentials)`);
  }
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed) || /:\/*$/.test(trimmed)) fail();

  let url: URL;
  if (trimmed.includes("://")) {
    if (!URL.canParse(trimmed)) fail();
    url = new URL(trimmed);
    const local = url.protocol === "http:" && isLoopbackHost(url.hostname);
    if (url.protocol !== "https:" && !local) fail();
    if (url.pathname !== "/") fail();
  } else {
    if (/[/?#@\\]/.test(trimmed)) fail();
    if (!URL.canParse(`https://${trimmed}`)) fail();
    url = new URL(`https://${trimmed}`);
    if (url.pathname !== "/") fail();
  }
  if (url.username || url.password || url.search || url.hash) fail();
  if (url.port === "0" || !isValidAudienceHost(url.hostname)) fail();
  return url.host;
}

/** A non-loopback bare-host audience doubles as the default HTTPS public origin when explicitly configured. */
function audienceOrigin(audience: string): string | null {
  const url = new URL(`https://${audience}`);
  return isLoopbackHost(url.hostname) ? null : url.origin;
}

/** Derives a default bare-host audience from an explicit PUBLIC_ORIGIN when possible, falling back to DEFAULT_AUDIENCE. */
function defaultAudience(publicOrigin: string | null): string {
  if (!publicOrigin) return DEFAULT_AUDIENCE;
  try {
    return parseAudience(publicOrigin, "PUBLIC_ORIGIN");
  } catch {
    return DEFAULT_AUDIENCE;
  }
}

/** Decodes a hex or base64 secret; throws unless it yields at least 32 bytes. */
export function decodeSecret(text: string): Uint8Array<ArrayBuffer> {
  const s = text.trim();
  let bytes = new Uint8Array();
  try {
    bytes = /^(?:[0-9a-f]{2})+$/i.test(s)
      ? Uint8Array.from(s.match(/../g) ?? [], (h) => parseInt(h, 16))
      : Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
  } catch {} // undecodable: falls through to the length check
  if (bytes.length < 32) throw new Error("SESSION_SECRET_FILE must decode (hex or base64) to at least 32 bytes");
  return bytes;
}

/** Reads the config once at boot. `ephemeral` is true when no secret file was given. */
export async function loadConfig(env: Record<string, string | undefined>): Promise<{ config: Config; ephemeral: boolean }> {
  const port = Number(env.PORT ?? 3200);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("PORT must be an integer between 0 and 65535");
  const explicitPublicOrigin = env.PUBLIC_ORIGIN ? parseOrigin(env.PUBLIC_ORIGIN, "PUBLIC_ORIGIN") : null;
  const hasExplicitAudience = env.SERVICE_AUDIENCE !== undefined;
  const audience = hasExplicitAudience ? parseAudience(env.SERVICE_AUDIENCE!) : defaultAudience(explicitPublicOrigin);
  const file = env.SESSION_SECRET_FILE;
  const config: Config = {
    tokenbarOrigin: parseOrigin(env.TOKENBAR_ORIGIN ?? "https://tokenbar.me"),
    audience,
    publicOrigin: explicitPublicOrigin ?? (hasExplicitAudience ? audienceOrigin(audience) : null),
    port,
    secret: file ? decodeSecret(await Bun.file(file).text()) : crypto.getRandomValues(new Uint8Array(32)),
    trustProxy: env.TRUST_PROXY === "1",
    verifyTimeoutMs: 5_000,
    sessionTtlMs: 3_600_000,
    maxSessions: 10_000,
    log: (line) => console.log(line),
  };
  return { config, ephemeral: !file };
}
