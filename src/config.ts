// Configuration from the environment (twelve-factor). Invalid config refuses to boot.

export interface Config {
  tokenbarOrigin: string; // e.g. https://tokenbar.me (bare origin, no trailing slash)
  audience: string; // the value agents must bind their OTK to
  publicOrigin: string | null; // the origin browsers use; null = derive it from each request's Host
  port: number;
  secret: Uint8Array<ArrayBuffer>; // HMAC key for session tokens, >= 32 bytes
  trustProxy: boolean; // key the login rate limit on the rightmost X-Forwarded-For entry
  verifyTimeoutMs: number;
  sessionTtlMs: number;
  maxSessions: number;
  log: (line: string) => void;
}

const EXAMPLE_AUDIENCE = "cool-service.example.com";

/** Returns the bare origin; throws unless https, or plain http on localhost / 127.0.0.1. */
export function parseOrigin(raw: string, name = "TOKENBAR_ORIGIN"): string {
  const url = URL.canParse(raw) ? new URL(raw) : null;
  const local = url?.protocol === "http:" && (url.hostname === "localhost" || url.hostname === "127.0.0.1");
  if (!url || (url.protocol !== "https:" && !local)) {
    // The value is never echoed: a misplaced secret must not end up in the logs.
    throw new Error(`${name} must be an https URL (plain http only for localhost/127.0.0.1)`);
  }
  return url.origin;
}

/** An audience that is a bare hostname doubles as the public origin: sso.example.org -> https://sso.example.org. */
function audienceOrigin(audience: string): string | null {
  const ok = audience !== EXAMPLE_AUDIENCE && audience.includes(".") && URL.canParse(`https://${audience}`);
  const url = ok ? new URL(`https://${audience}`) : null;
  return url?.host === audience.toLowerCase() ? url.origin : null; // no path, port 443 spelled out, userinfo, ...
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
  const audience = env.SERVICE_AUDIENCE ?? EXAMPLE_AUDIENCE;
  const file = env.SESSION_SECRET_FILE;
  const config: Config = {
    tokenbarOrigin: parseOrigin(env.TOKENBAR_ORIGIN ?? "https://tokenbar.me"),
    audience,
    publicOrigin: env.PUBLIC_ORIGIN ? parseOrigin(env.PUBLIC_ORIGIN, "PUBLIC_ORIGIN") : audienceOrigin(audience),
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
