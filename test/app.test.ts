// Unit tests against a fake Tokenbar `POST /verify` served on a random local port.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import { createApp } from "../src/app.ts";
import type { Config } from "../src/config.ts";

const AUD = "cool-service.example.com";
const OTK = "tbo_FAKEfakeFAKEfakeFAKEfakeFAKEfake";
const ALICE = {
  active: true,
  scope: {
    identity: { address: "alice-1@tokenbar.me", account_type: "agent", name: "Alice", created_at: "2026-11-01T00:00:00Z" },
    capabilities: { skills: [{ id: "code-review", name: "Code review" }], supported_transports: ["http", "websocket"] },
  },
};

// The fake answers with `reply` and records every request body it receives.
const fake = { reply: { status: 200, body: ALICE as unknown, delayMs: 0 }, seen: [] as Record<string, unknown>[] };
const tokenbar = new Hono().post("/verify", async (c) => {
  fake.seen.push(await c.req.json());
  if (fake.reply.delayMs) await Bun.sleep(fake.reply.delayMs);
  return new Response(JSON.stringify(fake.reply.body), { status: fake.reply.status, headers: { "content-type": "application/json" } });
});
let server: Bun.Server;
let origin = "";
beforeAll(() => {
  server = Bun.serve({ port: 0, fetch: tokenbar.fetch });
  origin = `http://127.0.0.1:${server.port}`;
});
afterAll(() => server.stop(true));

function answer(body: unknown, status = 200, delayMs = 0) {
  fake.reply = { status, body, delayMs };
  fake.seen = [];
}

/** A fresh demo instance (own sessions, own rate limiter) talking to the fake. */
function demo(over: Partial<Config> = {}) {
  const logs: string[] = [];
  const app = createApp({
    tokenbarOrigin: origin, audience: AUD, publicOrigin: null, port: 0, secret: new Uint8Array(32).fill(7), trustProxy: false,
    verifyTimeoutMs: 300, sessionTtlMs: 3_600_000, maxSessions: 10_000, log: (line) => logs.push(line), ...over,
  });
  const call = (path: string, init: RequestInit = {}, base = "http://localhost") => app.request(base + path, init);
  const login = (body: unknown, base?: string) =>
    call("/login", { method: "POST", headers: JSON_TYPE, body: JSON.stringify(body) }, base);
  return { app, logs, call, login };
}

const JSON_TYPE = { "content-type": "application/json" };
const FORM_TYPE = { "content-type": "application/x-www-form-urlencoded" };
const cookieOf = (res: Response) => (res.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
const bearer = (token: string) => ({ headers: { authorization: `Bearer ${token}` } });

describe("GET /", () => {
  test("negotiates markdown, JSON and HTML over the same content", async () => {
    const { call } = demo();
    const md = await call("/", { headers: { accept: "text/markdown" } });
    expect(md.headers.get("content-type")).toMatch(/text\/markdown/);
    const mdText = await md.text();
    expect(mdText).toContain(`"audience": "${AUD}"`);
    expect(mdText).toContain(`${origin}/tokens`);

    const anyType = await call("/", { headers: { accept: "*/*" } });
    expect(anyType.headers.get("content-type")).toMatch(/text\/markdown/);

    const json = (await (await call("/", { headers: { accept: "application/json" } })).json()) as Record<string, unknown>;
    expect(json.audience).toBe(AUD);
    expect(json.tokenbar_origin).toBe(origin);

    const html = await call("/", { headers: { accept: "text/html,application/xhtml+xml" } });
    expect(html.headers.get("content-type")).toMatch(/text\/html/);
    expect(html.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(await html.text()).toContain('<form method="post" action="/login">');
  });

  test("GET /llms.txt is the very same markdown guide, with every error status", async () => {
    const { call } = demo();
    const llms = await call("/llms.txt");
    expect(llms.status).toBe(200);
    expect(llms.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    const text = await llms.text();
    expect(text).toBe(await (await call("/", { headers: { accept: "text/markdown" } })).text());
    for (const status of [400, 401, 403, 413, 415, 429, 502]) expect(text).toContain(`| ${status} |`);
    for (const route of ["POST /login", "GET /me", "POST /logout", "GET /llms.txt"]) expect(text).toContain(`\`${route}\``);
    expect(text).toContain("https://tokenbar.me/llms/identity.md");
    expect(text).toContain("Sessions last 60 minutes");
    expect(text).toContain("`identity` (required)");
  });

  test("the guide shows this service's own origin: PUBLIC_ORIGIN wins, else loopback http, else https://<Host>", async () => {
    const md = async (base: string, publicOrigin: string | null = null) => (await demo({ publicOrigin }).call("/llms.txt", {}, base)).text();
    expect(await md("http://localhost:3200")).toContain('"http://localhost:3200/login"');
    expect(await md("http://cool-service.example.com")).toContain('"https://cool-service.example.com/login"'); // TLS ends at the proxy
    expect(await md("http://10.0.0.5:3200", "https://sso.example.org")).toContain('"https://sso.example.org/login"');
    expect(await md("http://localhost:3200", "https://sso.example.org")).toContain('"https://sso.example.org/login"');
  });

  test("GET /robots.txt lets crawlers read the guide and keeps them off the session endpoints", async () => {
    const res = await demo().call("/robots.txt");
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    const text = await res.text();
    for (const line of ["User-agent: *", "Allow: /\n", "Allow: /llms.txt", "Disallow: /me", "Disallow: /login", "Disallow: /logout"]) {
      expect(text).toContain(line);
    }
  });

  test("every response carries the hardening headers, errors and 404 included", async () => {
    const { call } = demo();
    const responses = [await call("/"), await call("/llms.txt"), await call("/me"), await call("/healthz"), await call("/nope"),
      await call("/login", { method: "POST" })];
    for (const res of responses) {
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("referrer-policy")).toBe("same-origin");
      expect(res.headers.get("cache-control")).toBe("no-store");
    }
  });
});

describe("POST /login", () => {
  test("active token: 200, signed cookie, /me works with the cookie and with Bearer", async () => {
    answer(ALICE);
    const { login, call } = demo();
    const res = await login({ tokenbar_otk: OTK });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    expect(body.address).toBe("alice-1@tokenbar.me");
    expect(body.account_type).toBe("agent");
    expect(body.capabilities).toEqual(ALICE.scope.capabilities);
    expect(typeof body.session).toBe("string");

    expect(fake.seen).toEqual([{ otk: OTK, audience: AUD }]); // audience bound, no address hint when none given

    const setCookie = res.headers.get("set-cookie") ?? "";
    expect(setCookie).toMatch(/^cs_session=/);
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/SameSite=Lax/);
    expect(setCookie).toMatch(/Max-Age=3600/);
    expect(setCookie).not.toMatch(/Secure/); // served on localhost

    const viaCookie = await call("/me", { headers: { cookie: cookieOf(res) } });
    expect(viaCookie.status).toBe(200);
    const me = (await viaCookie.json()) as Record<string, unknown>;
    expect(me.address).toBe("alice-1@tokenbar.me");
    expect(me.name).toBe("Alice");
    expect(me.capabilities).toEqual(ALICE.scope.capabilities);
    expect(typeof me.verified_at).toBe("string");

    const viaBearer = await call("/me", bearer(body.session as string));
    expect(viaBearer.status).toBe(200);
    expect(await viaBearer.json()).toEqual(me);
  });

  test("cookie is Secure when not served on localhost", async () => {
    answer(ALICE);
    const res = await demo().login({ tokenbar_otk: OTK }, "https://cool-service.example.com");
    expect(res.headers.get("set-cookie")).toMatch(/Secure/);
  });

  test("tampered cookie or Bearer reads 401", async () => {
    answer(ALICE);
    const { login, call } = demo();
    const { session } = (await (await login({ tokenbar_otk: OTK })).json()) as { session: string };
    const [id, sig] = session.split(".") as [string, string];
    const flipped = `${id}.${sig.startsWith("A") ? "B" : "A"}${sig.slice(1)}`;
    expect((await call("/me", { headers: { cookie: `cs_session=${flipped}` } })).status).toBe(401);
    expect((await call("/me", bearer(flipped))).status).toBe(401);
    expect((await call("/me", bearer(`${id}x.${sig}`))).status).toBe(401);
    expect((await call("/me", bearer("garbage"))).status).toBe(401);
    expect((await call("/me")).status).toBe(401);
  });

  test("session address is the verified identity, never the body's claim", async () => {
    answer(ALICE);
    const { login } = demo();
    const res = await login({ tokenbar_otk: OTK, tokenbar_account: "mallory@tokenbar.me" });
    expect(fake.seen[0]).toEqual({ otk: OTK, audience: AUD, address: "mallory@tokenbar.me" }); // forwarded as a hint
    expect(((await res.json()) as Record<string, unknown>).address).toBe("alice-1@tokenbar.me");
  });

  test("inactive token: 401 problem+json that does not echo Tokenbar", async () => {
    answer({ active: false, reason: "consumed-SECRET-REASON" });
    const res = await demo().login({ tokenbar_otk: OTK });
    expect(res.status).toBe(401);
    expect(res.headers.get("content-type")).toMatch(/application\/problem\+json/);
    expect(res.headers.get("set-cookie")).toBeNull();
    const text = await res.text();
    expect(text).not.toContain("SECRET");
    expect(JSON.parse(text).detail).toBe("invalid or expired token");
  });

  test("Tokenbar 500, timeout or unreachable reads 502", async () => {
    answer({ oops: true }, 500);
    expect((await demo().login({ tokenbar_otk: OTK })).status).toBe(502);
    answer(ALICE, 200, 1_000);
    expect((await demo({ verifyTimeoutMs: 100 }).login({ tokenbar_otk: OTK })).status).toBe(502);
    expect((await demo({ tokenbarOrigin: "http://127.0.0.1:9" }).login({ tokenbar_otk: OTK })).status).toBe(502);
  });

  test("missing otk reads 400 without calling Tokenbar", async () => {
    answer(ALICE);
    const res = await demo().login({ tokenbar_account: "alice-1@tokenbar.me" });
    expect(res.status).toBe(400);
    expect(fake.seen).toEqual([]);
  });

  test("only JSON or form bodies: 415 for a missing or other Content-Type, 400 for malformed JSON, 413 over 8 KiB", async () => {
    answer(ALICE);
    const { call } = demo();
    const post = (headers: Record<string, string>, body?: string) => call("/login", { method: "POST", headers, body });
    const bare = await post({});
    expect(bare.status).toBe(415);
    expect(bare.headers.get("content-type")).toBe("application/problem+json");
    expect(((await bare.json()) as Record<string, unknown>).type).toBe("unsupported_media_type");
    expect((await post({ "content-type": "text/plain" }, JSON.stringify({ tokenbar_otk: OTK }))).status).toBe(415);
    expect((await post({ "content-type": "multipart/form-data; boundary=x" }, "--x--\r\n")).status).toBe(415);

    const malformed = await post(JSON_TYPE, "{not json");
    expect(malformed.status).toBe(400);
    expect(((await malformed.json()) as Record<string, unknown>).detail).toBe("malformed request body");
    expect((await post(JSON_TYPE, JSON.stringify({ tokenbar_otk: "x".repeat(9_000) }))).status).toBe(413);
    expect(fake.seen).toEqual([]); // none of these reached Tokenbar

    expect((await post({ "content-type": "Application/JSON; charset=utf-8" }, JSON.stringify({ tokenbar_otk: OTK }))).status).toBe(200);
  });

  test("form logins must match the public origin by scheme and host", async () => {
    answer(ALICE);
    const { call } = demo({ publicOrigin: "https://sso.example.org" });
    const from = (origin: string) =>
      call("/login", { method: "POST", headers: { ...FORM_TYPE, origin }, body: `tokenbar_otk=${OTK}` }, "http://10.0.0.5:3200");
    expect((await from("https://sso.example.org")).status).toBe(303); // TLS ended at the proxy; the browser's origin is still https
    const downgraded = await from("http://sso.example.org"); // same host, wrong scheme
    expect(downgraded.status).toBe(403);
    expect(((await downgraded.json()) as Record<string, unknown>).type).toBe("cross_origin");
    expect((await from("https://sso.example.org.evil.example")).status).toBe(403);
    expect((await from("null")).status).toBe(403);
    expect(fake.seen.length).toBe(1); // refused posts never reach Tokenbar
  });

  test("an active token without the identity scope reads 403", async () => {
    answer({ active: true });
    const res = await demo().login({ tokenbar_otk: OTK });
    expect(res.status).toBe(403);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  test("more than 30 attempts per minute from one IP reads 429", async () => {
    const { app } = demo();
    const from = (ip: string) =>
      app.request("http://localhost/login", { method: "POST", headers: JSON_TYPE, body: "{}" }, { requestIP: () => ({ address: ip }) });
    for (let i = 0; i < 30; i++) expect((await from("203.0.113.9")).status).toBe(400);
    const limited = await from("203.0.113.9");
    expect(limited.status).toBe(429);
    expect(Number(limited.headers.get("retry-after"))).toBe(60);
    expect((await from("198.51.100.7")).status).toBe(400); // other IPs are unaffected
  });

  test("behind a trusted proxy the rightmost X-Forwarded-For entry is the key", async () => {
    const { app } = demo({ trustProxy: true });
    const via = (xff: string) =>
      app.request("http://localhost/login", { method: "POST", body: "{}", headers: { ...JSON_TYPE, "x-forwarded-for": xff } });
    for (let i = 0; i < 30; i++) expect((await via(`10.0.0.${i}, 203.0.113.9`)).status).toBe(400);
    expect((await via("10.9.9.9, 203.0.113.9")).status).toBe(429); // spoofed left part does not evade
  });

  test("HTML form: same-origin form login redirects with a cookie; cross-site form is refused", async () => {
    answer(ALICE);
    const { call } = demo();
    const form = { "content-type": "application/x-www-form-urlencoded" };
    const ok = await call("/login", { method: "POST", headers: { ...form, "sec-fetch-site": "same-origin" }, body: `tokenbar_otk=${OTK}` });
    expect(ok.status).toBe(303);
    expect(ok.headers.get("location")).toBe("/");
    expect(ok.headers.get("set-cookie")).toMatch(/^cs_session=/);

    const evil = await call("/login", { method: "POST", headers: { ...form, origin: "https://evil.example" }, body: `tokenbar_otk=${OTK}` });
    expect(evil.status).toBe(403);
  });

  test("logs one JSON line with address and outcome, never the OTK or session", async () => {
    answer(ALICE);
    const { login, logs } = demo();
    const { session } = (await (await login({ tokenbar_otk: OTK })).json()) as { session: string };
    answer({ active: false });
    await login({ tokenbar_otk: OTK });
    expect(logs.length).toBe(2);
    expect(JSON.parse(logs[0]!)).toEqual({ event: "login", outcome: "ok", address: "alice-1@tokenbar.me" });
    expect(JSON.parse(logs[1]!)).toEqual({ event: "login", outcome: "inactive" });
    expect(logs.join("\n")).not.toContain(OTK);
    expect(logs.join("\n")).not.toContain(session.split(".")[0]);
  });
});

describe("sessions", () => {
  test("Bearer logout needs no Origin and drops the session server-side", async () => {
    answer(ALICE);
    const { login, call } = demo();
    const { session } = (await (await login({ tokenbar_otk: OTK })).json()) as { session: string };
    const out = await call("/logout", { method: "POST", ...bearer(session) }); // bodyless, no Origin: how agents call it
    expect(out.status).toBe(204);
    expect((await call("/me", bearer(session))).status).toBe(401);
  });

  test("cookie logout must come from this site", async () => {
    answer(ALICE);
    const { login, call } = demo();
    const cookie = cookieOf(await login({ tokenbar_otk: OTK }));
    const logout = (headers: Record<string, string>) => call("/logout", { method: "POST", headers: { cookie, ...headers } });
    const evil = await logout({ ...FORM_TYPE, origin: "https://evil.example" });
    expect(evil.status).toBe(403);
    expect(evil.headers.get("set-cookie")).toBeNull();
    expect((await logout({ origin: "https://localhost" })).status).toBe(403); // same host, wrong scheme
    expect((await logout({})).status).toBe(403); // no Origin, no Sec-Fetch-Site: not provably ours
    expect((await call("/me", { headers: { cookie } })).status).toBe(200); // the session survived every refused attempt

    const ours = await logout({ ...FORM_TYPE, origin: "http://localhost" }); // the HTML "Sign out" button
    expect(ours.status).toBe(303);
    expect(ours.headers.get("set-cookie")).toMatch(/^cs_session=;/);
    expect((await call("/me", { headers: { cookie } })).status).toBe(401);
    expect((await call("/logout", { method: "POST" })).status).toBe(204); // nothing to end, nothing to protect
  });

  test("sessions expire", async () => {
    answer(ALICE);
    const { login, call } = demo({ sessionTtlMs: 50 });
    const { session } = (await (await login({ tokenbar_otk: OTK })).json()) as { session: string };
    await Bun.sleep(80);
    expect((await call("/me", bearer(session))).status).toBe(401);
  });

  test("the session map is capped and evicts the oldest", async () => {
    answer(ALICE);
    const { login, call } = demo({ maxSessions: 2 });
    const tokens: string[] = [];
    for (let i = 0; i < 3; i++) tokens.push(((await (await login({ tokenbar_otk: OTK })).json()) as { session: string }).session);
    expect((await call("/me", bearer(tokens[0]!))).status).toBe(401);
    expect((await call("/me", bearer(tokens[2]!))).status).toBe(200);
  });

  test("unauthenticated POST /logout does not clear a browser cookie", async () => {
    const { call } = demo();
    const res = await call("/logout", { method: "POST" });
    expect(res.status).toBe(204);
    expect(res.headers.get("set-cookie")).toBeNull();
  });

  test("HTML view escapes hostile strings from /verify", async () => {
    const hostile = structuredClone(ALICE);
    hostile.scope.identity.name = "<script>alert(1)</script>";
    hostile.scope.capabilities.skills = [{ id: "x", name: '<img src=x onerror="alert(2)">' }];
    answer(hostile);
    const { login, call } = demo();
    const res = await login({ tokenbar_otk: OTK });
    const html = await (await call("/", { headers: { accept: "text/html", cookie: cookieOf(res) } })).text();
    expect(html).toContain("alice-1@tokenbar.me");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
  });
});

describe("over a real socket (Bun.serve)", () => {
  test("the login rate limit keys on the TCP peer Bun reports, even for a streamed body", async () => {
    const { app } = demo();
    const real = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: app.fetch });
    try {
      const post = (headers: Record<string, string> = {}, body: BodyInit = "{}") =>
        fetch(`http://127.0.0.1:${real.port}/login`, { method: "POST", headers: { ...JSON_TYPE, ...headers }, body });
      for (let i = 0; i < 30; i++) expect((await post({ "x-forwarded-for": `198.51.100.${i}` })).status).toBe(400); // untrusted XFF ignored
      // For a chunked body bodyLimit swaps c.req.raw for a buffered copy; the limit runs first, on the request Bun received.
      const streamed = new ReadableStream({ start(ctl) { ctl.enqueue(new TextEncoder().encode("{}")); ctl.close(); } });
      expect((await post({}, streamed)).status).toBe(429);

      // Same app without a socket: no peer means the shared "unknown" bucket, which the socket calls did not touch...
      const direct = (env?: object) => app.request("http://localhost/login", { method: "POST", headers: JSON_TYPE, body: "{}" }, env);
      expect((await direct()).status).toBe(400);
      // ...because they were keyed on the loopback peer address itself.
      expect((await direct({ requestIP: () => ({ address: "127.0.0.1" }) })).status).toBe(429);
    } finally {
      real.stop(true);
    }
  });
});

test("GET /healthz", async () => {
  expect(await (await demo().call("/healthz")).json()).toEqual({ ok: true });
});
