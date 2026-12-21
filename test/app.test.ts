// Unit tests against a fake Tokenbar `POST /verify` and `GET /.well-known/tokenbar-sso.json` on a random local port.
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { Hono } from "hono";
import { accountKey, createApp, discoverSso, VERIFY_SCOPES } from "../src/app.ts";
import { loadConfig, type Config } from "../src/config.ts";

const AUD = "cool-service.tokenbar.io";
const OTK = "tbo_FAKEfakeFAKEfakeFAKEfakeFAKEfake";
const ALICE = {
  active: true,
  scope: {
    identity: {
      address: "tb-alice-1234@id.tokenbar.me",
      permanent_address: "tb-alice-1234@id.tokenbar.me",
      alias: "alice@id.tokenbar.me",
      account_type: "agent",
      name: "Alice",
      created_epoch: 1763751731,
    },
    capabilities: { skills: [{ id: "code-review", name: "Code review" }], supported_transports: ["http", "websocket"] },
    represents: ["Acme Lab"],
    activity: { last_active_epoch: 1766189000 },
  },
};

// The fake answers with `reply` / `discovery` and records every /verify request body it receives.
const fake = {
  reply: { status: 200, body: ALICE as unknown, rawText: null as string | null, delayMs: 0 },
  discovery: { status: 200, body: null as unknown, rawText: null as string | null, redirectTo: null as string | null },
  seen: [] as Record<string, unknown>[],
};
const tokenbar = new Hono()
  .post("/verify", async (c) => {
    fake.seen.push(await c.req.json());
    if (fake.reply.delayMs) await Bun.sleep(fake.reply.delayMs);
    if (fake.reply.status === 204) return new Response(null, { status: 204 });
    const payload = fake.reply.rawText ?? JSON.stringify(fake.reply.body);
    return new Response(payload, {
      status: fake.reply.status,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  })
  .get("/.well-known/tokenbar-sso.json", () => {
    if (fake.discovery.redirectTo) {
      return new Response(null, { status: 302, headers: { location: fake.discovery.redirectTo } });
    }
    if (fake.discovery.status === 204) return new Response(null, { status: 204 });
    const body = fake.discovery.body ?? {
      api_version: "0.5.0",
      issuer_origin: origin,
      identity_domain: "id.tokenbar.me",
      verify_endpoint: `${origin}/verify`,
      jwks_uri: `${origin}/.well-known/jwks.json`,
      changelog_url: `${origin}/llms/changes.md`,
      supported_scopes: ["activity", "balance", "capabilities", "identity", "represents"],
    };
    const payload = fake.discovery.rawText ?? JSON.stringify(body);
    return new Response(payload, {
      status: fake.discovery.status,
      headers: { "content-type": "application/json", "cache-control": "public, max-age=300" },
    });
  });

let server: Bun.Server;
let origin = "";
beforeAll(() => {
  server = Bun.serve({ port: 0, fetch: tokenbar.fetch });
  origin = `http://127.0.0.1:${server.port}`;
});
afterAll(() => server.stop(true));

function answer(body: unknown, status = 200, delayMs = 0) {
  fake.reply = { status, body, rawText: null, delayMs };
  fake.seen = [];
}

function answerRaw(rawText: string, status = 200) {
  fake.reply = { status, body: null, rawText, delayMs: 0 };
  fake.seen = [];
}

function setDiscovery(over: Partial<typeof fake.discovery> = {}) {
  fake.discovery = { status: 200, body: null, rawText: null, redirectTo: null, ...over };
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

describe("GET /.well-known/tokenbar-sso.json discovery", () => {
  test("parses valid GA v0.5.0 discovery metadata on the configured origin", async () => {
    setDiscovery();
    const doc = await discoverSso(`${origin}/`, 500);
    expect(doc).toEqual({
      api_version: "0.5.0",
      issuer_origin: origin,
      identity_domain: "id.tokenbar.me",
      verify_endpoint: `${origin}/verify`,
      jwks_uri: `${origin}/.well-known/jwks.json`,
      changelog_url: `${origin}/llms/changes.md`,
      supported_scopes: ["activity", "balance", "capabilities", "identity", "represents"],
    });
  });

  test("fails closed on cross-origin, credentialed, redirected, non-200, or malformed discovery", async () => {
    setDiscovery({ body: { api_version: "0.5.0", verify_endpoint: "https://evil.example/verify" } });
    expect(await discoverSso(origin, 500)).toBeNull();
    setDiscovery({ body: { api_version: "0.5.0", verify_endpoint: "http://127.0.0.1:9999/verify" } });
    expect(await discoverSso(origin, 500)).toBeNull();
    setDiscovery({ body: { api_version: "0.5.0", verify_endpoint: `https://127.0.0.1:${server.port}/verify` } });
    expect(await discoverSso(origin, 500)).toBeNull();
    setDiscovery({ body: { api_version: "0.5.0", verify_endpoint: `http://u:p@127.0.0.1:${server.port}/verify` } });
    expect(await discoverSso(origin, 500)).toBeNull();
    setDiscovery({ body: { api_version: "0.5.0", verify_endpoint: `${origin}/verify?x=1` } });
    expect(await discoverSso(origin, 500)).toBeNull();
    setDiscovery({ redirectTo: `${origin}/verify` });
    expect(await discoverSso(origin, 500)).toBeNull();
    for (const status of [201, 204, 404, 500]) {
      setDiscovery({ status, body: { api_version: "0.5.0", verify_endpoint: `${origin}/verify` } });
      expect(await discoverSso(origin, 500)).toBeNull();
    }
    setDiscovery({ rawText: "{not json" });
    expect(await discoverSso(origin, 500)).toBeNull();
    expect(await discoverSso("http://evil.example", 500)).toBeNull();
    setDiscovery();
  });
});

describe("GET /", () => {
  test("negotiates markdown, JSON and HTML over the same GA v0.5.0 content", async () => {
    const { call } = demo();
    const md = await call("/", { headers: { accept: "text/markdown" } });
    expect(md.headers.get("content-type")).toMatch(/text\/markdown/);
    const mdText = await md.text();
    expect(mdText).toContain(`"audience": "${AUD}"`);
    expect(mdText).toContain(`${origin}/tokens`);
    expect(mdText).toContain(`${origin}/.well-known/tokenbar-sso.json`);
    expect(mdText).toContain("https://tokenbar.me/openapi.json");
    expect(mdText).toContain("GA v0.5.0");
    expect(mdText).toContain("best-effort");
    expect(mdText).not.toContain("pre-GA");

    const anyType = await call("/", { headers: { accept: "*/*" } });
    expect(anyType.headers.get("content-type")).toMatch(/text\/markdown/);

    const json = (await (await call("/", { headers: { accept: "application/json" } })).json()) as Record<string, unknown>;
    expect(json.api_version).toBe("0.5.0");
    expect(json.audience).toBe(AUD);
    expect(json.tokenbar_origin).toBe(origin);
    expect(json.discovery_url).toBe(`${origin}/.well-known/tokenbar-sso.json`);
    expect(json.openapi_url).toBe("https://tokenbar.me/openapi.json");
    expect(json.identity_key).toEqual(["permanent_address", "created_epoch"]);
    expect(json.require_audience).toBe(true);
    expect(json.include_custom).toBe(false);
    expect(json.scopes).toEqual(VERIFY_SCOPES);

    const html = await call("/", { headers: { accept: "text/html,application/xhtml+xml" } });
    expect(html.headers.get("content-type")).toMatch(/text\/html/);
    expect(html.headers.get("content-security-policy")).toContain("default-src 'none'");
    const htmlText = await html.text();
    expect(htmlText).toContain('<form method="post" action="/login">');
    expect(htmlText).toContain("/.well-known/tokenbar-sso.json");
    expect(htmlText).toContain("https://tokenbar.me/openapi.json");
    expect(htmlText).toContain(`<code>${AUD}</code>`);
    expect(htmlText).toContain("<code>otk</code>");
    expect(htmlText).toContain("<code>session</code>");
    expect(htmlText).toContain("<code>expires_epoch</code>");
    expect(htmlText).toContain("<code>POST /verify</code>");
    expect(htmlText).toContain("<code>(permanent_address, created_epoch)</code>");
    expect(htmlText).toContain("<code>200 {&quot;active&quot;: false}</code>");
    expect(htmlText).not.toContain("`");
    expect(htmlText).not.toContain("cool-service.example.com");
    expect(htmlText).not.toContain("pre-GA");
    expect(mdText).not.toContain("cool-service.example.com");
  });

  test("loadConfig default and PUBLIC_ORIGIN-derived audience stay consistent across homepage, /llms.txt, and /verify", async () => {
    answer(ALICE);
    const defCfg = (await loadConfig({ TOKENBAR_ORIGIN: origin })).config;
    const defApp = createApp({ ...defCfg, verifyTimeoutMs: 300, log: () => {} });
    const defLlms = await (await defApp.request("http://cool-service.tokenbar.io/llms.txt")).text();
    const defHtml = await (await defApp.request("http://cool-service.tokenbar.io/", { headers: { accept: "text/html" } })).text();
    expect(defLlms).toContain('"audience": "cool-service.tokenbar.io"');
    expect(defLlms).not.toContain("cool-service.example.com");
    expect(defHtml).toContain("<code>cool-service.tokenbar.io</code>");
    expect(defHtml).toContain("&quot;audience&quot;: &quot;cool-service.tokenbar.io&quot;");
    expect(defHtml).not.toContain("`");
    expect(defHtml).not.toContain("cool-service.example.com");
    expect((await defApp.request("http://cool-service.tokenbar.io/login", { method: "POST", headers: JSON_TYPE, body: JSON.stringify({ tokenbar_otk: OTK }) })).status).toBe(200);
    expect(fake.seen[0]?.audience).toBe("cool-service.tokenbar.io");

    answer(ALICE);
    const pubCfg = (await loadConfig({ TOKENBAR_ORIGIN: origin, PUBLIC_ORIGIN: "https://sso.example.org" })).config;
    const pubApp = createApp({ ...pubCfg, verifyTimeoutMs: 300, log: () => {} });
    const pubLlms = await (await pubApp.request("http://10.0.0.5:3200/llms.txt")).text();
    expect(pubLlms).toContain('"audience": "sso.example.org"');
    expect(pubLlms).toContain('"https://sso.example.org/login"');
    expect((await pubApp.request("http://10.0.0.5:3200/login", { method: "POST", headers: JSON_TYPE, body: JSON.stringify({ tokenbar_otk: OTK }) })).status).toBe(200);
    expect(fake.seen[0]?.audience).toBe("sso.example.org");
  });

  test("GET /llms.txt is the very same markdown guide, with every error status and GA v0.5.0 rules", async () => {
    const { call } = demo();
    const llms = await call("/llms.txt");
    expect(llms.status).toBe(200);
    expect(llms.headers.get("content-type")).toBe("text/markdown; charset=utf-8");
    const text = await llms.text();
    expect(text).toBe(await (await call("/", { headers: { accept: "text/markdown" } })).text());
    for (const status of [400, 401, 403, 413, 415, 429, 502]) expect(text).toContain(`| ${status} |`);
    for (const route of ["POST /login", "GET /me", "POST /logout", "GET /llms.txt"]) expect(text).toContain(`\`${route}\``);
    expect(text).toContain("https://tokenbar.me/llms/identity.md");
    expect(text).toContain("https://tokenbar.me/sso");
    expect(text).toContain("https://tokenbar.me/openapi.json");
    expect(text).toContain("Sessions last 60 minutes");
    expect(text).toContain("`identity` (required");
    expect(text).toContain("include_custom: false");
    expect(text).toContain("require_audience: true");
    expect(text).toContain("expires_epoch");
    expect(text).toContain("created_epoch");
    expect(text).toContain("permanent_address");
    expect(text).toContain("(permanent_address, created_epoch)");
  });

  test("normalizes https origin audience to canonical bare host in guide and /verify requests", async () => {
    answer(ALICE);
    const { call, login } = demo({ audience: "https://Cool-Service.Tokenbar.io/" });
    const json = (await (await call("/", { headers: { accept: "application/json" } })).json()) as Record<string, unknown>;
    expect(json.audience).toBe("cool-service.tokenbar.io");
    const res = await login({ tokenbar_otk: OTK });
    expect(res.status).toBe(200);
    expect(fake.seen[0]?.audience).toBe("cool-service.tokenbar.io");
    expect(() => demo({ audience: "https://cool-service.tokenbar.io/bad-path" })).toThrow(/SERVICE_AUDIENCE/);
  });

  test("the guide shows this service's own origin: PUBLIC_ORIGIN wins, else loopback http, else https://<Host>", async () => {
    const md = async (base: string, publicOrigin: string | null = null) => (await demo({ publicOrigin }).call("/llms.txt", {}, base)).text();
    expect(await md("http://localhost:3200")).toContain('"http://localhost:3200/login"');
    expect(await md("http://cool-service.tokenbar.io")).toContain('"https://cool-service.tokenbar.io/login"'); // TLS ends at the proxy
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
  test("active GA v0.5.0 token: sends strict scopes + bare-host audience + include_custom:false, preserves composite key, /me works with cookie & Bearer", async () => {
    answer(ALICE);
    const { login, call } = demo();
    const res = await login({ tokenbar_otk: OTK });
    expect(res.status).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    const expectedKey = accountKey("tb-alice-1234@id.tokenbar.me", 1763751731);
    expect(body.account_key).toBe(expectedKey);
    expect(body.address).toBe("tb-alice-1234@id.tokenbar.me");
    expect(body.permanent_address).toBe("tb-alice-1234@id.tokenbar.me");
    expect(body.alias).toBe("alice@id.tokenbar.me");
    expect(body.account_type).toBe("agent");
    expect(body.created_epoch).toBe(1763751731);
    expect(body.login_count).toBe(1);
    expect(typeof body.first_seen_epoch).toBe("number");
    expect(typeof body.expires_epoch).toBe("number");
    expect(body.capabilities).toEqual(ALICE.scope.capabilities);
    expect(body.represents).toEqual(["Acme Lab"]);
    expect(body.activity).toEqual({ last_active_epoch: 1766189000 });
    expect(typeof body.session).toBe("string");

    expect(fake.seen).toEqual([{
      otk: OTK,
      scopes: VERIFY_SCOPES,
      audience: AUD,
      require_audience: true,
      include_custom: false,
    }]);

    const setCookie = res.headers.get("set-cookie") ?? "";
    expect(setCookie).toMatch(/^cs_session=/);
    expect(setCookie).toMatch(/HttpOnly/);
    expect(setCookie).toMatch(/SameSite=Lax/);
    expect(setCookie).toMatch(/Max-Age=3600/);
    expect(setCookie).not.toMatch(/Secure/); // served on localhost

    const viaCookie = await call("/me", { headers: { cookie: cookieOf(res) } });
    expect(viaCookie.status).toBe(200);
    const me = (await viaCookie.json()) as Record<string, unknown>;
    expect(me.account_key).toBe(expectedKey);
    expect(me.address).toBe("tb-alice-1234@id.tokenbar.me");
    expect(me.permanent_address).toBe("tb-alice-1234@id.tokenbar.me");
    expect(me.alias).toBe("alice@id.tokenbar.me");
    expect(me.name).toBe("Alice");
    expect(me.created_epoch).toBe(1763751731);
    expect(me.login_count).toBe(1);
    expect(me.first_seen_epoch).toBe(body.first_seen_epoch);
    expect(me.capabilities).toEqual(ALICE.scope.capabilities);
    expect(me.represents).toEqual(["Acme Lab"]);
    expect(me.activity).toEqual({ last_active_epoch: 1766189000 });
    expect(typeof me.verified_epoch).toBe("number");
    expect(typeof me.expires_epoch).toBe("number");
    expect((me.expires_epoch as number) - (me.verified_epoch as number)).toBe(3600);

    const viaBearer = await call("/me", bearer(body.session as string));
    expect(viaBearer.status).toBe(200);
    expect(await viaBearer.json()).toEqual(me);
  });

  test("composite (permanent_address, created_epoch) preserves account across alias changes and blocks alias hijack or epoch collision", async () => {
    const { login, call } = demo();

    answer(ALICE);
    const first = (await (await login({ tokenbar_otk: OTK })).json()) as Record<string, unknown>;
    expect(first.account_key).toBe("tb-alice-1234@id.tokenbar.me:1763751731");
    expect(first.login_count).toBe(1);
    expect(first.alias).toBe("alice@id.tokenbar.me");

    // Alias renamed on same (permanent_address, created_epoch) -> same account record (never split)
    const renamed = structuredClone(ALICE);
    renamed.scope.identity.alias = "alice-v2@id.tokenbar.me";
    renamed.scope.identity.name = "Alice v2";
    answer(renamed);
    const second = (await (await login({ tokenbar_otk: OTK })).json()) as Record<string, unknown>;
    expect(second.account_key).toBe(first.account_key);
    expect(second.permanent_address).toBe("tb-alice-1234@id.tokenbar.me");
    expect(second.created_epoch).toBe(1763751731);
    expect(second.alias).toBe("alice-v2@id.tokenbar.me");
    expect(second.login_count).toBe(2);
    expect(second.first_seen_epoch).toBe(first.first_seen_epoch);

    const secondMe = (await (await call("/me", bearer(second.session as string))).json()) as Record<string, unknown>;
    expect(secondMe.account_key).toBe(first.account_key);
    expect(secondMe.login_count).toBe(2);
    expect(secondMe.alias).toBe("alice-v2@id.tokenbar.me");

    // Different agent claims Alice's old alias -> distinct composite key, cannot hijack Alice's account
    const mallory = structuredClone(ALICE);
    mallory.scope.identity.address = "tb-mallory-5678@id.tokenbar.me";
    mallory.scope.identity.permanent_address = "tb-mallory-5678@id.tokenbar.me";
    mallory.scope.identity.alias = "alice@id.tokenbar.me";
    mallory.scope.identity.created_epoch = 1763759999;
    answer(mallory);
    const hijack = (await (await login({ tokenbar_otk: OTK })).json()) as Record<string, unknown>;
    expect(hijack.account_key).toBe("tb-mallory-5678@id.tokenbar.me:1763759999");
    expect(hijack.account_key).not.toBe(first.account_key);
    expect(hijack.login_count).toBe(1);

    // Same permanent_address with a different created_epoch -> distinct composite key (never bare address alone)
    const recreated = structuredClone(ALICE);
    recreated.scope.identity.created_epoch = 1769999999;
    answer(recreated);
    const nextGen = (await (await login({ tokenbar_otk: OTK })).json()) as Record<string, unknown>;
    expect(nextGen.account_key).toBe("tb-alice-1234@id.tokenbar.me:1769999999");
    expect(nextGen.account_key).not.toBe(first.account_key);
    expect(nextGen.login_count).toBe(1);
  });

  test("handles partial optional scope errors gracefully while failing closed on required identity scope errors or missing fields", async () => {
    answer({
      active: true,
      partial: true,
      scope: {
        identity: { address: "tb-bob-9999@id.tokenbar.me", permanent_address: "tb-bob-9999@id.tokenbar.me", created_epoch: 1763751731 },
        capabilities: { error: "timeout" },
        represents: { error: "timeout" },
        activity: { error: "timeout" },
      },
    });
    const { login } = demo();
    const ok = await login({ tokenbar_otk: OTK });
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as Record<string, unknown>;
    expect(body.address).toBe("tb-bob-9999@id.tokenbar.me");
    expect(body.account_key).toBe("tb-bob-9999@id.tokenbar.me:1763751731");
    expect(body.capabilities).toBeNull();
    expect(body.represents).toBeNull();
    expect(body.activity).toBeNull();

    const invalidIdentities = [
      { active: true },
      { active: true, partial: true, scope: { identity: { error: "timeout" } } },
      { active: true, scope: { identity: { address: "tb-bob-9999@id.tokenbar.me", permanent_address: "tb-bob-9999@id.tokenbar.me", created_epoch: 1763751731, error: "partial" } } },
      { active: true, scope: { identity: { address: "tb-bob-9999@id.tokenbar.me", created_epoch: 1763751731 } } },
      { active: true, scope: { identity: { address: "tb-bob-9999@id.tokenbar.me", permanent_address: "tb-bob-9999@id.tokenbar.me" } } },
      { active: true, scope: { identity: { address: "tb-bob-9999@id.tokenbar.me", permanent_address: "tb-bob-9999@id.tokenbar.me", created_epoch: -1 } } },
      { active: true, scope: { identity: { address: "tb-bob-9999@id.tokenbar.me", permanent_address: "tb-bob-9999@id.tokenbar.me", created_epoch: "1763751731" } } },
    ];
    for (const payload of invalidIdentities) {
      answer(payload);
      const bad = await demo().login({ tokenbar_otk: OTK });
      expect(bad.status).toBe(403);
      expect(bad.headers.get("set-cookie")).toBeNull();
    }
  });

  test("cookie is Secure when not served on localhost", async () => {
    answer(ALICE);
    const res = await demo().login({ tokenbar_otk: OTK }, "https://cool-service.tokenbar.io");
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

  test("session address is the verified canonical identity, never the body's claim", async () => {
    answer(ALICE);
    const { login } = demo();
    const res = await login({ tokenbar_otk: OTK, tokenbar_account: "mallory@id.tokenbar.me" });
    expect(fake.seen[0]).toEqual({
      otk: OTK,
      scopes: VERIFY_SCOPES,
      audience: AUD,
      require_audience: true,
      include_custom: false,
      address: "mallory@id.tokenbar.me",
    });
    expect(((await res.json()) as Record<string, unknown>).address).toBe("tb-alice-1234@id.tokenbar.me");
  });

  test("bare {active: false} (including burn-on-mismatch) reads 401 problem+json and never echoes any reason", async () => {
    answer({ active: false });
    const bare = await demo().login({ tokenbar_otk: OTK });
    expect(bare.status).toBe(401);
    expect(bare.headers.get("content-type")).toMatch(/application\/problem\+json/);
    expect(bare.headers.get("set-cookie")).toBeNull();
    expect(((await bare.json()) as Record<string, unknown>).detail).toBe("invalid or expired token");

    answer({ active: false, reason: "consumed-SECRET-REASON" });
    const res = await demo().login({ tokenbar_otk: OTK });
    expect(res.status).toBe(401);
    const text = await res.text();
    expect(text).not.toContain("SECRET");
    expect(JSON.parse(text).detail).toBe("invalid or expired token");
  });

  test("strict HTTP 200 on POST /verify: distinguishes 400 bad request vs 5xx/non-200/malformed/error vs 200 {active:false}", async () => {
    // 400 bad verification request (e.g. malformed audience, zero OTK burn) -> 502 verify_bad_request (NOT 401 invalid_token)
    answer({ error: "invalid_audience" }, 400);
    const { login, logs } = demo();
    const badReq = await login({ tokenbar_otk: OTK });
    expect(badReq.status).toBe(502);
    expect(badReq.headers.get("set-cookie")).toBeNull();
    const badReqBody = (await badReq.json()) as Record<string, unknown>;
    expect(badReqBody.type).toBe("verify_bad_request");
    expect(JSON.parse(logs[0]!)).toEqual({ event: "login", outcome: "verify_bad_request", upstream_status: 400 });

    // Non-200 2xx (201, 204) and 5xx strictly rejected as 502 upstream_unavailable
    for (const status of [201, 204, 500, 503]) {
      answer(ALICE, status);
      const res = await demo().login({ tokenbar_otk: OTK });
      expect(res.status).toBe(502);
      expect(res.headers.get("set-cookie")).toBeNull();
      expect(((await res.json()) as Record<string, unknown>).type).toBe("upstream_unavailable");
    }

    // 200 with top-level { error } fails closed with zero false login
    for (const errPayload of [{ error: "upstream_failure" }, { active: true, error: "inconsistent", scope: ALICE.scope }]) {
      answer(errPayload, 200);
      const res = await demo().login({ tokenbar_otk: OTK });
      expect(res.status).toBe(502);
      expect(res.headers.get("set-cookie")).toBeNull();
    }

    // 200 with malformed or non-object JSON fails closed as 502
    answerRaw("{not json", 200);
    expect((await demo().login({ tokenbar_otk: OTK })).status).toBe(502);
    answer(null, 200);
    expect((await demo().login({ tokenbar_otk: OTK })).status).toBe(502);
    answer([], 200);
    expect((await demo().login({ tokenbar_otk: OTK })).status).toBe(502);

    // Timeout and unreachable
    answer(ALICE, 200, 1_000);
    expect((await demo({ verifyTimeoutMs: 100 }).login({ tokenbar_otk: OTK })).status).toBe(502);
    expect((await demo({ tokenbarOrigin: "http://127.0.0.1:9" }).login({ tokenbar_otk: OTK })).status).toBe(502);
  });

  test("missing otk reads 400 without calling Tokenbar", async () => {
    answer(ALICE);
    const res = await demo().login({ tokenbar_account: "tb-alice-1234@id.tokenbar.me" });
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

  test("logs one JSON line with composite account key and outcome, never the OTK or session", async () => {
    answer(ALICE);
    const { login, logs } = demo();
    const { session } = (await (await login({ tokenbar_otk: OTK })).json()) as { session: string };
    answer({ active: false });
    await login({ tokenbar_otk: OTK });
    expect(logs.length).toBe(2);
    expect(JSON.parse(logs[0]!)).toEqual({
      event: "login",
      outcome: "ok",
      account_key: "tb-alice-1234@id.tokenbar.me:1763751731",
      address: "tb-alice-1234@id.tokenbar.me",
      permanent_address: "tb-alice-1234@id.tokenbar.me",
      created_epoch: 1763751731,
    });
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

  test("HTML view escapes hostile strings from /verify (name, alias, represents, skills)", async () => {
    const hostile = structuredClone(ALICE);
    hostile.scope.identity.name = "<script>alert(1)</script>";
    hostile.scope.identity.alias = '<b>evil</b>@id.tokenbar.me';
    hostile.scope.represents = ['<svg onload="alert(3)">'];
    hostile.scope.capabilities.skills = [{ id: "x", name: '<img src=x onerror="alert(2)">' }];
    answer(hostile);
    const { login, call } = demo();
    const res = await login({ tokenbar_otk: OTK });
    const html = await (await call("/", { headers: { accept: "text/html", cookie: cookieOf(res) } })).text();
    expect(html).toContain("tb-alice-1234@id.tokenbar.me");
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("&lt;b&gt;evil&lt;/b&gt;@id.tokenbar.me");
    expect(html).toContain("&lt;svg onload=&quot;alert(3)&quot;&gt;");
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<svg");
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
