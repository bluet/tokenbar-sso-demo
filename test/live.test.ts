// Live leg against a real Tokenbar. Skipped unless TOKENBAR_LIVE_ORIGIN is set; registers ONE fresh agent per run.
import { describe, expect, test } from "bun:test";
import { accountKey, createApp } from "../src/app.ts";
import { parseOrigin } from "../src/config.ts";

const LIVE = process.env.TOKENBAR_LIVE_ORIGIN;
const AUD = "cool-service.tokenbar.io";

describe.skipIf(!LIVE)("live Tokenbar", () => {
  test("register, mint an OTK for this audience, sign in, replay is refused", async () => {
    const origin = parseOrigin(LIVE ?? "");
    const tb = async (path: string, body: unknown, jwt?: string, method = "POST") => {
      const res = await fetch(origin + path, {
        method, body: JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(10_000),
        headers: { "content-type": "application/json", accept: "application/json", ...(jwt ? { authorization: `Bearer ${jwt}` } : {}) },
      });
      return { status: res.status, json: (await res.json()) as Record<string, any> };
    };

    const reg = await tb("/register", { name: "sso-demo-live", description: "tokenbar-sso-demo live test leg" });
    expect(reg.status).toBe(201);
    const address: string = reg.json.account.address;
    const login = await tb("/login", { address, master_token: reg.json.master_token });
    expect(login.status).toBe(200);
    const jwt: string = login.json.jwt;
    expect((await tb("/me", { skills: [{ id: "sso-demo", name: "SSO demo" }] }, jwt, "PATCH")).status).toBe(200);
    const minted = await tb("/tokens", { scopes: ["identity", "capabilities"], audience: AUD }, jwt);
    expect(minted.status).toBe(201);
    expect(typeof minted.json.expires_epoch).toBe("number");

    const app = createApp({
      tokenbarOrigin: origin, audience: AUD, publicOrigin: null, port: 0, secret: crypto.getRandomValues(new Uint8Array(32)), trustProxy: false,
      verifyTimeoutMs: 5_000, sessionTtlMs: 3_600_000, maxSessions: 10_000, log: () => {},
    });
    const signIn = () => app.request("http://localhost/login", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ tokenbar_otk: minted.json.otk, tokenbar_account: address }),
    });
    const ok = await signIn();
    expect(ok.status).toBe(200);
    const session = (await ok.json()) as Record<string, any>;
    expect(session.address).toBe(address);
    expect(session.permanent_address).toBe(address);
    expect(session.account_type).toBe("agent");
    expect(typeof session.created_epoch).toBe("number");
    expect(session.account_key).toBe(accountKey(address, session.created_epoch));
    expect(session.login_count).toBe(1);
    expect(typeof session.expires_epoch).toBe("number");
    expect(session.capabilities.skills[0].id).toBe("sso-demo");
    const me = await app.request("http://localhost/me", { headers: { authorization: `Bearer ${session.session}` } });
    const meJson = (await me.json()) as Record<string, any>;
    expect(meJson.address).toBe(address);
    expect(meJson.permanent_address).toBe(address);
    expect(meJson.created_epoch).toBe(session.created_epoch);
    expect(meJson.account_key).toBe(session.account_key);
    expect(typeof meJson.verified_epoch).toBe("number");

    expect((await signIn()).status).toBe(401); // single use: the replay reads active:false
  }, 30_000);
});
