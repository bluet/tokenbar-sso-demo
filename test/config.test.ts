import { describe, expect, test } from "bun:test";
import { decodeSecret, loadConfig, parseAudience, parseOrigin } from "../src/config.ts";

const messageOf = (fn: () => unknown) => {
  try { fn(); } catch (err) { return (err as Error).message; }
  return "";
};

describe("parseOrigin", () => {
  test("accepts https and normalizes to the bare origin", () => {
    expect(parseOrigin("https://tokenbar.me/")).toBe("https://tokenbar.me");
    expect(parseOrigin("https://tokenbar.example/some/path")).toBe("https://tokenbar.example");
  });

  test("names the variable but never echoes the rejected value", () => {
    for (const raw of ["http://admin:hunter2@tokenbar.example", "hunter2 is not a URL", "ftp://hunter2.example", ""]) {
      const message = messageOf(() => parseOrigin(raw, "PUBLIC_ORIGIN"));
      expect(message).toMatch(/^PUBLIC_ORIGIN must be an https URL/);
      expect(message).not.toContain("hunter2");
    }
    expect(messageOf(() => parseOrigin("nope"))).toMatch(/^TOKENBAR_ORIGIN/);
  });

  test("accepts plain http only for localhost and 127.0.0.1", () => {
    expect(parseOrigin("http://localhost:3000")).toBe("http://localhost:3000");
    expect(parseOrigin("http://127.0.0.1")).toBe("http://127.0.0.1");
    expect(() => parseOrigin("http://tokenbar.me")).toThrow(/https/);
    expect(() => parseOrigin("http://localhost.evil.example")).toThrow(/https/);
    expect(() => parseOrigin("ftp://tokenbar.me")).toThrow(/https/);
  });
});

describe("parseAudience", () => {
  test("normalizes bare hostnames and https origins to canonical lowercase bare host", () => {
    expect(parseAudience("cool-service.tokenbar.io")).toBe("cool-service.tokenbar.io");
    expect(parseAudience("  SSO.Example.ORG  ")).toBe("sso.example.org");
    expect(parseAudience("sso.example.org:443")).toBe("sso.example.org");
    expect(parseAudience("sso.example.org:8443")).toBe("sso.example.org:8443");
    expect(parseAudience("https://SSO.Example.org")).toBe("sso.example.org");
    expect(parseAudience("https://cool-service.tokenbar.io/")).toBe("cool-service.tokenbar.io");
    expect(parseAudience("https://sso.example.org:443/")).toBe("sso.example.org");
    expect(parseAudience("https://sso.example.org:8443/")).toBe("sso.example.org:8443");
    expect(parseAudience("localhost")).toBe("localhost");
    expect(parseAudience("localhost:3200")).toBe("localhost:3200");
    expect(parseAudience("http://localhost:3200/")).toBe("localhost:3200");
    expect(parseAudience("http://127.0.0.1:3200")).toBe("127.0.0.1:3200");
  });

  test("rejects malformed audiences without echoing the rejected value", () => {
    const secret = ["hunt", "er2"].join("");
    const bad = [
      "",
      "   ",
      "cool-service",
      "urn:tokenbar:sso",
      "sso.example.org/path",
      "https://sso.example.org/path",
      "https://sso.example.org//",
      "https://sso.example.org?a=1",
      "https://sso.example.org#frag",
      `https://admin:${secret}@sso.example.org`,
      "http://sso.example.org",
      "http://localhost.evil.example",
      "ftp://sso.example.org",
      "not a host.example",
      "bad..example.com",
      "-bad.example.com",
      "example.com.",
      "sso.example.org:",
      "https://sso.example.org:/",
      "sso.example.org:0",
      "192.168.1.1",
      secret,
    ];
    for (const raw of bad) {
      const message = messageOf(() => parseAudience(raw, "SERVICE_AUDIENCE"));
      expect(message).toMatch(/^SERVICE_AUDIENCE must be a valid bare hostname or https origin/);
      expect(message).not.toContain(secret);
    }
  });
});

describe("decodeSecret", () => {
  test("accepts 32 bytes as hex or base64", () => {
    expect(decodeSecret("ab".repeat(32) + "\n").length).toBe(32);
    expect(decodeSecret(btoa("x".repeat(32))).length).toBe(32);
  });

  test("rejects short or undecodable secrets", () => {
    expect(() => decodeSecret("ab".repeat(31))).toThrow(/32 bytes/);
    expect(() => decodeSecret(btoa("short"))).toThrow(/32 bytes/);
    expect(() => decodeSecret("not base64 at all!!")).toThrow(/32 bytes/);
  });
});

describe("loadConfig", () => {
  test("boots on a production-style env that sets no PUBLIC_ORIGIN", async () => {
    const { config, ephemeral } = await loadConfig({ TOKENBAR_ORIGIN: "https://tokenbar.me", SERVICE_AUDIENCE: "sso.example.org", PORT: "3200", TRUST_PROXY: "1" });
    expect(config.tokenbarOrigin).toBe("https://tokenbar.me");
    expect(config.audience).toBe("sso.example.org");
    expect(config.publicOrigin).toBe("https://sso.example.org"); // derived from the audience
    expect(config.port).toBe(3200);
    expect(config.trustProxy).toBe(true);
    expect(ephemeral).toBe(true);
  });

  test("normalizes https origin SERVICE_AUDIENCE consistently with bare host", async () => {
    const fromOrigin = (await loadConfig({ SERVICE_AUDIENCE: "https://Cool-Service.Tokenbar.io/" })).config;
    const fromHost = (await loadConfig({ SERVICE_AUDIENCE: "cool-service.tokenbar.io" })).config;
    expect(fromOrigin.audience).toBe("cool-service.tokenbar.io");
    expect(fromOrigin.publicOrigin).toBe("https://cool-service.tokenbar.io");
    expect(fromOrigin.audience).toBe(fromHost.audience);
    expect(fromOrigin.publicOrigin).toBe(fromHost.publicOrigin);
  });

  test("PUBLIC_ORIGIN wins; otherwise an explicit non-loopback hostname audience; otherwise each request's Host", async () => {
    const publicOrigin = async (env: Record<string, string>) => (await loadConfig(env)).config.publicOrigin;
    expect(await publicOrigin({ SERVICE_AUDIENCE: "sso.example.org", PUBLIC_ORIGIN: "https://login.example.org/x" })).toBe("https://login.example.org");
    expect(await publicOrigin({ SERVICE_AUDIENCE: "SSO.Example.org" })).toBe("https://sso.example.org");
    expect(await publicOrigin({ SERVICE_AUDIENCE: "cool-service.tokenbar.io" })).toBe("https://cool-service.tokenbar.io");
    expect(await publicOrigin({})).toBeNull(); // default audience does not force publicOrigin so local Host works
    expect(await publicOrigin({ SERVICE_AUDIENCE: "http://localhost:3200" })).toBeNull(); // loopback derives http://<Host>
    await expect(loadConfig({ PUBLIC_ORIGIN: "http://login.example.org" })).rejects.toThrow(/^PUBLIC_ORIGIN must be an https URL/);
  });

  test("defaults SERVICE_AUDIENCE to PUBLIC_ORIGIN host when set, otherwise cool-service.tokenbar.io", async () => {
    const fallback = (await loadConfig({})).config;
    expect(fallback.audience).toBe("cool-service.tokenbar.io");
    expect(fallback.publicOrigin).toBeNull();

    const fromPublic = (await loadConfig({ PUBLIC_ORIGIN: "https://SSO.Example.org/path" })).config;
    expect(fromPublic.audience).toBe("sso.example.org");
    expect(fromPublic.publicOrigin).toBe("https://sso.example.org");

    const fromLoopbackPublic = (await loadConfig({ PUBLIC_ORIGIN: "http://localhost:3200" })).config;
    expect(fromLoopbackPublic.audience).toBe("localhost:3200");
    expect(fromLoopbackPublic.publicOrigin).toBe("http://localhost:3200");
  });

  test("rejects malformed SERVICE_AUDIENCE at startup", async () => {
    for (const audience of ["", "cool-service", "urn:tokenbar:sso", "sso.example.org/path", "not a host.example", "http://sso.example.org"]) {
      await expect(loadConfig({ SERVICE_AUDIENCE: audience })).rejects.toThrow(/^SERVICE_AUDIENCE must be a valid bare hostname or https origin/);
    }
  });
});
