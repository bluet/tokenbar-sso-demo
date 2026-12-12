import { describe, expect, test } from "bun:test";
import { decodeSecret, loadConfig, parseOrigin } from "../src/config.ts";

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

  test("PUBLIC_ORIGIN wins; otherwise a hostname audience; otherwise each request's Host", async () => {
    const publicOrigin = async (env: Record<string, string>) => (await loadConfig(env)).config.publicOrigin;
    expect(await publicOrigin({ SERVICE_AUDIENCE: "sso.example.org", PUBLIC_ORIGIN: "https://login.example.org/x" })).toBe("https://login.example.org");
    expect(await publicOrigin({ SERVICE_AUDIENCE: "SSO.Example.org" })).toBe("https://sso.example.org");
    expect(await publicOrigin({})).toBeNull(); // the example audience is not where anyone serves this
    for (const audience of ["cool-service", "urn:tokenbar:sso", "sso.example.org/path", "not a host.example"]) {
      expect(await publicOrigin({ SERVICE_AUDIENCE: audience })).toBeNull();
    }
    await expect(loadConfig({ PUBLIC_ORIGIN: "http://login.example.org" })).rejects.toThrow(/^PUBLIC_ORIGIN must be an https URL/);
  });
});
