import { describe, expect, it } from "vitest";
import { clientIp, clientUserAgent, requestContextHashes } from "./request-context.js";
import { sha256Hex } from "./security.js";

function req(ip?: string, userAgent?: string) {
  return { ip, get: (name: string) => (name === "user-agent" ? userAgent : undefined) };
}

describe("request context", () => {
  it("substitutes the shared placeholder for a missing or empty value", () => {
    expect(clientIp(req(undefined))).toBe("unknown");
    expect(clientIp(req(""))).toBe("unknown");
    expect(clientUserAgent(req("1.2.3.4", undefined))).toBe("unknown");
    expect(clientUserAgent(req("1.2.3.4", ""))).toBe("unknown");
  });

  it("passes real values through untouched", () => {
    // Five suites pin sha256("::ffff:127.0.0.1") as the expected hash under
    // supertest, so the helper must not normalize a present address.
    expect(clientIp(req("::ffff:127.0.0.1"))).toBe("::ffff:127.0.0.1");
    expect(clientUserAgent(req("1.2.3.4", "agent"))).toBe("agent");
  });

  it("hashes the placeholder rather than the empty string", () => {
    // The empty-string fallback was the whole defect: sha256("") is truthy, so
    // it survived every non-empty check while matching nothing.
    expect(requestContextHashes(req(undefined, undefined))).toEqual({
      ipHash: sha256Hex("unknown"),
      userAgentHash: sha256Hex("unknown"),
    });
    expect(sha256Hex("")).not.toBe(sha256Hex("unknown"));
  });
});
