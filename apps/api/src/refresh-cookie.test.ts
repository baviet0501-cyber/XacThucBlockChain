import { describe, expect, it } from "vitest";
import { clearRefreshCookieValue, refreshCookieValue } from "./refresh-cookie.js";

describe("refresh cookie policy", () => {
  it("uses the narrow refresh endpoint path and strict same-site policy in development", () => {
    const cookie = refreshCookieValue("token value", false);

    expect(cookie).toContain("refreshToken=token%20value");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Path=/v1/auth");
    expect(cookie).toContain("Max-Age=2592000");
    expect(cookie).not.toContain("Secure");
  });

  it("adds Secure in production", () => {
    expect(refreshCookieValue("token", true)).toContain("Secure");
    expect(clearRefreshCookieValue(true)).toContain("Secure");
  });

  it("clears the same narrowly-scoped cookie", () => {
    const cookie = clearRefreshCookieValue(false);
    expect(cookie).toContain("Path=/v1/auth");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Max-Age=0");
    expect(cookie).toContain("Expires=Thu, 01 Jan 1970 00:00:00 GMT");
  });
});
