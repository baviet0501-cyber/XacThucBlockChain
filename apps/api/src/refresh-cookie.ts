import { SESSION_TTL_DAYS } from "@blockchain-mfa/shared";
import { config } from "./config.js";

const refreshCookieName = "refreshToken";
const refreshCookiePath = "/v1/auth";

function cookieAttributes(maxAge: number, secure: boolean): string[] {
  return [
    "HttpOnly",
    `Path=${refreshCookiePath}`,
    "SameSite=Strict",
    `Max-Age=${maxAge}`,
    secure ? "Secure" : "",
  ].filter(Boolean);
}

export function refreshCookieValue(token: string, secure = !config.isDev): string {
  const maxAge = SESSION_TTL_DAYS * 24 * 60 * 60;
  return [
    `${refreshCookieName}=${encodeURIComponent(token)}`,
    ...cookieAttributes(maxAge, secure),
  ].join("; ");
}

export function clearRefreshCookieValue(secure = !config.isDev): string {
  return [
    `${refreshCookieName}=`,
    ...cookieAttributes(0, secure),
    "Expires=Thu, 01 Jan 1970 00:00:00 GMT",
  ].join("; ");
}

export function setRefreshCookie(
  res: { setHeader: (name: string, value: string) => void },
  token: string
): void {
  res.setHeader("Set-Cookie", refreshCookieValue(token));
}

export function clearRefreshCookie(
  res: { setHeader: (name: string, value: string) => void }
): void {
  res.setHeader("Set-Cookie", clearRefreshCookieValue());
}
