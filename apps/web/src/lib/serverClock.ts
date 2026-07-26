/**
 * Tracks the offset between the API's clock and this device's clock.
 *
 * Three clocks participate in zkAuth: the phone running the authenticator, this
 * browser, and the API. Proof timesteps are verified against the API's clock,
 * so every browser-derived timestep must come from here rather than Date.now()
 * — otherwise a skewed device clock turns valid codes into "invalid code"
 * failures. Responses that carry a `serverTime` field update the offset via the
 * central sniff in `api.ts`; with no observation yet the offset is zero and the
 * local clock is used unchanged.
 */

const TIMESTEP_MS = 30_000;

let skewMs = 0;

export function noteServerTime(iso: unknown): void {
  if (typeof iso !== "string") return;
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return;
  skewMs = parsed - Date.now();
}

/** Milliseconds since epoch according to the API's clock. */
export function serverNowMs(): number {
  return Date.now() + skewMs;
}

/** The 30-second RFC 6238 timestep according to the API's clock. */
export function currentServerTimestep(): number {
  return Math.floor(serverNowMs() / TIMESTEP_MS);
}

export function serverSkewMs(): number {
  return skewMs;
}
