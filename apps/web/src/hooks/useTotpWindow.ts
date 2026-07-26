import { useEffect, useState } from "react";
import { currentServerTimestep, serverNowMs } from "../lib/serverClock";

const TIMESTEP_MS = 30_000;

export interface TotpWindow {
  /** Whole seconds until the authenticator rolls to its next code. */
  secondsLeft: number;
  /** The RFC 6238 timestep the current code belongs to, on the API's clock. */
  timestep: number;
}

function read(): TotpWindow {
  const now = serverNowMs();
  return {
    secondsLeft: Math.max(0, Math.ceil((TIMESTEP_MS - (now % TIMESTEP_MS)) / 1000)),
    timestep: currentServerTimestep(),
  };
}

/**
 * Tracks the authenticator's 30-second window on the API's clock, not this
 * device's. A browser whose clock is a minute off would otherwise draw a
 * countdown that disagrees with the code the user is looking at and with the
 * window the API will actually check against.
 *
 * Only mount this while a code is being asked for — it ticks every 250 ms so the
 * bar moves smoothly rather than jumping a whole second at a time.
 */
export function useTotpWindow(active = true): TotpWindow {
  const [value, setValue] = useState<TotpWindow>(read);

  useEffect(() => {
    if (!active) return;
    setValue(read());
    const id = window.setInterval(() => setValue(read()), 250);
    return () => window.clearInterval(id);
  }, [active]);

  return value;
}
