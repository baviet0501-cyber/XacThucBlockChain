import { useCallback, useEffect, useRef, useState } from "react";
import type { FactorInfo } from "@blockchain-mfa/shared";

export type FactorListResult = {
  factors: FactorInfo[];
  mfaRequired: boolean;
};

export type EnrollmentFactorView =
  | { kind: "loading" }
  | { kind: "load_error"; message: string }
  | { kind: "enrollment" }
  | { kind: "factor"; factor: FactorInfo };

function errorMessage(cause: unknown): string {
  const apiError = cause as { error?: string };
  if (apiError?.error) return apiError.error;
  return cause instanceof Error ? cause.message : "Unable to load factor status";
}

export function useEnrollmentFactor(
  type: FactorInfo["type"],
  listFactors: () => Promise<FactorListResult>
) {
  const [view, setView] = useState<EnrollmentFactorView>({ kind: "loading" });
  const mounted = useRef(false);
  const latestRequest = useRef(0);

  const reload = useCallback(async () => {
    if (!mounted.current) return;
    const requestId = ++latestRequest.current;
    setView({ kind: "loading" });
    try {
      const result = await listFactors();
      if (!mounted.current || requestId !== latestRequest.current) return;
      const factor = result.factors.find((candidate) => candidate.type === type);
      setView(factor ? { kind: "factor", factor } : { kind: "enrollment" });
    } catch (cause) {
      if (!mounted.current || requestId !== latestRequest.current) return;
      setView({ kind: "load_error", message: errorMessage(cause) });
    }
  }, [listFactors, type]);

  useEffect(() => {
    mounted.current = true;
    void reload();
    return () => {
      mounted.current = false;
      latestRequest.current++;
    };
  }, [reload]);

  const restart = useCallback(() => {
    if (!mounted.current) return;
    latestRequest.current++;
    setView({ kind: "enrollment" });
  }, []);

  return {
    view,
    reload,
    restart,
  };
}
