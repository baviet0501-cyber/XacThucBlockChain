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

export type EnrollmentFactorFocusRequest = {
  id: number;
  action: "reload" | "restart";
};

type EnrollmentFactorActionOptions = {
  focus?: boolean;
};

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
  const [focusRequest, setFocusRequest] = useState<EnrollmentFactorFocusRequest | null>(null);
  const mounted = useRef(false);
  const latestRequest = useRef(0);
  const focusRequestId = useRef(0);

  const reload = useCallback(async ({ focus = false }: EnrollmentFactorActionOptions = {}) => {
    if (!mounted.current) return;
    const requestId = ++latestRequest.current;
    setFocusRequest(focus ? { id: ++focusRequestId.current, action: "reload" } : null);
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

  const restart = useCallback(({ focus = false }: EnrollmentFactorActionOptions = {}) => {
    if (!mounted.current) return;
    latestRequest.current++;
    setFocusRequest(focus ? { id: ++focusRequestId.current, action: "restart" } : null);
    setView({ kind: "enrollment" });
  }, []);

  return {
    view,
    focusRequest,
    reload,
    restart,
  };
}
