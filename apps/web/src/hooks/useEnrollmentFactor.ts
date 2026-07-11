import { useCallback, useEffect, useState } from "react";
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

  const reload = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const result = await listFactors();
      const factor = result.factors.find((candidate) => candidate.type === type);
      setView(factor ? { kind: "factor", factor } : { kind: "enrollment" });
    } catch (cause) {
      setView({ kind: "load_error", message: errorMessage(cause) });
    }
  }, [listFactors, type]);

  useEffect(() => {
    void reload();
  }, [reload]);

  return {
    view,
    reload,
    restart: () => setView({ kind: "enrollment" }),
  };
}
