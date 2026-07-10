import { useCallback, useEffect, useState } from "react";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { factorApi } from "../api";
import { deriveWalletMfaState } from "../wallet/factorState";

export function useWalletMfaFactorState() {
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(false);
    try {
      const response = await factorApi.list();
      setFactors(response.factors);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void reload();
  }, [reload]);

  return {
    factors,
    state: deriveWalletMfaState(factors),
    loading,
    error,
    reload,
  };
}
