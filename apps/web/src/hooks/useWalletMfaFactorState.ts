import { useCallback, useEffect, useRef, useState } from "react";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { factorApi } from "../api";
import { deriveWalletMfaState } from "../wallet/factorState";

export function useWalletMfaFactorState() {
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const requestIdRef = useRef(0);

  const reload = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setError(false);
    try {
      const response = await factorApi.list();
      if (requestId === requestIdRef.current) {
        setFactors(response.factors);
      }
    } catch {
      if (requestId === requestIdRef.current) {
        setError(true);
      }
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void reload();
    return () => {
      requestIdRef.current += 1;
    };
  }, [reload]);

  return {
    factors,
    state: deriveWalletMfaState(factors),
    loading,
    error,
    reload,
  };
}
