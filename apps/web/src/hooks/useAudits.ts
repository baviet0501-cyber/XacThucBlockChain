import { useState, useCallback, useMemo, useEffect } from "react";
import { apiRequest, ApiError } from "../api";
import type { Audit } from "../types";

export function useAudits(apiBase: string, onError: (msg: string) => void) {
  const [audits, setAudits] = useState<Audit[]>([]);

  const refresh = useCallback(async () => {
    try {
      const payload = await apiRequest<{ events: Audit[] }>(apiBase, "/v1/audit/events");
      setAudits(payload.events);
    } catch (error) {
      if (error instanceof ApiError) onError(error.message);
      else if (error instanceof Error) onError(error.message);
    }
  }, [apiBase, onError]);

  useEffect(() => { refresh(); }, [refresh]);

  const stats = useMemo(() => ({
    total: audits.length,
    success: audits.filter(a => a.outcome === "success").length,
    anchored: audits.filter(a => a.chainMode === "evm").length
  }), [audits]);

  return { audits, stats, refresh };
}
