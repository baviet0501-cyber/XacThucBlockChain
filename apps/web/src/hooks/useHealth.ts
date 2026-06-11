import { useState, useCallback, useEffect } from "react";
import { apiRequest } from "../api";

export type HealthStatus = "checking" | "online" | "offline";

export function useHealth(apiBase: string) {
  const [health, setHealth] = useState<HealthStatus>("checking");

  const check = useCallback(async () => {
    setHealth("checking");
    try {
      const payload = await apiRequest<{ ok: boolean; dependencies?: { database?: string } }>(apiBase, "/health");
      setHealth(payload.ok && payload.dependencies?.database === "online" ? "online" : "offline");
    } catch {
      setHealth("offline");
    }
  }, [apiBase]);

  useEffect(() => { check(); }, [check]);

  return { health, check };
}
