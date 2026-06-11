import { useState, useCallback } from "react";
import { apiRequest } from "../api";
import type { SessionState, RefreshResponse } from "../types";

const STORAGE_KEY = "blockchain-mfa-session";

function loadSession(): SessionState | null {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function useSession(apiBase: string) {
  const [session, setSession] = useState<SessionState | null>(loadSession);

  const save = useCallback((next: SessionState | null) => {
    setSession(next);
    if (next) {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } else {
      localStorage.removeItem(STORAGE_KEY);
    }
  }, []);

  const refresh = useCallback(async () => {
    if (!session?.refreshToken) return;
    try {
      const payload = await apiRequest<RefreshResponse>(apiBase, "/v1/auth/refresh", {
        method: "POST",
        body: JSON.stringify({ refreshToken: session.refreshToken })
      });
      save({ ...payload });
    } catch {
      save(null);
    }
  }, [apiBase, session?.refreshToken, save]);

  const logout = useCallback(async () => {
    if (!session) return;
    try {
      await apiRequest(apiBase, "/v1/auth/logout", {
        method: "POST",
        token: session.accessToken,
        body: JSON.stringify({ refreshToken: session.refreshToken })
      });
    } catch {
      // Local logout still clears session
    }
    save(null);
  }, [apiBase, session, save]);

  return { session, save, refresh, logout };
}
