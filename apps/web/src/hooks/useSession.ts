import { useState, useEffect, useCallback } from "react";
import { PublicUser, UserRole } from "@blockchain-mfa/shared";
import { authApi, getAccessToken, setAccessToken } from "../api";

interface AuthState {
  user: PublicUser | null;
  loading: boolean;
  error: string | null;
}

const SESSION_STORAGE_KEY = "auth:session";

interface SessionSnapshot {
  accessToken: string;
  user: PublicUser;
}

function readSessionSnapshot(): SessionSnapshot | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as SessionSnapshot;
    if (!parsed?.accessToken || !parsed?.user) return null;
    return parsed;
  } catch {
    return null;
  }
}

function writeSessionSnapshot(snapshot: SessionSnapshot | null) {
  if (typeof window === "undefined") return;
  if (!snapshot) {
    window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
    return;
  }
  window.sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(snapshot));
}

export function useSession() {
  const [initialSnapshot] = useState<SessionSnapshot | null>(() => readSessionSnapshot());
  const [state, setState] = useState<AuthState>({
    user: initialSnapshot?.user ?? null,
    loading: true,
    error: null,
  });

  const fetchUser = useCallback(async () => {
    try {
      const data = await authApi.me();
      writeSessionSnapshot(
        getAccessToken() ? { accessToken: getAccessToken()!, user: data.user } : null
      );
      setState({ user: data.user, loading: false, error: null });
    } catch {
      setAccessToken(null);
      writeSessionSnapshot(null);
      setState({ user: null, loading: false, error: null });
    }
  }, []);

  useEffect(() => {
    let active = true;
    if (initialSnapshot?.accessToken) {
      setAccessToken(initialSnapshot.accessToken);
      void fetchUser();
      return () => {
        active = false;
      };
    }
    authApi
      .refresh()
      .then(({ accessToken }) => {
        if (!active) return;
        setAccessToken(accessToken);
        return fetchUser();
      })
      .catch(() => {
        writeSessionSnapshot(null);
        if (active) setState({ user: null, loading: false, error: null });
      });
    return () => {
      active = false;
    };
  }, [fetchUser, initialSnapshot]);

  const setTokens = (accessToken: string, user: PublicUser) => {
    setAccessToken(accessToken);
    writeSessionSnapshot({ accessToken, user });
    setState({ user, loading: false, error: null });
  };

  const logout = async () => {
    try {
      await authApi.logout();
    } catch {
      // Ignore errors on logout
    }
    setAccessToken(null);
    writeSessionSnapshot(null);
    setState({ user: null, loading: false, error: null });
  };

  return {
    user: state.user,
    loading: state.loading,
    error: state.error,
    isAuthenticated: !!state.user,
    isAdmin: (state.user?.roles?.includes(UserRole.Admin) || state.user?.roles?.includes(UserRole.Owner)) ?? false,
    setTokens,
    logout,
    refetch: fetchUser,
  };
}
