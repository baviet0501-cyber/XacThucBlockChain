import { useState, useEffect, useCallback } from "react";
import { PublicUser, UserRole } from "@blockchain-mfa/shared";
import { authApi, setAccessToken } from "../api";

interface AuthState {
  user: PublicUser | null;
  loading: boolean;
  error: string | null;
}

let refreshPromise: Promise<string | null> | null = null;

function refreshAccessToken() {
  refreshPromise ??= authApi
    .refresh()
    .then(({ accessToken }) => {
      setAccessToken(accessToken);
      return accessToken;
    })
    .catch(() => {
      setAccessToken(null);
      return null;
    })
    .finally(() => {
      refreshPromise = null;
    });
  return refreshPromise;
}

export function useSession() {
  const [state, setState] = useState<AuthState>({
    user: null,
    loading: true,
    error: null,
  });

  const fetchUser = useCallback(async () => {
    try {
      const data = await authApi.me();
      setState({ user: data.user, loading: false, error: null });
    } catch {
      setAccessToken(null);
      setState({ user: null, loading: false, error: null });
    }
  }, []);

  useEffect(() => {
    let active = true;
    refreshAccessToken()
      .then((accessToken) => {
        if (!active) return;
        if (!accessToken) {
          setState({ user: null, loading: false, error: null });
          return;
        }
        return fetchUser();
      });
    return () => {
      active = false;
    };
  }, [fetchUser]);

  const setTokens = (accessToken: string, user: PublicUser) => {
    setAccessToken(accessToken);
    setState({ user, loading: false, error: null });
  };

  const clearSession = useCallback(() => {
    setAccessToken(null);
    setState({ user: null, loading: false, error: null });
  }, []);

  const logout = async () => {
    try {
      await authApi.logout();
    } catch {
      // Ignore errors on logout
    }
    clearSession();
  };

  return {
    user: state.user,
    loading: state.loading,
    error: state.error,
    isAuthenticated: !!state.user,
    isAdmin: (state.user?.roles?.includes(UserRole.Admin) || state.user?.roles?.includes(UserRole.Owner)) ?? false,
    setTokens,
    clearSession,
    logout,
    refetch: fetchUser,
  };
}
