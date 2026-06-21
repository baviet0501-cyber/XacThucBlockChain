import { useState, useEffect, useCallback } from "react";
import { PublicUser, UserRole } from "@blockchain-mfa/shared";
import { authApi } from "../api";

interface AuthState {
  user: PublicUser | null;
  loading: boolean;
  error: string | null;
}

export function useSession() {
  const [state, setState] = useState<AuthState>({
    user: null,
    loading: true,
    error: null,
  });

  const token = localStorage.getItem("accessToken");

  const fetchUser = useCallback(async () => {
    if (!token) {
      setState({ user: null, loading: false, error: null });
      return;
    }

    try {
      const data = await authApi.me();
      setState({ user: data.user, loading: false, error: null });
    } catch {
      localStorage.removeItem("accessToken");
      localStorage.removeItem("refreshToken");
      setState({ user: null, loading: false, error: null });
    }
  }, [token]);

  useEffect(() => {
    fetchUser();
  }, [fetchUser]);

  const setTokens = (accessToken: string, refreshToken: string) => {
    localStorage.setItem("accessToken", accessToken);
    localStorage.setItem("refreshToken", refreshToken);
    // Re-fetch user
    setState((prev) => ({ ...prev, loading: true }));
  };

  const logout = async () => {
    const refreshToken = localStorage.getItem("refreshToken");
    try {
      await authApi.logout(refreshToken ?? undefined);
    } catch {
      // Ignore errors on logout
    }
    localStorage.removeItem("accessToken");
    localStorage.removeItem("refreshToken");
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
