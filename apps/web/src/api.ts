import type {
  RegisterRequest,
  RegisterResponse,
  LoginRequest,
  LoginResponse,
  VerifyChallengeRequest,
  FactorInfo,
  TotpEnrollRequest,
  TotpConfirmRequest,
  ZkPassEnrollRequest,
  ZkAuthEnrollRequest,
  ZkAuthConfirmRequest,
  AuditEventResponse,
  AuditStatsResponse,
  BlockchainStatusResponse,
  HealthResponse,
  PublicUser,
} from "@blockchain-mfa/shared";

const BASE_URL = "/v1";

async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = localStorage.getItem("accessToken");
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string>),
  };

  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers,
  });

  const data = await res.json();

  if (!res.ok) {
    // If 401, try refresh
    if (res.status === 401 && token) {
      const refreshed = await tryRefresh();
      if (refreshed) {
        // Retry with new token
        const newToken = localStorage.getItem("accessToken");
        headers["Authorization"] = `Bearer ${newToken}`;
        const retryRes = await fetch(`${BASE_URL}${path}`, {
          ...options,
          headers,
        });
        const retryData = await retryRes.json();
        if (retryRes.ok) return retryData;
        throw { status: retryRes.status, ...retryData };
      }
    }
    throw { status: res.status, ...data };
  }

  return data;
}

async function tryRefresh(): Promise<boolean> {
  const refreshToken = localStorage.getItem("refreshToken");
  if (!refreshToken) return false;

  try {
    const res = await fetch(`${BASE_URL}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken }),
    });
    const data = await res.json();
    if (res.ok && data.accessToken) {
      localStorage.setItem("accessToken", data.accessToken);
      localStorage.setItem("refreshToken", data.refreshToken);
      return true;
    }
    // Refresh failed — clear tokens
    localStorage.removeItem("accessToken");
    localStorage.removeItem("refreshToken");
    return false;
  } catch {
    localStorage.removeItem("accessToken");
    localStorage.removeItem("refreshToken");
    return false;
  }
}

// ─── Auth API ───────────────────────────────────────

export const authApi = {
  register: (data: RegisterRequest) =>
    request<RegisterResponse>("/auth/register", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  login: (data: LoginRequest) =>
    request<LoginResponse>("/auth/login", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  verifyChallenge: (data: VerifyChallengeRequest) =>
    request<{ status: string; accessToken: string; refreshToken: string; user: PublicUser }>(
      "/auth/challenge/verify",
      { method: "POST", body: JSON.stringify(data) }
    ),

  logout: (refreshToken?: string, allDevices?: boolean) =>
    request<{ message: string }>("/auth/logout", {
      method: "POST",
      body: JSON.stringify({ refreshToken, allDevices }),
    }),

  me: () =>
    request<{ user: PublicUser; factors: FactorInfo[]; activeSessions: number }>("/auth/me"),
};

// ─── Factor API ─────────────────────────────────────

export const factorApi = {
  list: () =>
    request<{ factors: FactorInfo[]; mfaRequired: boolean }>("/factors"),

  totpEnroll: (data: TotpEnrollRequest = {}) =>
    request<{ factorId: string; secret: string; qrCode: string }>("/factors/totp/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  totpConfirm: (data: TotpConfirmRequest) =>
    request<{ status: string; recoveryCodes: string[] }>(
      "/factors/totp/confirm",
      { method: "POST", body: JSON.stringify(data) }
    ),

  zkpassEnroll: (data: ZkPassEnrollRequest) =>
    request<{ factorId: string; status: string }>("/factors/zkpass/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  zkauthEnroll: (data: ZkAuthEnrollRequest) =>
    request<{ factorId: string; status: string; otpauthUri: string; qrCode: string }>("/factors/zkauth/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  zkauthConfirm: (data: ZkAuthConfirmRequest) =>
    request<{ status: string; recoveryCodes: string[] }>("/factors/zkauth/confirm", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  revoke: (id: string) =>
    request<{ message: string }>(`/factors/${id}`, { method: "DELETE" }),
};

// ─── Audit API ──────────────────────────────────────

export const auditApi = {
  events: (params?: {
    page?: number;
    limit?: number;
    type?: string;
    outcome?: string;
  }) => {
    const query = new URLSearchParams();
    if (params?.page) query.set("page", String(params.page));
    if (params?.limit) query.set("limit", String(params.limit));
    if (params?.type) query.set("type", params.type);
    if (params?.outcome) query.set("outcome", params.outcome);
    return request<{ events: AuditEventResponse[]; pagination: any }>(
      `/audit/events?${query.toString()}`
    );
  },

  eventDetail: (id: string) =>
    request<{ event: any }>(`/audit/events/${id}`),

  stats: () => request<AuditStatsResponse>("/audit/stats"),
};

// ─── Blockchain API ─────────────────────────────────

export const blockchainApi = {
  status: () =>
    request<BlockchainStatusResponse>("/blockchain/status"),

  contracts: () =>
    request<{ contracts: any[] }>("/blockchain/contracts"),
};

// ─── Health API ─────────────────────────────────────

export const healthApi = {
  check: () => request<HealthResponse>("/health"),
};
