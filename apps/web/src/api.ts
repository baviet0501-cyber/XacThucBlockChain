import type {
  RegisterRequest,
  RegisterResponse,
  LoginRequest,
  LoginResponse,
  RefreshResponse,
  VerifyChallengeRequest,
  FactorInfo,
  TotpEnrollRequest,
  TotpConfirmRequest,
  ZkPassEnrollRequest,
  ZkAuthEnrollRequest,
  ZkAuthEnrollResponse,
  ZkAuthConfirmRequest,
  ZkAuthTreeResponse,
  AuditEventResponse,
  AuditStatsResponse,
  BlockchainStatusResponse,
  HealthResponse,
  PublicUser,
  WalletChallengeRequest,
  WalletChallengeResponse,
  VerifyWalletChallengeRequest,
  VerifyWalletChallengeResponse,
  WalletMfaEnrollChallengeResponse,
  WalletMfaPrepareRequest,
  WalletMfaPrepareResponse,
  WalletMfaCompleteRequest,
  WalletMfaStartResponse,
  ZkProofData,
} from "@blockchain-mfa/shared";

const BASE_URL = "/v1";
let accessToken: string | null = null;

export function setAccessToken(token: string | null) {
  accessToken = token;
}

export function getAccessToken() {
  return accessToken;
}

async function request<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    ...(options.headers as Record<string, string>),
  };

  if (accessToken) {
    headers["Authorization"] = `Bearer ${accessToken}`;
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers,
    credentials: "same-origin",
  });

  const data = await res.json();

  if (!res.ok) {
    // If 401, try refresh
    if (res.status === 401 && accessToken && path !== "/auth/refresh") {
      const refreshed = await tryRefresh();
      if (refreshed) {
        // Retry with new token
        headers["Authorization"] = `Bearer ${accessToken}`;
        const retryRes = await fetch(`${BASE_URL}${path}`, {
          ...options,
          headers,
          credentials: "same-origin",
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
  try {
    const res = await fetch(`${BASE_URL}/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
      credentials: "same-origin",
    });
    const data = await res.json();
    if (res.ok && data.accessToken) {
      setAccessToken(data.accessToken);
      return true;
    }
    setAccessToken(null);
    return false;
  } catch {
    setAccessToken(null);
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
    request<{ status: string; accessToken: string; user: PublicUser }>(
      "/auth/challenge/verify",
      { method: "POST", body: JSON.stringify(data) }
    ),

  refresh: () =>
    request<RefreshResponse>("/auth/refresh", {
      method: "POST",
      body: JSON.stringify({}),
    }),

  logout: (allDevices?: boolean) =>
    request<{ message: string }>("/auth/logout", {
      method: "POST",
      body: JSON.stringify({ allDevices }),
    }),

  me: () =>
    request<{ user: PublicUser; factors: FactorInfo[]; activeSessions: number }>("/auth/me"),
};

export const walletMfaApi = {
  createChallenge: (data: WalletChallengeRequest) =>
    request<WalletChallengeResponse>("/wallet/challenges", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  verifyChallenge: (data: VerifyWalletChallengeRequest) =>
    request<VerifyWalletChallengeResponse>("/wallet/challenges/verify", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  enrollChallenge: (data: { walletProofToken: string; recoveryToken?: string }) =>
    request<WalletMfaEnrollChallengeResponse>("/factors/wallet-mfa/enroll/challenge", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  prepare: (data: WalletMfaPrepareRequest & { recoveryToken?: string }) =>
    request<WalletMfaPrepareResponse>("/factors/wallet-mfa/enroll/prepare", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  complete: (data: WalletMfaCompleteRequest & { recoveryToken?: string }) =>
    request<{ status: "active"; recoveryCodes: string[] }>("/factors/wallet-mfa/enroll/complete", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  start: (data: { walletProofToken: string }) =>
    request<WalletMfaStartResponse>("/auth/wallet/start", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  verifyZkpass: (data: { flowId: string; proof: ZkProofData }) =>
    request<{ status: "requires_zkauth"; timestep: number; nonce: string; merkleRoot: string }>(
      "/auth/wallet/verify-zkpass",
      { method: "POST", body: JSON.stringify(data) }
    ),

  verifyZkauth: (data: { flowId: string; proof: ZkProofData }) =>
    request<{ accessToken: string; user: PublicUser }>("/auth/wallet/verify-zkauth", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  recoveryStart: (data: { email: string; password: string; recoveryCode: string }) =>
    request<{ recoveryToken: string; scope: "wallet:rebind" }>("/auth/recovery/start", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  recoveryRebind: (data: { recoveryToken: string; walletProofToken: string }) =>
    request<{ status: "requires_enrollment"; setupToken: string; walletAddress: string }>(
      "/auth/recovery/rebind",
      { method: "POST", body: JSON.stringify(data) }
    ),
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
    request<ZkAuthEnrollResponse>("/factors/zkauth/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  zkauthConfirm: (data: ZkAuthConfirmRequest) =>
    request<{ status: string; recoveryCodes: string[] }>("/factors/zkauth/confirm", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  zkauthTree: () =>
    request<ZkAuthTreeResponse>("/factors/zkauth/tree"),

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
