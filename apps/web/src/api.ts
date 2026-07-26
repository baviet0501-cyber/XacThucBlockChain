import type {
  RegisterRequest,
  RegisterResponse,
  LoginRequest,
  LoginResponse,
  RefreshResponse,
  RecoveryResetFactorsRequest,
  RecoveryResetFactorsResponse,
  VerifyChallengeRequest,
  FactorInfo,
  ZkPassEnrollRequest,
  ZkPassEnrollmentChallengeRequest,
  ZkPassEnrollmentChallengeResponse,
  ZkAuthEnrollRequest,
  ZkAuthEnrollResponse,
  ZkAuthConfirmRequest,
  ZkAuthTreeResponse,
  ZkPassChallengeRequest,
  ZkPassChallengeResponse,
  ZkAuthChallengeRequest,
  ZkAuthChallengeResponse,
  ZkAuthRotationPrepareRequest,
  ZkAuthRotationPrepareResponse,
  ZkAuthRotationSubmitRequest,
  ZkAuthRotationResponse,
  ZkAuthLoginRotationRequest,
  ZkAuthRotationCleanupRequest,
  ZkAuthRotationCleanupResponse,
  FactorAuthenticationResponse,
  PasswordResetRequest,
  PasswordResetRequestResponse,
  PasswordResetConfirmRequest,
  EnrollmentMetadataResponse,
  AuditEventResponse,
  AuditStatsResponse,
  BlockchainStatusResponse,
  HealthResponse,
  PublicUser,
  WalletChallengeRequest,
  WalletChallengeResponse,
  VerifyWalletChallengeRequest,
  VerifyWalletChallengeResponse,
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

  /**
   * Last resort when no ZK factor can be satisfied. Returns no token by design:
   * the factors are torn down and the user signs in with the password alone.
   */
  resetFactorsWithRecoveryCode: (data: RecoveryResetFactorsRequest) =>
    request<RecoveryResetFactorsResponse>("/auth/recovery/reset-factors", {
      method: "POST",
      body: JSON.stringify(data),
    }),
};

export const walletProofApi = {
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

};

// ─── Factor API ─────────────────────────────────────

export const factorApi = {
  list: () =>
    request<{ factors: FactorInfo[]; mfaRequired: boolean }>("/factors"),

  enrollmentMetadata: () =>
    request<EnrollmentMetadataResponse>("/factors/enrollment/metadata"),

  revoke: (id: string, walletProofToken: string) =>
    request<{ message: string }>(`/factors/${id}`, {
      method: "DELETE",
      body: JSON.stringify({ walletProofToken }),
    }),
};

export const zkpassApi = {
  createEnrollmentChallenge: (data: ZkPassEnrollmentChallengeRequest) =>
    request<ZkPassEnrollmentChallengeResponse>("/factors/zkpass/enrollment/challenge", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  enroll: (data: ZkPassEnrollRequest) =>
    request<{ factorId: string; status: string }>("/factors/zkpass/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  createChallenge: (data: ZkPassChallengeRequest) =>
    request<ZkPassChallengeResponse>("/zkpass/challenge", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  verify: (data: { challengeId: string; factorId: string; proof: ZkProofData }) =>
    request<FactorAuthenticationResponse>("/zkpass/verify", {
      method: "POST",
      body: JSON.stringify(data),
    }),
};

export const zkauthApi = {
  enroll: (data: ZkAuthEnrollRequest) =>
    request<ZkAuthEnrollResponse>("/factors/zkauth/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  confirm: (data: ZkAuthConfirmRequest) =>
    request<{ status: string; recoveryCodes: string[] }>("/factors/zkauth/confirm", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  tree: () => request<ZkAuthTreeResponse>("/factors/zkauth/tree"),

  createChallenge: (data: ZkAuthChallengeRequest) =>
    request<ZkAuthChallengeResponse>("/zkauth/challenge", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  verify: (data: { challengeId: string; factorId: string; timestep: number; proof: ZkProofData }) =>
    request<FactorAuthenticationResponse>("/zkauth/verify", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  prepareRotation: (data: ZkAuthRotationPrepareRequest) =>
    request<ZkAuthRotationPrepareResponse>("/factors/zkauth/rotation/prepare", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  submitRotation: (data: ZkAuthRotationSubmitRequest) =>
    request<ZkAuthRotationResponse>("/factors/zkauth/rotation/submit", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  rotateAndVerify: (data: ZkAuthLoginRotationRequest) =>
    request<FactorAuthenticationResponse>("/zkauth/rotate-and-verify", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  cleanupPreviousRoot: (data: ZkAuthRotationCleanupRequest) =>
    request<ZkAuthRotationCleanupResponse>("/factors/zkauth/rotation/cleanup", {
      method: "POST",
      body: JSON.stringify(data),
    }),
};

export const passwordResetApi = {
  request: (data: PasswordResetRequest) =>
    request<PasswordResetRequestResponse>("/auth/password-reset/request", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  confirm: (data: PasswordResetConfirmRequest) =>
    request<{ status: "password_reset" }>("/auth/password-reset/confirm", {
      method: "POST",
      body: JSON.stringify(data),
    }),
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
