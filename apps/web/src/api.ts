export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string
  ) {
    super(message);
  }
}

export type ApiInit = RequestInit & {
  token?: string;
};

export const getDefaultApiBase = () =>
  localStorage.getItem("blockchain-mfa-api") ?? import.meta.env.VITE_API_URL ?? "http://localhost:4000";

export async function apiRequest<T>(apiBase: string, path: string, init?: ApiInit): Promise<T> {
  const response = await fetch(`${apiBase}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.token ? { Authorization: `Bearer ${init.token}` } : {}),
      ...(init?.headers ?? {})
    }
  });

  const payload = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new ApiError(payload.error?.message ?? payload.error ?? "Yêu cầu thất bại.", response.status, payload.error?.code);
  }

  if (payload && typeof payload === "object" && "data" in payload) {
    return payload.data as T;
  }

  return payload as T;
}
