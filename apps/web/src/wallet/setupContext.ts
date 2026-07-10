const SETUP_CONTEXT_TTL_MS = 10 * 60_000;

export interface WalletSetupContext {
  setupToken: string;
  expiresAt: number;
}

let current: WalletSetupContext | null = null;

export function setWalletSetupContext(setupToken: string): WalletSetupContext {
  current = { setupToken, expiresAt: Date.now() + SETUP_CONTEXT_TTL_MS };
  return current;
}

export function getWalletSetupContext(): WalletSetupContext | null {
  if (!current || current.expiresAt <= Date.now()) {
    current = null;
    return null;
  }
  return current;
}

export function clearWalletSetupContext(): void {
  current = null;
}
