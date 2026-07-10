import { FactorStatus, FactorType, type FactorInfo } from "@blockchain-mfa/shared";

export type WalletMfaPresentationState = "active" | "absent" | "attention";

export function isWalletMfaFactor(factor: FactorInfo): boolean {
  return factor.walletBound
    && (factor.type === FactorType.ZkPasswordless || factor.type === FactorType.ZkTotp);
}

export function isLegacyZkFactor(factor: FactorInfo): boolean {
  return !factor.walletBound
    && (factor.type === FactorType.ZkPasswordless || factor.type === FactorType.ZkTotp);
}

export function walletMfaFactors(factors: FactorInfo[]): FactorInfo[] {
  return factors.filter(isWalletMfaFactor);
}

export function nonWalletMfaFactors(factors: FactorInfo[]): FactorInfo[] {
  return factors.filter((factor) => !isWalletMfaFactor(factor));
}

export function deriveWalletMfaState(factors: FactorInfo[]): WalletMfaPresentationState {
  const walletFactors = walletMfaFactors(factors);

  if (walletFactors.length === 0) {
    return "absent";
  }

  const factorTypes = new Set(walletFactors.map((factor) => factor.type));
  const hasPair = factorTypes.has(FactorType.ZkPasswordless)
    && factorTypes.has(FactorType.ZkTotp);
  const allActive = walletFactors.every((factor) => factor.status === FactorStatus.Active);

  return hasPair && allActive ? "active" : "attention";
}
