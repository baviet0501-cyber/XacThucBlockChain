import { expect, test } from "@playwright/test";
import { FactorStatus, FactorType, type FactorInfo } from "@blockchain-mfa/shared";

test("derives one atomic wallet MFA presentation state", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async ({ statuses, types }) => {
    const modulePath = "/src/wallet/factorState.ts";
    const factorStateModule: typeof import("../src/wallet/factorState.ts") = await import(modulePath);
    const {
      deriveWalletMfaState,
      nonWalletMfaFactors,
      walletMfaFactors,
    } = factorStateModule;

    const factor = (
      id: string,
      type: FactorInfo["type"],
      status: FactorInfo["status"],
      walletBound: boolean,
    ): FactorInfo => ({
      id,
      type,
      status,
      label: null,
      walletBound,
      confirmedAt: status === statuses.active ? "2026-07-10T01:00:00.000Z" : null,
      createdAt: "2026-07-10T00:00:00.000Z",
    });

    const walletPasswordless = factor("wallet-passwordless", types.zkPasswordless, statuses.active, true);
    const walletTotp = factor("wallet-totp", types.zkTotp, statuses.active, true);
    const pendingWalletTotp = factor("wallet-totp-pending", types.zkTotp, statuses.pendingChainConfirm, true);
    const regularPasswordless = factor("regular-passwordless", types.zkPasswordless, statuses.active, false);
    const regularTotp = factor("regular-totp", types.zkTotp, statuses.active, false);
    const walletBoundOrdinaryTotp = factor("wallet-bound-ordinary-totp", types.totp, statuses.active, true);

    const mixed = [walletPasswordless, walletTotp, walletBoundOrdinaryTotp, regularPasswordless];

    return {
      active: deriveWalletMfaState([walletPasswordless, walletTotp]),
      incomplete: deriveWalletMfaState([walletPasswordless]),
      pending: deriveWalletMfaState([walletPasswordless, pendingWalletTotp]),
      empty: deriveWalletMfaState([]),
      nonWalletPair: deriveWalletMfaState([regularPasswordless, regularTotp]),
      walletBoundOrdinary: deriveWalletMfaState([walletBoundOrdinaryTotp]),
      walletIds: walletMfaFactors(mixed).map((item) => item.id),
      nonWalletIds: nonWalletMfaFactors(mixed).map((item) => item.id),
    };
  }, {
    statuses: {
      active: FactorStatus.Active,
      pendingChainConfirm: FactorStatus.PendingChainConfirm,
    },
    types: {
      totp: FactorType.Totp,
      zkPasswordless: FactorType.ZkPasswordless,
      zkTotp: FactorType.ZkTotp,
    },
  });

  expect(result).toEqual({
    active: "active",
    incomplete: "attention",
    pending: "attention",
    empty: "absent",
    nonWalletPair: "absent",
    walletBoundOrdinary: "absent",
    walletIds: ["wallet-passwordless", "wallet-totp"],
    nonWalletIds: ["wallet-bound-ordinary-totp", "regular-passwordless"],
  });
});
