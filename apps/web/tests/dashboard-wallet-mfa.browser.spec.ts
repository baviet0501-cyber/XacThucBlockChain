import { expect, test } from "@playwright/test";
import type { FactorInfo } from "@blockchain-mfa/shared";

test("derives one atomic wallet MFA presentation state", async ({ page }) => {
  await page.goto("/");

  const result = await page.evaluate(async () => {
    const {
      deriveWalletMfaState,
      nonWalletMfaFactors,
      walletMfaFactors,
    } = await import("/src/wallet/factorState.ts");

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
      confirmedAt: status === "active" ? "2026-07-10T01:00:00.000Z" : null,
      createdAt: "2026-07-10T00:00:00.000Z",
    });

    const walletPasswordless = factor("wallet-passwordless", "zk_passwordless", "active", true);
    const walletTotp = factor("wallet-totp", "zk_totp", "active", true);
    const pendingWalletTotp = factor("wallet-totp-pending", "zk_totp", "pending_chain_confirm", true);
    const regularPasswordless = factor("regular-passwordless", "zk_passwordless", "active", false);
    const regularTotp = factor("regular-totp", "zk_totp", "active", false);

    const mixed = [walletPasswordless, walletTotp, regularPasswordless];

    return {
      active: deriveWalletMfaState([walletPasswordless, walletTotp]),
      incomplete: deriveWalletMfaState([walletPasswordless]),
      pending: deriveWalletMfaState([walletPasswordless, pendingWalletTotp]),
      empty: deriveWalletMfaState([]),
      nonWalletPair: deriveWalletMfaState([regularPasswordless, regularTotp]),
      walletIds: walletMfaFactors(mixed).map((item) => item.id),
      nonWalletIds: nonWalletMfaFactors(mixed).map((item) => item.id),
    };
  });

  expect(result).toEqual({
    active: "active",
    incomplete: "attention",
    pending: "attention",
    empty: "absent",
    nonWalletPair: "absent",
    walletIds: ["wallet-passwordless", "wallet-totp"],
    nonWalletIds: ["regular-passwordless"],
  });
});
