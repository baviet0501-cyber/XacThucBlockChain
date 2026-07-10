import { expect, test, type Page } from "@playwright/test";
import { FactorStatus, FactorType, type FactorInfo } from "@blockchain-mfa/shared";

const activePair: FactorInfo[] = [
  {
    id: "wallet-passwordless",
    type: FactorType.ZkPasswordless,
    status: FactorStatus.Active,
    label: null,
    walletBound: true,
    confirmedAt: "2026-07-10T01:00:00.000Z",
    createdAt: "2026-07-10T00:00:00.000Z",
  },
  {
    id: "wallet-totp",
    type: FactorType.ZkTotp,
    status: FactorStatus.Active,
    label: null,
    walletBound: true,
    confirmedAt: "2026-07-10T01:00:00.000Z",
    createdAt: "2026-07-10T00:00:00.000Z",
  },
];

async function installAuthenticatedApi(
  page: Page,
  factors: unknown[] | "error",
) {
  await page.route("**/v1/auth/refresh", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ accessToken: "test-access" }),
  }));
  await page.route("**/v1/auth/me", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      user: {
        id: "user-1",
        email: "user@example.test",
        displayName: "Test User",
        roles: ["member"],
        mfaEnabled: true,
        createdAt: "2026-07-10T00:00:00.000Z",
        lastLoginAt: null,
      },
      factors: [],
      activeSessions: 1,
    }),
  }));
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: factors === "error" ? 503 : 200,
    contentType: "application/json",
    body: JSON.stringify(factors === "error"
      ? { error: "factor status unavailable" }
      : { factors, mfaRequired: factors.length > 0 }),
  }));
  await page.route("**/v1/audit/events**", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ events: [], pagination: { page: 1, limit: 5, total: 0, pages: 0 } }),
  }));
  await page.route("**/v1/health", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ status: "ok" }),
  }));
}

async function mountApp(
  page: Page,
  path: string,
  factors: unknown[] | "error",
) {
  await installAuthenticatedApi(page, factors);
  await page.goto(path);
  await page.evaluate(async () => {
    const { mountApplication } = await import("/tests/wallet-mfa-harness.tsx");
    mountApplication();
  });
}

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

test("wallet MFA resolver sends active, absent, and attention states to one destination", async ({ page }) => {
  await mountApp(page, "/wallet-mfa", activePair);
  await expect(page).toHaveURL(/\/\?focus=wallet-mfa$/);

  await mountApp(page, "/wallet-mfa", []);
  await expect(page).toHaveURL(/\/enroll\/wallet-mfa$/);

  await mountApp(page, "/wallet-mfa", [activePair[0]]);
  await expect(page).toHaveURL(/\/security$/);
});

test("active wallet MFA users cannot reopen enrollment routes", async ({ page }) => {
  for (const path of [
    "/enroll",
    "/enroll/wallet-mfa",
    "/enroll/totp",
    "/enroll/zkpass",
    "/enroll/zkauth",
    "/zkpass",
  ]) {
    await mountApp(page, path, activePair);
    await expect(page).toHaveURL(/\/\?focus=wallet-mfa$/);
    await expect(page.getByRole("button", { name: /connect metamask|kết nối metamask/i })).toHaveCount(0);
  }
});

test("attention enrollment goes to security instead of reopening the wizard", async ({ page }) => {
  await mountApp(page, "/enroll/wallet-mfa", [activePair[0]]);
  await expect(page).toHaveURL(/\/security$/);
});

test("factor API failure stays on the wallet MFA resolver and offers retry", async ({ page }) => {
  await mountApp(page, "/wallet-mfa", "error");

  await expect(page).toHaveURL(/\/wallet-mfa$/);
  await expect(page.getByRole("alert")).toContainText(
    /unable to load wallet mfa status|không thể tải trạng thái mfa ví/i,
  );
  await expect(page.getByRole("button", { name: /retry|thử lại/i })).toBeVisible();
});
