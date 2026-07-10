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

interface FactorResponseController {
  current: unknown[] | "error";
}

interface AuthenticatedApiController {
  factors: FactorResponseController;
  audit: FactorResponseController;
  auditRequestCount: number;
  factorRequestCount: number;
  factorRevocations: string[];
  walletEnrollmentCalls: string[];
}

async function installAuthenticatedApi(
  page: Page,
  initialFactors: unknown[] | "error",
  initialAudit: unknown[] | "error" = [],
): Promise<AuthenticatedApiController> {
  const controller: AuthenticatedApiController = {
    factors: { current: initialFactors },
    audit: { current: initialAudit },
    auditRequestCount: 0,
    factorRequestCount: 0,
    factorRevocations: [],
    walletEnrollmentCalls: [],
  };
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
  await page.route("**/v1/factors", (route) => {
    controller.factorRequestCount += 1;
    return route.fulfill({
      status: controller.factors.current === "error" ? 503 : 200,
      contentType: "application/json",
      body: JSON.stringify(controller.factors.current === "error"
        ? { error: "factor status unavailable" }
        : {
            factors: controller.factors.current,
            mfaRequired: controller.factors.current.length > 0,
          }),
    });
  });
  await page.route("**/v1/factors/*", (route) => {
    const factorId = new URL(route.request().url()).pathname.split("/").pop()!;
    controller.factorRevocations.push(factorId);
    controller.factors.current = [];
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ status: FactorStatus.Revoked }),
    });
  });
  for (const pattern of [
    "**/v1/wallet/challenges**",
    "**/v1/factors/wallet-mfa/enroll/**",
  ]) {
    await page.route(pattern, (route) => {
      controller.walletEnrollmentCalls.push(new URL(route.request().url()).pathname);
      return route.fulfill({ status: 500, contentType: "application/json", body: "{}" });
    });
  }
  await page.route("**/v1/audit/events**", (route) => {
    controller.auditRequestCount += 1;
    return route.fulfill({
      status: controller.audit.current === "error" ? 503 : 200,
      contentType: "application/json",
      body: JSON.stringify(controller.audit.current === "error"
        ? { error: "audit unavailable" }
        : {
            events: controller.audit.current,
            pagination: { page: 1, limit: 5, total: controller.audit.current.length, totalPages: 1 },
          }),
    });
  });
  await page.route("**/v1/health", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ status: "ok" }),
  }));
  await page.route("**/v1/blockchain/status", (route) => route.fulfill({
    status: 500,
    contentType: "application/json",
    body: "{}",
  }));
  return controller;
}

async function mountApp(
  page: Page,
  path: string,
  factors: unknown[] | "error",
  audit: unknown[] | "error" = [],
) {
  const controller = await installAuthenticatedApi(page, factors, audit);
  await page.goto(path);
  return controller;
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
  const controller = await mountApp(page, "/wallet-mfa", activePair);
  await expect(page).toHaveURL(/\/\?focus=wallet-mfa$/);
  expect(controller.walletEnrollmentCalls).toEqual([]);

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
  await expect(page.getByRole("button", {
    name: /recover and rebind wallet|khôi phục và liên kết lại ví/i,
  })).toBeVisible();
  await expect(page.getByRole("button", { name: /re-enroll|đăng ký lại/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toHaveCount(0);
});

test("legacy unbound ZK factors require migration before wallet MFA enrollment", async ({ page }) => {
  const legacyPair = (status: FactorInfo["status"]): FactorInfo[] => activePair.map((factor) => ({
    ...factor,
    id: `legacy-${factor.id}-${status}`,
    status,
    walletBound: false,
    confirmedAt: status === FactorStatus.Active ? factor.confirmedAt : null,
  }));

  for (const status of [FactorStatus.Active, FactorStatus.ChainFailed]) {
    for (const path of ["/wallet-mfa", "/enroll/wallet-mfa"]) {
      const controller = await mountApp(page, path, legacyPair(status));

      await expect(page).toHaveURL(/\/security$/);
      await expect(page.getByRole("button", { name: /connect metamask|kết nối metamask/i })).toHaveCount(0);
      expect(controller.walletEnrollmentCalls).toEqual([]);
    }
  }
});

test("failed wallet MFA ends the enrollment loop with recovery and rebind", async ({ page }) => {
  const failedPair: FactorInfo[] = [
    { ...activePair[0], status: FactorStatus.ChainFailed, confirmedAt: null },
    activePair[1],
  ];

  await mountApp(page, "/wallet-mfa", failedPair);

  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByRole("button", {
    name: /recover and rebind wallet|khôi phục và liên kết lại ví/i,
  })).toBeVisible();
  await expect(page.getByRole("button", { name: /re-enroll|đăng ký lại/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toHaveCount(0);
});

test("legacy failed factor must be revoked before canonical enrollment", async ({ page }) => {
  const legacyFailed: FactorInfo = {
    ...activePair[0],
    id: "legacy-passwordless",
    status: FactorStatus.ChainFailed,
    walletBound: false,
    confirmedAt: null,
  };

  const controller = await mountApp(page, "/security", [legacyFailed]);

  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByRole("button", { name: /revoke|thu hồi/i })).toHaveCount(1);
  await expect(page.getByRole("button", {
    name: /recover and rebind wallet|khôi phục và liên kết lại ví/i,
  })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /re-enroll|đăng ký lại/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toHaveCount(0);

  await page.getByRole("button", { name: /revoke|thu hồi/i }).click();
  await expect.poll(() => controller.factorRevocations).toEqual(["legacy-passwordless"]);
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toBeVisible();
  await page.getByRole("button", { name: /add factor|thêm yếu tố/i }).click();
  await expect(page).toHaveURL(/\/enroll\/wallet-mfa$/);
});

test("security load failure gates enrollment until retry succeeds", async ({ page }) => {
  const controller = await mountApp(page, "/security", "error");

  await expect(page.getByRole("alert")).toContainText(
    /failed to load factors|tải danh sách yếu tố thất bại/i,
  );
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /enroll factor|đăng ký yếu tố/i })).toHaveCount(0);

  controller.factors.current = [];
  await page.getByRole("button", { name: /retry|thử lại/i }).click();

  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toBeVisible();
});

test("pending wallet MFA stays on the reconciliation view while awaiting its receipt", async ({ page }) => {
  const pendingPair: FactorInfo[] = [
    activePair[0],
    { ...activePair[1], status: FactorStatus.PendingChainConfirm, confirmedAt: null },
  ];

  const controller = await mountApp(page, "/wallet-mfa", pendingPair);

  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByText(
    /enrollment transaction sent.*receipt is confirmed|đã gửi giao dịch đăng ký.*receipt được xác nhận/i,
  )).toBeVisible();
  await expect(page.getByRole("button", { name: /add factor|thêm yếu tố/i })).toHaveCount(0);
  const initialRequestCount = controller.factorRequestCount;
  controller.factors.current = activePair;
  await expect.poll(() => controller.factorRequestCount, { timeout: 6000 }).toBeGreaterThan(initialRequestCount);
  await expect(page.getByText(
    /enrollment transaction sent.*receipt is confirmed|đã gửi giao dịch đăng ký.*receipt được xác nhận/i,
  )).toHaveCount(0);
  await expect(page).toHaveURL(/\/security$/);
});

test("recovery start clears the client session without a redundant logout request", async ({ page }) => {
  let authenticated = true;
  let logoutCalls = 0;
  let refreshCalls = 0;

  await page.route("**/v1/auth/refresh", (route) => {
    refreshCalls += 1;
    return route.fulfill({
      status: authenticated ? 200 : 401,
      contentType: "application/json",
      body: JSON.stringify(authenticated ? { accessToken: "test-access" } : { error: "unauthenticated" }),
    });
  });
  await page.route("**/v1/auth/me", (route) => route.fulfill({
    status: authenticated ? 200 : 401,
    contentType: "application/json",
    body: JSON.stringify(authenticated ? {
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
    } : { error: "unauthenticated" }),
  }));
  await page.route("**/v1/auth/recovery/start", (route) => {
    authenticated = false;
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: { "Set-Cookie": "refreshToken=; Path=/v1/auth; Max-Age=0" },
      body: JSON.stringify({ recoveryToken: "recovery-token", scope: "wallet:rebind" }),
    });
  });
  await page.route("**/v1/auth/logout", (route) => {
    logoutCalls += 1;
    return route.fulfill({
      status: 401,
      contentType: "application/json",
      body: JSON.stringify({ error: "revoked session" }),
    });
  });

  await page.goto("/recover-wallet");
  await page.getByLabel("Email").fill("user@example.test");
  await page.getByLabel("Password").fill("SecurePass123");
  await page.getByLabel("Recovery code").fill("RECOVERY-CODE");
  await page.getByRole("button", { name: "Verify recovery" }).click();

  await expect(page.getByRole("button", { name: "Connect new wallet" })).toBeVisible();
  expect(logoutCalls).toBe(0);
  expect(await page.evaluate(() => `${JSON.stringify(localStorage)}${JSON.stringify(sessionStorage)}`))
    .not.toContain("recovery-token");

  const refreshCallsBeforeReload = refreshCalls;
  await page.reload();
  await expect.poll(() => refreshCalls).toBeGreaterThan(refreshCallsBeforeReload);
  await expect(page.getByRole("button", { name: "Verify recovery" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Connect new wallet" })).toHaveCount(0);
});

test("factor API failure stays on the wallet MFA resolver and offers retry", async ({ page }) => {
  const controller = await mountApp(page, "/wallet-mfa", "error");

  await expect(page).toHaveURL(/\/wallet-mfa$/);
  await expect(page.getByRole("alert")).toContainText(
    /unable to load wallet mfa status|không thể tải trạng thái mfa ví/i,
  );
  controller.factors.current = activePair;
  await page.getByRole("button", { name: /retry|thử lại/i }).click();
  await expect(page).toHaveURL(/\/\?focus=wallet-mfa$/);
});

test("older delayed factor reload cannot overwrite a newer result", async ({ page }) => {
  let factorRequests = 0;
  let releaseOlder!: () => void;
  let markOlderHandled!: () => void;
  const olderGate = new Promise<void>((resolve) => { releaseOlder = resolve; });
  const olderHandled = new Promise<void>((resolve) => { markOlderHandled = resolve; });

  await page.route("**/v1/auth/refresh", (route) => route.fulfill({
    status: 401,
    contentType: "application/json",
    body: JSON.stringify({ error: "unauthenticated" }),
  }));
  await page.route("**/v1/factors", async (route) => {
    factorRequests += 1;
    if (factorRequests === 1) {
      await olderGate;
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ factors: [], mfaRequired: false }),
      });
      markOlderHandled();
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ factors: activePair, mfaRequired: true }),
    });
  });
  await page.goto("/login");
  await page.evaluate(async () => {
    const modulePath = "/tests/wallet-mfa-factor-state-probe.tsx";
    const probeModule: typeof import("./wallet-mfa-factor-state-probe") = await import(modulePath);
    const { mountWalletMfaFactorStateProbe } = probeModule;
    mountWalletMfaFactorStateProbe();
  });

  const probe = page.getByTestId("wallet-mfa-factor-state");
  await expect.poll(() => factorRequests).toBe(2);
  await expect(probe).toHaveText("active");
  await expect(probe).toHaveAttribute("data-factor-ids", "wallet-passwordless,wallet-totp");

  releaseOlder();
  await olderHandled;
  await page.evaluate(() => new Promise<void>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
  }));
  await expect(probe).toHaveText("active");
  await expect(probe).toHaveAttribute("data-factor-ids", "wallet-passwordless,wallet-totp");
});

test("dashboard shows and transiently focuses one verified wallet MFA status card", async ({ page }) => {
  await mountApp(page, "/?focus=wallet-mfa", activePair);

  const card = page.getByTestId("wallet-mfa-status-card");
  await expect(card).toHaveCount(1);
  await expect(card).toHaveAttribute("data-state", "active");
  await expect(card).toHaveAttribute("data-focused", "true");
  await expect(card).toBeFocused();
  await expect(card).toContainText(/Verified|\u0110\u00e3 x\u00e1c th\u1ef1c/i);
  await expect(card).toContainText("ZKPass");
  await expect(card).toContainText(/zkAuth|Google Authenticator/i);
  await expect(page.getByText("zk_passwordless", { exact: true })).toHaveCount(0);
  await expect(page.getByText("zk_totp", { exact: true })).toHaveCount(0);
  await expect(card).toHaveAttribute("data-focused", "false", { timeout: 3500 });
});

test("dashboard clears transient wallet MFA focus when the focus query is removed", async ({ page }) => {
  await mountApp(page, "/?focus=wallet-mfa", activePair);

  const card = page.getByTestId("wallet-mfa-status-card");
  await expect(card).toHaveAttribute("data-focused", "true");
  await page.evaluate(() => {
    history.pushState({}, "", "/");
    window.dispatchEvent(new PopStateEvent("popstate"));
  });

  await expect(page).toHaveURL(/\/$/);
  await expect(card).toHaveAttribute("data-focused", "false");
});

test("dashboard presents a partial wallet MFA pair as needing attention", async ({ page }) => {
  await mountApp(page, "/", [activePair[0]]);

  const card = page.getByTestId("wallet-mfa-status-card");
  await expect(card).toHaveAttribute("data-state", "attention");
  await expect(card).toContainText(/Needs attention|C\u1ea7n x\u1eed l\u00fd/i);
  await expect(card.getByText(/Verified|\u0110\u00e3 x\u00e1c th\u1ef1c/i)).toHaveCount(0);
});

test("sidebar exposes one wallet MFA resolver navigation item", async ({ page }) => {
  await mountApp(page, "/", activePair);

  const walletMfaNav = page.getByTestId("wallet-mfa-nav");
  await expect(walletMfaNav).toHaveCount(1);
  await expect(walletMfaNav).toHaveAttribute("href", "/wallet-mfa");
  await expect(page.getByRole("link", { name: "TOTP", exact: true })).toHaveCount(0);

  await walletMfaNav.click();
  await expect(page).toHaveURL((url) => (
    url.pathname === "/" && url.search === "?focus=wallet-mfa"
  ));

  const card = page.getByTestId("wallet-mfa-status-card");
  await expect(card).toBeVisible();
  await expect(card).toHaveAttribute("data-focused", "true");
  await expect(card).toBeFocused();
});

test("dashboard Add resolves wallet MFA state to the correct destination", async ({ page }) => {
  const cases: Array<[FactorInfo[], { pathname: string; search: string }]> = [
    [activePair, { pathname: "/", search: "?focus=wallet-mfa" }],
    [[], { pathname: "/enroll/wallet-mfa", search: "" }],
    [[activePair[0]], { pathname: "/security", search: "" }],
  ];
  for (const [factors, destination] of cases) {
    await mountApp(page, "/", factors);
    await page.getByRole("button", { name: /Add|Th\u00eam/i, exact: true }).click();
    await expect.poll(() => page.evaluate(() => ({
      pathname: location.pathname,
      search: location.search,
    }))).toEqual(destination);
  }

  await mountApp(page, "/", activePair);
  await page.getByRole("button", { name: /Enroll MFA|\u0110\u0103ng k\u00fd MFA/i }).click();
  await expect.poll(() => page.evaluate(() => ({
    pathname: location.pathname,
    search: location.search,
  }))).toEqual({ pathname: "/", search: "?focus=wallet-mfa" });

  await mountApp(page, "/", activePair);
  await page.getByRole("button", { name: /Manage security|Qu\u1ea3n l\u00fd b\u1ea3o m\u1eadt/i }).click();
  await expect.poll(() => page.evaluate(() => location.pathname)).toBe("/security");
});

test("dashboard factor error takes precedence and retry restores the status card", async ({ page }) => {
  const controller = await mountApp(page, "/", "error");

  await expect(page).toHaveURL(/\/$/);
  await expect(page.getByRole("alert")).toContainText(
    /Unable to load Wallet MFA status|Kh\u00f4ng th\u1ec3 t\u1ea3i tr\u1ea1ng th\u00e1i MFA v\u00ed/i,
  );
  await expect(page.getByRole("button", { name: /Enroll factor|\u0110\u0103ng k\u00fd y\u1ebfu t\u1ed1/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Retry|Th\u1eed l\u1ea1i/i })).toBeVisible();
  for (const label of [/Active factors|Y\u1ebfu t\u1ed1 \u0111ang ho\u1ea1t \u0111\u1ed9ng/i, /Total factors|T\u1ed5ng s\u1ed1 y\u1ebfu t\u1ed1/i]) {
    await expect(page.getByText(label).locator("..").getByText("—", { exact: true })).toBeVisible();
  }

  controller.factors.current = activePair;
  await page.getByRole("button", { name: /Retry|Th\u1eed l\u1ea1i/i }).click();

  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByTestId("wallet-mfa-status-card")).toHaveAttribute("data-state", "active");
});

test("dashboard audit error shows unavailable stats and retries only audit loading", async ({ page }) => {
  const controller = await mountApp(page, "/", activePair, "error");

  for (const label of [/Recent success|Th\u00e0nh c\u00f4ng g\u1ea7n \u0111\u00e2y/i, /Recent events|S\u1ef1 ki\u1ec7n g\u1ea7n \u0111\u00e2y/i]) {
    await expect(page.getByText(label).first().locator("..").getByText("—", { exact: true })).toBeVisible();
  }
  const alert = page.getByRole("alert");
  await expect(alert).toContainText(/Unable to load recent activity|Kh\u00f4ng th\u1ec3 t\u1ea3i ho\u1ea1t \u0111\u1ed9ng g\u1ea7n \u0111\u00e2y/i);
  await expect(page.getByText(/No events yet|Ch\u01b0a c\u00f3 s\u1ef1 ki\u1ec7n/i)).toHaveCount(0);

  const factorRequests = controller.factorRequestCount;
  const auditRequests = controller.auditRequestCount;
  controller.audit.current = [];
  await alert.getByRole("button", { name: /Retry|Th\u1eed l\u1ea1i/i }).click();

  await expect.poll(() => controller.auditRequestCount).toBeGreaterThan(auditRequests);
  expect(controller.factorRequestCount).toBe(factorRequests);
  await expect(alert).toHaveCount(0);
  await expect(page.getByText(/No events yet|Ch\u01b0a c\u00f3 s\u1ef1 ki\u1ec7n/i)).toBeVisible();
});

test("dashboard localizes non-wallet factor status and marks failures as danger", async ({ page }) => {
  const failedTotp: FactorInfo = {
    ...activePair[0],
    id: "ordinary-totp",
    type: FactorType.Totp,
    status: FactorStatus.ChainFailed,
    walletBound: false,
    label: "Authenticator",
    confirmedAt: null,
  };
  await mountApp(page, "/", [failedTotp]);

  const status = page.getByText(/Chain sync failed|\u0110\u1ed3ng b\u1ed9 blockchain th\u1ea5t b\u1ea1i/i);
  await expect(status).toBeVisible();
  await expect(status).toHaveClass(/text-accent-red/);
  await expect(page.getByText("chain_failed", { exact: true })).toHaveCount(0);
});

test("dashboard ignores an older audit failure after a newer audit success", async ({ page }) => {
  let auditRequests = 0;
  let releaseOlder!: () => void;
  let markOlderHandled!: () => void;
  const olderGate = new Promise<void>((resolve) => { releaseOlder = resolve; });
  const olderHandled = new Promise<void>((resolve) => { markOlderHandled = resolve; });
  await installAuthenticatedApi(page, activePair);
  await page.unroute("**/v1/audit/events**");
  await page.route("**/v1/audit/events**", async (route) => {
    auditRequests += 1;
    if (auditRequests === 1) {
      await olderGate;
      await route.fulfill({
        status: 503,
        contentType: "application/json",
        body: JSON.stringify({ error: "stale audit failure" }),
      });
      markOlderHandled();
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        events: [{
          id: "latest-audit",
          eventType: "LATEST_AUDIT_SUCCESS",
          actor: { id: "user-1", email: "user@example.test" },
          outcome: "success",
          reason: null,
          anchorStatus: "anchored",
          txHash: null,
          proofHash: null,
          merkleRoot: null,
          createdAt: new Date().toISOString(),
        }],
        pagination: { page: 1, limit: 5, total: 1, totalPages: 1 },
      }),
    });
  });

  await page.goto("/");
  await expect.poll(() => auditRequests).toBe(2);
  await expect(page.getByText("LATEST_AUDIT_SUCCESS", { exact: true })).toBeVisible();

  releaseOlder();
  await olderHandled;
  await page.evaluate(() => new Promise<void>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
  }));

  await expect(page.getByText("LATEST_AUDIT_SUCCESS", { exact: true })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  for (const label of [/Recent success|Th\u00e0nh c\u00f4ng g\u1ea7n \u0111\u00e2y/i, /Recent events|S\u1ef1 ki\u1ec7n g\u1ea7n \u0111\u00e2y/i]) {
    await expect(page.getByText(label).first().locator("..").getByText("1", { exact: true })).toBeVisible();
  }
});
