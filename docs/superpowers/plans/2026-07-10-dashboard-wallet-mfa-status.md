# Dashboard Wallet MFA Status Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace duplicate authenticated TOTP/Wallet-MFA enrollment navigation with one state-aware Wallet MFA entry and show the verified wallet-bound pair compactly in the main Dashboard.

**Architecture:** A pure `deriveWalletMfaState()` helper is the only definition of `active | absent | attention`. A small authenticated resolver route uses that state to choose Dashboard, enrollment, or Security; Dashboard uses the same helper to render and focus a dedicated status card. Setup-token enrollment remains outside authenticated routing and keeps its existing behavior.

**Tech Stack:** React 19, React Router 7, TypeScript, Vite, Tailwind CSS, Playwright Chromium, `@blockchain-mfa/shared` factor types.

---

## File Structure

- Create `apps/web/src/wallet/factorState.ts` — pure wallet-bound pair classification and factor selectors.
- Create `apps/web/src/hooks/useWalletMfaFactorState.ts` — authenticated factor loader with explicit loading/error/retry state.
- Create `apps/web/src/components/wallet/WalletMfaStatusCard.tsx` — compact Dashboard presentation for the atomic pair.
- Create `apps/web/src/pages/WalletMfaEntryPage.tsx` — canonical `/wallet-mfa` resolver and authenticated enrollment guard.
- Modify `apps/web/src/pages/DashboardPage.tsx` — render/focus the card, remove duplicate pair rows, and make actions state-aware.
- Modify `apps/web/src/pages/SecurityPage.tsx` — make attention states terminal: pending polls reconciliation; failed/partial offers recovery instead of guarded enrollment.
- Modify `apps/web/src/components/layout/Sidebar.tsx` — expose one Wallet MFA navigation item.
- Modify `apps/web/src/components/layout/Topbar.tsx` — title the canonical resolver route.
- Modify `apps/web/src/App.tsx` — add resolver route and guard all enrollment/deep-link routes.
- Modify `apps/web/src/i18n/en.ts` and `apps/web/src/i18n/vi.ts` — add status/error/card labels and rename the group heading.
- Create `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts` — pure-state, routing, Dashboard, and sidebar regressions.
- Modify `apps/web/tests/wallet-mfa-flow.browser.spec.ts` — preserve the absent-user legacy redirect regression with the new factor lookup.

Existing uncommitted deployment evidence must be preserved. Every commit below stages explicit web/test paths only; never stage `apps/contracts/deploy/deploy.ts` or `apps/contracts/deployments/zkSyncTestnet.json` as part of this feature.

### Task 1: Define the Wallet MFA presentation state

**Files:**
- Create: `apps/web/src/wallet/factorState.ts`
- Create: `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts`

- [ ] **Step 1: Write the failing pure-state browser test**

Create `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts` with:

```ts
import { expect, test } from "@playwright/test";

test("derives one atomic Wallet MFA presentation state", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async () => {
    const { deriveWalletMfaState } = await import("/src/wallet/factorState.ts");
    type InputFactor = Parameters<typeof deriveWalletMfaState>[0][number];
    const factor = (
      type: "zk_passwordless" | "zk_totp",
      status: "active" | "pending_chain_confirm",
      walletBound = true,
    ) => ({
      id: `${type}-${status}-${walletBound}`,
      type,
      status,
      label: type,
      walletBound,
      confirmedAt: status === "active" ? "2026-07-10T00:01:00.000Z" : null,
      createdAt: "2026-07-10T00:00:00.000Z",
    }) as InputFactor;
    return {
      active: deriveWalletMfaState([
        factor("zk_passwordless", "active"),
        factor("zk_totp", "active"),
      ]),
      partial: deriveWalletMfaState([factor("zk_passwordless", "active")]),
      pending: deriveWalletMfaState([
        factor("zk_passwordless", "active"),
        factor("zk_totp", "pending_chain_confirm"),
      ]),
      absent: deriveWalletMfaState([]),
      legacyOnly: deriveWalletMfaState([
        factor("zk_passwordless", "active", false),
        factor("zk_totp", "active", false),
      ]),
    };
  });

  expect(result).toEqual({
    active: "active",
    partial: "attention",
    pending: "attention",
    absent: "absent",
    legacyOnly: "absent",
  });
});
```

- [ ] **Step 2: Run the test and verify RED**

Run:

```powershell
npm.cmd exec -w apps/web -- playwright test tests/dashboard-wallet-mfa.browser.spec.ts -g "derives one atomic"
```

Expected: FAIL because `/src/wallet/factorState.ts` does not exist.

- [ ] **Step 3: Implement the pure helper**

Create `apps/web/src/wallet/factorState.ts`:

```ts
import type { FactorInfo } from "@blockchain-mfa/shared";

export type WalletMfaPresentationState = "active" | "absent" | "attention";

export function isWalletMfaFactor(factor: FactorInfo): boolean {
  return factor.walletBound &&
    (factor.type === "zk_passwordless" || factor.type === "zk_totp");
}

export function deriveWalletMfaState(factors: FactorInfo[]): WalletMfaPresentationState {
  const walletFactors = factors.filter(isWalletMfaFactor);
  if (walletFactors.length === 0) return "absent";

  const hasZkpass = walletFactors.some((factor) => factor.type === "zk_passwordless");
  const hasZkauth = walletFactors.some((factor) => factor.type === "zk_totp");
  const allActive = walletFactors.every((factor) => factor.status === "active");
  return hasZkpass && hasZkauth && allActive ? "active" : "attention";
}

export function walletMfaFactors(factors: FactorInfo[]): FactorInfo[] {
  return factors.filter(isWalletMfaFactor);
}

export function nonWalletMfaFactors(factors: FactorInfo[]): FactorInfo[] {
  return factors.filter((factor) => !isWalletMfaFactor(factor));
}
```

- [ ] **Step 4: Run the focused test and verify GREEN**

Run the Step 2 command again.

Expected: `1 passed`.

- [ ] **Step 5: Commit the helper**

```powershell
git add -- apps/web/src/wallet/factorState.ts apps/web/tests/dashboard-wallet-mfa.browser.spec.ts
git commit -m "feat(web): classify wallet mfa presentation state"
```

### Task 2: Add one authenticated resolver and enrollment guard

**Files:**
- Create: `apps/web/src/hooks/useWalletMfaFactorState.ts`
- Create: `apps/web/src/pages/WalletMfaEntryPage.tsx`
- Modify: `apps/web/src/App.tsx`
- Modify: `apps/web/src/components/layout/Topbar.tsx`
- Modify: `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts`
- Modify: `apps/web/tests/wallet-mfa-flow.browser.spec.ts`

- [ ] **Step 1: Add failing resolver tests**

Append the following helpers and tests to `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts`:

```ts
const activePair = [
  { id: "zkp", type: "zk_passwordless", status: "active", label: "ZKPass", walletBound: true, confirmedAt: "2026-07-10T00:01:00.000Z", createdAt: "2026-07-10T00:00:00.000Z" },
  { id: "zka", type: "zk_totp", status: "active", label: "zkAuth-300", walletBound: true, confirmedAt: "2026-07-10T00:01:00.000Z", createdAt: "2026-07-10T00:00:00.000Z" },
];

async function installAuthenticatedApi(
  page: import("@playwright/test").Page,
  factors: unknown[] | "error",
) {
  await page.route("**/v1/auth/refresh", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ accessToken: "access-token" }),
  }));
  await page.route("**/v1/auth/me", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({
      user: {
        id: "user-1",
        email: "user@example.test",
        displayName: "User",
        roles: ["member"],
        mfaEnabled: true,
        createdAt: "2026-07-10T00:00:00.000Z",
        lastLoginAt: null,
      },
    }),
  }));
  await page.route("**/v1/factors", (route) => route.fulfill({
    status: factors === "error" ? 503 : 200,
    contentType: "application/json",
    body: factors === "error"
      ? JSON.stringify({ error: { code: "SERVICE_UNAVAILABLE", message: "Unavailable" } })
      : JSON.stringify({ factors, mfaRequired: factors.length > 0 }),
  }));
  await page.route("**/v1/audit/events**", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ events: [], pagination: { page: 1, limit: 5, total: 0, totalPages: 0 } }),
  }));
  await page.route("**/v1/health", (route) => route.fulfill({
    status: 200,
    contentType: "application/json",
    body: JSON.stringify({ status: "ok", database: "connected", redis: "memory", blockchain: "connected" }),
  }));
}

async function mountApp(
  page: import("@playwright/test").Page,
  path: string,
  factors: unknown[] | "error",
) {
  await installAuthenticatedApi(page, factors);
  await page.goto(path);
  await page.evaluate(async () => (await import("/tests/wallet-mfa-harness.tsx")).mountApplication());
}

test("wallet MFA resolver chooses dashboard, enrollment, or security", async ({ page }) => {
  await mountApp(page, "/wallet-mfa", activePair);
  await expect(page).toHaveURL(/\?focus=wallet-mfa$/);

  await mountApp(page, "/wallet-mfa", []);
  await expect(page).toHaveURL(/\/enroll\/wallet-mfa$/);

  await mountApp(page, "/wallet-mfa", [activePair[0]]);
  await expect(page).toHaveURL(/\/security$/);
});

test("active authenticated users cannot reopen enrollment or legacy deep-links", async ({ page }) => {
  for (const path of [
    "/enroll",
    "/enroll/wallet-mfa",
    "/enroll/totp",
    "/enroll/zkpass",
    "/enroll/zkauth",
    "/zkpass",
  ]) {
    await mountApp(page, path, activePair);
    await expect(page).toHaveURL(/\?focus=wallet-mfa$/);
    await expect(page.getByRole("button", { name: /Connect MetaMask|Kết nối MetaMask/i })).toHaveCount(0);
  }
});

test("attention enrollment deep-links go to Security", async ({ page }) => {
  await mountApp(page, "/enroll/wallet-mfa", [activePair[0]]);
  await expect(page).toHaveURL(/\/security$/);
});

test("factor API failure offers retry and never assumes enrollment", async ({ page }) => {
  await mountApp(page, "/wallet-mfa", "error");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: /Retry|Thử lại/i })).toBeVisible();
  await expect(page).toHaveURL(/\/wallet-mfa$/);
});
```

- [ ] **Step 2: Run the resolver tests and verify RED**

```powershell
npm.cmd exec -w apps/web -- playwright test tests/dashboard-wallet-mfa.browser.spec.ts -g "resolver|cannot reopen|attention enrollment|factor API failure"
```

Expected: FAIL because `/wallet-mfa` does not exist, active enrollment still renders the wizard, and failed factor loading has no guarded retry state.

- [ ] **Step 3: Implement the factor-state hook**

Create `apps/web/src/hooks/useWalletMfaFactorState.ts`:

```ts
import { useCallback, useEffect, useState } from "react";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { factorApi } from "../api";
import { deriveWalletMfaState } from "../wallet/factorState";

export function useWalletMfaFactorState() {
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(false);
    try {
      const response = await factorApi.list();
      setFactors(response.factors);
    } catch {
      setError(true);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void reload(); }, [reload]);

  return {
    factors,
    state: deriveWalletMfaState(factors),
    loading,
    error,
    reload,
  };
}
```

- [ ] **Step 4: Implement the resolver page and authenticated guard**

Create `apps/web/src/pages/WalletMfaEntryPage.tsx`:

```tsx
import React from "react";
import { Navigate } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { useWalletMfaFactorState } from "../hooks/useWalletMfaFactorState";
import { useI18n } from "../hooks/useI18n";
import { EnrollWalletMfaPage } from "./EnrollWalletMfaPage";

function ResolverFeedback({ retry }: { retry: () => void }) {
  const { t } = useI18n();
  return (
    <div className="mx-auto max-w-lg py-12">
      <Card padding="lg">
        <p role="alert" className="mb-4 text-sm text-danger-600">{t("walletMfa.statusLoadFailed")}</p>
        <Button className="w-full" onClick={retry}>{t("walletMfa.statusRetry")}</Button>
      </Card>
    </div>
  );
}

function WalletMfaResolution({ enrollWhenAbsent }: { enrollWhenAbsent: boolean }) {
  const { t } = useI18n();
  const { state, loading, error, reload } = useWalletMfaFactorState();
  if (loading) return <div data-testid="wallet-mfa-route-loading" className="py-12 text-center">{t("common.loading")}</div>;
  if (error) return <ResolverFeedback retry={() => void reload()} />;
  if (state === "active") return <Navigate to="/?focus=wallet-mfa" replace />;
  if (state === "attention") return <Navigate to="/security" replace />;
  return enrollWhenAbsent ? <EnrollWalletMfaPage /> : <Navigate to="/enroll/wallet-mfa" replace />;
}

export function WalletMfaEntryPage() {
  return <WalletMfaResolution enrollWhenAbsent={false} />;
}

export function AuthenticatedWalletEnrollmentPage() {
  return <WalletMfaResolution enrollWhenAbsent />;
}
```

- [ ] **Step 5: Wire routes in `App.tsx`**

Import:

```tsx
import {
  AuthenticatedWalletEnrollmentPage,
  WalletMfaEntryPage,
} from "./pages/WalletMfaEntryPage";
```

Replace `WalletEnrollmentRoute` with:

```tsx
export function WalletEnrollmentRoute({ isAuthenticated }: { isAuthenticated: boolean }) {
  const setup = getWalletSetupContext();
  if (!isAuthenticated && !setup) return <Navigate to="/login" replace />;
  if (isAuthenticated) return <AuthenticatedWalletEnrollmentPage />;
  return <EnrollWalletMfaPage setupToken={setup?.setupToken} />;
}
```

Inside the authenticated nested routes add:

```tsx
<Route path="/wallet-mfa" element={isAuthenticated ? <WalletMfaEntryPage /> : <Navigate to="/login" replace />} />
```

Change `/enroll`, `/enroll/totp`, `/enroll/zkpass`, `/enroll/zkauth`, and `/zkpass` redirects from `/enroll/wallet-mfa` to `/wallet-mfa`.

- [ ] **Step 6: Title the resolver and update the existing absent-user regression**

Add the canonical route to `titleMap` in `apps/web/src/components/layout/Topbar.tsx`:

```ts
"/wallet-mfa": "nav.walletMfa",
```

In `apps/web/tests/wallet-mfa-flow.browser.spec.ts`, add this route inside `beforeEach` so its existing legacy redirect test still represents an authenticated user with no wallet-bound pair:

```ts
await page.route("**/v1/factors", (route) => route.fulfill({
  status: 200,
  contentType: "application/json",
  body: JSON.stringify({ factors: [], mfaRequired: false }),
}));
```

Extend that test's `legacyPath` array with `"/enroll/totp"`; keep its expected final URL `/enroll/wallet-mfa` because an absent account is still allowed to enroll.

- [ ] **Step 7: Run focused tests and verify GREEN**

Run the Step 2 command.

Expected: resolver tests pass. The Dashboard focus card assertion is added in Task 4.

- [ ] **Step 8: Commit routing**

```powershell
git add -- apps/web/src/hooks/useWalletMfaFactorState.ts apps/web/src/pages/WalletMfaEntryPage.tsx apps/web/src/components/layout/Topbar.tsx apps/web/src/App.tsx apps/web/tests/dashboard-wallet-mfa.browser.spec.ts apps/web/tests/wallet-mfa-flow.browser.spec.ts
git commit -m "fix(web): guard active wallet mfa enrollment routes"
```

### Task 3: Make Security the terminal attention-state destination

**Files:**
- Modify: `apps/web/src/pages/SecurityPage.tsx`
- Modify: `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts`

- [ ] **Step 1: Add failing Security loop-prevention tests**

Append:

```ts
test("failed or partial Wallet MFA offers recovery without an enrollment loop", async ({ page }) => {
  await mountApp(page, "/wallet-mfa", [
    { ...activePair[0], status: "chain_failed" },
    activePair[1],
  ]);
  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByRole("button", { name: /Recover and rebind wallet|Khôi phục và liên kết lại ví/i }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: /Re-enroll|Đăng ký lại/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Add factor|Thêm yếu tố/i })).toHaveCount(0);
});

test("pending Wallet MFA remains on the reconciliation view", async ({ page }) => {
  await mountApp(page, "/wallet-mfa", [
    activePair[0],
    { ...activePair[1], status: "pending_chain_confirm" },
  ]);
  await expect(page).toHaveURL(/\/security$/);
  await expect(page.getByText(/receipt|biên nhận|giao dịch đăng ký/i)).toBeVisible();
  await expect(page.getByRole("button", { name: /Add factor|Thêm yếu tố/i })).toHaveCount(0);
});
```

- [ ] **Step 2: Run the tests and verify RED**

```powershell
npm.cmd exec -w apps/web -- playwright test tests/dashboard-wallet-mfa.browser.spec.ts -g "enrollment loop|reconciliation view"
```

Expected: FAIL because `SecurityPage` still exposes Add/Re-enroll actions that navigate back into the guarded enrollment route.

- [ ] **Step 3: Make Security actions state-aware**

In `SecurityPage.tsx`, import and derive the shared state:

```tsx
import { deriveWalletMfaState } from "../wallet/factorState";

const walletState = deriveWalletMfaState(factors);
```

Delete `getEnrollRoute`. Change the failed-factor action to recovery:

```tsx
<Button
  size="sm"
  variant="secondary"
  onClick={() => navigate("/recover-wallet")}
>
  {t("security.recoverRebind")}
</Button>
```

Render the factor-card header Add button only when there is no wallet-bound pair:

```tsx
{walletState === "absent" && (
  <Button size="sm" onClick={() => navigate("/wallet-mfa")}>
    <Plus className="h-3.5 w-3.5" />
    {t("security.addFactor")}
  </Button>
)}
```

Change the empty-state enrollment action from `/enroll/totp` to `/wallet-mfa`. Keep the existing four-second polling for `pending_chain_confirm`/`pending_revoke` and keep the existing recovery/rebind guidance whenever wallet-bound factors exist.

- [ ] **Step 4: Run the focused tests and verify GREEN**

Run the Step 2 command again.

Expected: both tests pass; attention never navigates back to enrollment.

- [ ] **Step 5: Commit Security behavior**

```powershell
git add -- apps/web/src/pages/SecurityPage.tsx apps/web/tests/dashboard-wallet-mfa.browser.spec.ts
git commit -m "fix(web): prevent wallet mfa attention redirect loops"
```

### Task 4: Render the compact Dashboard status card

**Files:**
- Create: `apps/web/src/components/wallet/WalletMfaStatusCard.tsx`
- Modify: `apps/web/src/pages/DashboardPage.tsx`
- Modify: `apps/web/src/i18n/en.ts`
- Modify: `apps/web/src/i18n/vi.ts`
- Modify: `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts`

- [ ] **Step 1: Add failing Dashboard assertions**

Append:

```ts
test("dashboard renders and focuses one verified Wallet MFA card", async ({ page }) => {
  await mountApp(page, "/?focus=wallet-mfa", activePair);
  const card = page.getByTestId("wallet-mfa-status-card");
  await expect(card).toBeVisible();
  await expect(card).toHaveAttribute("data-state", "active");
  await expect(card).toHaveAttribute("data-focused", "true");
  await expect(card.getByText(/Verified|Đã xác thực/i)).toBeVisible();
  await expect(card.getByText("ZKPass")).toBeVisible();
  await expect(card.getByText(/zkAuth.*Google Authenticator/i)).toBeVisible();
  await expect(page.getByText("zk_passwordless", { exact: true })).toHaveCount(0);
  await expect(page.getByText("zk_totp", { exact: true })).toHaveCount(0);
  await expect(card).toHaveAttribute("data-focused", "false", { timeout: 3500 });
});

test("dashboard never labels a partial pair as verified", async ({ page }) => {
  await mountApp(page, "/", [activePair[0]]);
  const card = page.getByTestId("wallet-mfa-status-card");
  await expect(card).toHaveAttribute("data-state", "attention");
  await expect(card.getByText(/Needs attention|Cần xử lý/i)).toBeVisible();
  await expect(card.getByText(/Verified|Đã xác thực/i)).toHaveCount(0);
});

test("dashboard factor actions use the state-aware resolver", async ({ page }) => {
  await mountApp(page, "/", activePair);
  await page.getByRole("button", { name: /Add|Thêm/i }).click();
  await expect(page).toHaveURL(/\?focus=wallet-mfa$/);

  await mountApp(page, "/", []);
  await page.getByRole("button", { name: /Add|Thêm/i }).click();
  await expect(page).toHaveURL(/\/enroll\/wallet-mfa$/);

  await mountApp(page, "/", [activePair[0]]);
  await page.getByRole("button", { name: /Add|Thêm/i }).click();
  await expect(page).toHaveURL(/\/security$/);
});

test("dashboard factor API failure shows retry without assuming absence", async ({ page }) => {
  await mountApp(page, "/", "error");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("button", { name: /Retry|Thử lại/i })).toBeVisible();
  await expect(page).toHaveURL(/\/$/);
});
```

- [ ] **Step 2: Run the Dashboard tests and verify RED**

```powershell
npm.cmd exec -w apps/web -- playwright test tests/dashboard-wallet-mfa.browser.spec.ts -g "dashboard"
```

Expected: FAIL because the status card is missing.

- [ ] **Step 3: Implement `WalletMfaStatusCard`**

Create `apps/web/src/components/wallet/WalletMfaStatusCard.tsx`:

```tsx
import React, { forwardRef } from "react";
import { Activity, Fingerprint, ShieldCheck } from "lucide-react";
import type { FactorInfo } from "@blockchain-mfa/shared";
import type { WalletMfaPresentationState } from "../../wallet/factorState";
import { useI18n } from "../../hooks/useI18n";
import type { LocaleKey } from "../../i18n/en";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { cn } from "../../lib/cn";

interface Props {
  factors: FactorInfo[];
  state: Exclude<WalletMfaPresentationState, "absent">;
  focused: boolean;
  onManage: () => void;
}

export const WalletMfaStatusCard = forwardRef<HTMLDivElement, Props>(function WalletMfaStatusCard(
  { factors, state, focused, onManage },
  ref,
) {
  const { t } = useI18n();
  const active = state === "active";
  const statusFor = (type: "zk_passwordless" | "zk_totp") => {
    const matching = factors.filter((factor) => factor.type === type);
    if (matching.length === 0) return "missing";
    return matching.find((factor) => factor.status !== "active")?.status ?? "active";
  };
  const zkpStatus = statusFor("zk_passwordless");
  const zkauthStatus = statusFor("zk_totp");
  const statusKey: Record<FactorInfo["status"] | "missing", LocaleKey> = {
    active: "security.statusActive",
    pending: "security.statusPending",
    pending_chain_confirm: "security.statusPendingChainConfirm",
    pending_revoke: "security.statusPendingRevoke",
    chain_failed: "security.statusChainFailed",
    revoked: "security.statusRevoked",
    missing: "walletMfa.statusMissing",
  };
  return (
    <div
      id="wallet-mfa-status"
      ref={ref}
      tabIndex={-1}
      data-testid="wallet-mfa-status-card"
      data-state={state}
      data-focused={focused ? "true" : "false"}
      className={cn(
        "rounded-xl border border-border-default bg-surface-card-hover p-4 outline-none transition-shadow",
        focused && "ring-2 ring-primary-500 ring-offset-2 ring-offset-bg",
      )}
    >
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary-500/10 text-primary-500">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-text">{t("walletMfa.statusTitle")}</h3>
            <p className="text-micro text-text-subtle">{t("walletMfa.statusNetwork")}</p>
          </div>
        </div>
        <Badge variant={active ? "success" : "warning"} dot>
          {t(active ? "walletMfa.statusVerified" : "walletMfa.statusAttention")}
        </Badge>
      </div>
      <div className="space-y-2">
        <div className="flex items-center justify-between rounded-lg bg-surface-card-active px-3 py-2">
          <span className="flex items-center gap-2 text-sm text-text"><Fingerprint className="h-4 w-4" />ZKPass</span>
          <Badge variant={zkpStatus === "active" ? "success" : "warning"}>{t(statusKey[zkpStatus])}</Badge>
        </div>
        <div className="flex items-center justify-between rounded-lg bg-surface-card-active px-3 py-2">
          <span className="flex items-center gap-2 text-sm text-text"><Activity className="h-4 w-4" />{t("walletMfa.statusZkAuth")}</span>
          <Badge variant={zkauthStatus === "active" ? "success" : "warning"}>{t(statusKey[zkauthStatus])}</Badge>
        </div>
      </div>
      <Button className="mt-4 w-full" size="sm" variant="secondary" onClick={onManage}>
        {t("walletMfa.statusManage")}
      </Button>
    </div>
  );
});
```

- [ ] **Step 4: Integrate the card in `DashboardPage.tsx`**

Replace the React and router imports, then add the card/helper imports:

```tsx
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { WalletMfaStatusCard } from "../components/wallet/WalletMfaStatusCard";
import {
  deriveWalletMfaState,
  nonWalletMfaFactors,
  walletMfaFactors,
} from "../wallet/factorState";
```

Replace the one-shot effect with a reloadable loader:

```tsx
const [factorError, setFactorError] = useState(false);
const [highlightWalletMfa, setHighlightWalletMfa] = useState(false);
const [searchParams] = useSearchParams();
const walletCardRef = useRef<HTMLDivElement>(null);

const loadDashboard = useCallback(async () => {
  setLoading(true);
  setFactorError(false);
  const [factorResult, auditResult] = await Promise.allSettled([
    factorApi.list(),
    auditApi.events({ page: 1, limit: 5 }),
  ]);
  if (factorResult.status === "fulfilled") setFactors(factorResult.value.factors);
  else setFactorError(true);
  if (auditResult.status === "fulfilled") setRecentEvents(auditResult.value.events);
  setLoading(false);
}, []);

useEffect(() => { void loadDashboard(); }, [loadDashboard]);

const walletState = useMemo(() => deriveWalletMfaState(factors), [factors]);
const boundFactors = useMemo(() => walletMfaFactors(factors), [factors]);
const otherFactors = useMemo(() => nonWalletMfaFactors(factors), [factors]);
const focusWalletMfa = searchParams.get("focus") === "wallet-mfa" && walletState !== "absent";

useEffect(() => {
  if (!loading && focusWalletMfa) {
    walletCardRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    walletCardRef.current?.focus({ preventScroll: true });
    setHighlightWalletMfa(true);
    const timer = window.setTimeout(() => setHighlightWalletMfa(false), 2500);
    return () => window.clearTimeout(timer);
  }
}, [focusWalletMfa, loading]);
```

Change every Dashboard enrollment action to `navigate("/wallet-mfa")`. Replace the entire conditional body after the factor card's `CardHeader` with:

```tsx
{loading ? (
  <div className="space-y-3">
    {[1, 2, 3].map((i) => (
      <Skeleton key={i} className="h-14 w-full rounded-lg" />
    ))}
  </div>
) : factorError ? (
  <div className="space-y-3" role="alert">
    <p className="text-sm text-danger-600">{t("walletMfa.statusLoadFailed")}</p>
    <Button size="sm" onClick={() => void loadDashboard()}>{t("walletMfa.statusRetry")}</Button>
  </div>
) : walletState === "absent" && otherFactors.length === 0 ? (
  <EmptyState
    icon={ShieldCheck}
    title={t("dashboard.noFactors")}
    description={t("dashboard.noFactorsDesc")}
    action={
      <Button size="sm" onClick={() => navigate("/wallet-mfa")}>
        <Plus className="h-3.5 w-3.5" />
        {t("dashboard.enrollFactor")}
      </Button>
    }
  />
) : (
  <div className="space-y-3">
    {walletState !== "absent" && (
      <WalletMfaStatusCard
        ref={walletCardRef}
        factors={boundFactors}
        state={walletState}
        focused={highlightWalletMfa}
        onManage={() => navigate("/security")}
      />
    )}
    {otherFactors.map((factor) => (
      <div
        key={factor.id}
        className="flex items-center justify-between rounded-lg border border-border-default bg-surface-card-hover px-3 py-3 transition-all duration-150 hover:border-border-strong hover:bg-surface-card-active"
      >
        <div className="flex items-center gap-3">
          <div
            className={cn(
              "flex h-9 w-9 items-center justify-center rounded-lg",
              getFactorIconBg(factor.type),
            )}
          >
            {getFactorIcon(factor.type)}
          </div>
          <div>
            <p className="text-sm font-medium text-text">{factor.label || factor.type}</p>
            <p className="text-micro text-text-subtle">{factor.type}</p>
          </div>
        </div>
        <Badge
          variant={factor.status === "active" ? "success" : factor.status === "pending" ? "warning" : "danger"}
          dot
        >
          {factor.status}
        </Badge>
      </div>
    ))}
  </div>
)}
```

- [ ] **Step 5: Add localized strings**

Add identical keys to the English and Vietnamese dictionaries:

```ts
// en.ts
"walletMfa.statusTitle": "Wallet MFA",
"walletMfa.statusNetwork": "MetaMask + zkSync Era Sepolia (chain 300)",
"walletMfa.statusVerified": "Verified",
"walletMfa.statusAttention": "Needs attention",
"walletMfa.statusZkAuth": "zkAuth / Google Authenticator",
"walletMfa.statusManage": "Manage security",
"walletMfa.statusLoadFailed": "Unable to load Wallet MFA status.",
"walletMfa.statusRetry": "Retry",
"walletMfa.statusMissing": "Missing",

// vi.ts
"walletMfa.statusTitle": "MFA ví",
"walletMfa.statusNetwork": "MetaMask + zkSync Era Sepolia (chain 300)",
"walletMfa.statusVerified": "Đã xác thực",
"walletMfa.statusAttention": "Cần xử lý",
"walletMfa.statusZkAuth": "zkAuth / Google Authenticator",
"walletMfa.statusManage": "Quản lý bảo mật",
"walletMfa.statusLoadFailed": "Không thể tải trạng thái MFA ví.",
"walletMfa.statusRetry": "Thử lại",
"walletMfa.statusMissing": "Thiếu",
```

- [ ] **Step 6: Run Dashboard tests and verify GREEN**

Run the Step 2 command.

Expected: both Dashboard tests pass.

- [ ] **Step 7: Commit the Dashboard card**

```powershell
git add -- apps/web/src/components/wallet/WalletMfaStatusCard.tsx apps/web/src/pages/DashboardPage.tsx apps/web/src/i18n/en.ts apps/web/src/i18n/vi.ts apps/web/tests/dashboard-wallet-mfa.browser.spec.ts
git commit -m "feat(web): show verified wallet mfa on dashboard"
```

### Task 5: Collapse authenticated navigation to one Wallet MFA item

**Files:**
- Modify: `apps/web/src/components/layout/Sidebar.tsx`
- Modify: `apps/web/src/i18n/en.ts`
- Modify: `apps/web/src/i18n/vi.ts`
- Modify: `apps/web/tests/dashboard-wallet-mfa.browser.spec.ts`

- [ ] **Step 1: Add the failing navigation test**

Append:

```ts
test("authenticated sidebar exposes one Wallet MFA entry", async ({ page }) => {
  await mountApp(page, "/", activePair);
  await expect(page.getByTestId("wallet-mfa-nav")).toHaveCount(1);
  await expect(page.getByTestId("wallet-mfa-nav")).toHaveAttribute("href", "/wallet-mfa");
  await expect(page.getByRole("link", { name: /^TOTP$/i })).toHaveCount(0);
});
```

- [ ] **Step 2: Run the navigation test and verify RED**

```powershell
npm.cmd exec -w apps/web -- playwright test tests/dashboard-wallet-mfa.browser.spec.ts -g "sidebar exposes one"
```

Expected: FAIL because two enrollment items still render and no resolver link exists.

- [ ] **Step 3: Simplify `Sidebar.tsx`**

Remove the `Smartphone` import. Replace `enrollNav` with:

```tsx
const walletMfaNav: NavItem[] = [
  { to: "/wallet-mfa", labelKey: "nav.walletMfa", icon: WalletCards },
];

const groups: NavGroup[] = [
  { labelKey: "sidebar.main", items: mainNav },
  { labelKey: "sidebar.authentication", items: walletMfaNav },
];
```

Extend `NavItem` with optional `testId?: string`, set `testId: "wallet-mfa-nav"`, and pass `data-testid={item.testId}` to `NavLink`.

Use this final array:

```tsx
const walletMfaNav: NavItem[] = [
  { to: "/wallet-mfa", labelKey: "nav.walletMfa", icon: WalletCards, testId: "wallet-mfa-nav" },
];
```

- [ ] **Step 4: Add the group localization**

Add:

```ts
// en.ts
"sidebar.authentication": "Authentication",

// vi.ts
"sidebar.authentication": "Xác thực",
```

Keep old localization keys if referenced by archived/non-authenticated UI; remove them only if `rg` proves they have no consumers.

- [ ] **Step 5: Run navigation and full feature tests**

```powershell
npm.cmd exec -w apps/web -- playwright test tests/dashboard-wallet-mfa.browser.spec.ts
```

Expected: all tests in the file pass.

- [ ] **Step 6: Commit navigation**

```powershell
git add -- apps/web/src/components/layout/Sidebar.tsx apps/web/src/i18n/en.ts apps/web/src/i18n/vi.ts apps/web/tests/dashboard-wallet-mfa.browser.spec.ts
git commit -m "fix(web): collapse wallet mfa navigation"
```

### Task 6: Verify regressions and hand off

**Files:**
- Verify only; no production file changes expected.

- [ ] **Step 1: Run web type checking**

```powershell
npm.cmd run lint -w apps/web
```

Expected: exit `0`.

- [ ] **Step 2: Run all browser tests**

```powershell
npm.cmd run test:browser -w apps/web
```

Expected: all existing wallet enrollment/login/recovery tests plus the new Dashboard tests pass.

- [ ] **Step 3: Run the production web build**

```powershell
npm.cmd run build -w apps/web
```

Expected: exit `0`; existing large Groth16 chunk warnings are allowed.

- [ ] **Step 4: Run root lint and API tests**

```powershell
npm.cmd run lint
npm.cmd run test
```

Expected: exit `0`; API behavior remains unchanged.

- [ ] **Step 5: Inspect the final diff without staging deployment evidence**

```powershell
git status --short
git diff --check
git diff -- apps/web/src apps/web/tests
```

Expected: no conflict markers or whitespace errors. `apps/contracts/deploy/deploy.ts` and `apps/contracts/deployments/zkSyncTestnet.json` may remain modified from the separate testnet-deployment task and must not be bundled into a web commit.

- [ ] **Step 6: Request independent review**

Ask the reviewer to verify:

- active users never invoke MetaMask from authenticated enrollment/deep links;
- absent users can still enroll;
- attention state never appears verified;
- setup-token enrollment remains unchanged;
- no duplicate TOTP/Wallet-MFA authenticated navigation remains;
- no secrets or factor state are persisted locally.

Expected: reviewer returns `APPROVED` or exact actionable findings before push.
