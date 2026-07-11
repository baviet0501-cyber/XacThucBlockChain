# Enrollment Factor Status Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the ZKPass and zkAuth enrollment routes load the matching server factor and show its current status and recovery action instead of always showing enrollment controls.

**Architecture:** Add a focused hook that resolves one factor type from `factorApi.list`, plus a shared gate component that renders loading, load-error, factor-status, or enrollment content. Keep all MetaMask, encryption, proof, transaction, and confirmation logic inside the existing protocol pages and inject factor listing through their service interfaces for deterministic browser tests.

**Tech Stack:** React 18, TypeScript, React Router, Vite, Playwright, `@blockchain-mfa/shared`, existing UI primitives.

---

## File Structure

- Create `apps/web/src/hooks/useEnrollmentFactor.ts`: load and reload one protocol's factor, expose fail-closed view state, and allow a retryable factor to enter enrollment mode for the current page session.
- Create `apps/web/src/components/security/EnrollmentFactorGate.tsx`: render loading, error, active, and status-specific cards without owning API calls.
- Modify `apps/web/src/pages/EnrollZkPassPage.tsx`: inject factor listing, gate enrollment UI, and refresh factor state after enrollment.
- Modify `apps/web/src/pages/EnrollZkAuthPage.tsx`: inject factor listing, gate setup/confirmation UI, reset local artifacts when restarting, and refresh after confirmation.
- Modify `apps/web/tests/independent-zk-factors-harness.tsx`: simulate factor statuses, load failures, reloads, successful activation, and Security navigation.
- Modify `apps/web/tests/independent-zk-factors.browser.spec.ts`: cover active factors, every non-active status/action, fail-closed loading errors, and unchanged enrollment order.

### Task 1: Load Factor State And Hide Existing Active Enrollments

**Files:**
- Create: `apps/web/src/hooks/useEnrollmentFactor.ts`
- Create: `apps/web/src/components/security/EnrollmentFactorGate.tsx`
- Modify: `apps/web/src/pages/EnrollZkPassPage.tsx`
- Modify: `apps/web/src/pages/EnrollZkAuthPage.tsx`
- Modify: `apps/web/tests/independent-zk-factors-harness.tsx`
- Test: `apps/web/tests/independent-zk-factors.browser.spec.ts`

- [ ] **Step 1: Extend the browser harness with factor-list scenarios**

Add shared option and factor builders near the current `factor` helper:

```tsx
import type { FactorInfo } from "@blockchain-mfa/shared";

type EnrollmentFactorScenario = {
  factorStatus?: FactorInfo["status"] | "none";
  listFailures?: number;
};

function enrollmentFactor(
  type: FactorInfo["type"],
  status: FactorInfo["status"]
): FactorInfo {
  return {
    id: `${type}-factor`,
    type,
    status,
    label: type === "zk_passwordless" ? "ZKPass" : "zkAuth",
    walletBound: true,
    confirmedAt: status === "active" ? "2026-07-12T00:00:00.000Z" : null,
    createdAt: "2026-07-12T00:00:00.000Z",
  };
}
```

Change `mountZkPassEnrollment` and `mountZkAuthEnrollment` to accept an options object. Each service object must include a runtime `listFactors` function even before the production interface is changed:

```tsx
export function mountZkPassEnrollment(options: EnrollmentFactorScenario = {}) {
  const harness = state();
  let failuresRemaining = options.listFailures ?? 0;
  let factorStatus = options.factorStatus ?? "none";

  const listFactors = async () => {
    harness.calls.push("factors.list");
    if (failuresRemaining > 0) {
      failuresRemaining--;
      throw new Error("factor status unavailable");
    }
    return {
      factors: factorStatus === "none"
        ? []
        : [enrollmentFactor("zk_passwordless", factorStatus)],
      mfaRequired: factorStatus === "active",
    };
  };

  render(<Routes>
    <Route path="/" element={<EnrollZkPassPage services={services} />} />
    <Route path="/security" element={<LocationProbe />} />
  </Routes>);
}
```

Add `listFactors,` as the first property of the current ZKPass service object. For zkAuth, define the same closure with `enrollmentFactor("zk_totp", factorStatus)` and add it to the current zkAuth service object. Do not change the existing authorization, artifact, proof, encryption, transaction, enrollment, or confirmation implementations in this step.

Use the same pattern for zkAuth with `enrollmentFactor("zk_totp", factorStatus)`. Preserve the existing confirmation mode option by changing its signature to:

```tsx
export function mountZkAuthEnrollment(options: EnrollmentFactorScenario & {
  confirmationMode?: "success" | "retry";
} = {})
```

- [ ] **Step 2: Write browser tests for active factors and fail-closed loading errors**

Add these tests before changing production pages:

```ts
test("active enrollment routes show status instead of enrollment controls", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "active" as any }));
  await expect(page.getByRole("heading", { name: "ZKPass is active" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toHaveCount(0);

  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ factorStatus: "active" as any }));
  await expect(page.getByRole("heading", { name: "zkAuth is active" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Prepare zkAuth" })).toHaveCount(0);
});

test("factor status load failures hide enrollment and can be retried", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ listFailures: 1 }));

  await expect(page.getByRole("alert")).toContainText("factor status unavailable");
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toBeVisible();
  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls
    .filter((call) => call === "factors.list").length)).toBe(2);
});
```

- [ ] **Step 3: Run the new tests and verify RED**

Run:

```bash
npm run test:browser -w apps/web -- --grep "active enrollment routes|factor status load failures"
```

Expected: FAIL because both pages still render enrollment controls and never call `listFactors`.

- [ ] **Step 4: Create the factor-loading hook**

Create `apps/web/src/hooks/useEnrollmentFactor.ts`:

```ts
import { useCallback, useEffect, useState } from "react";
import type { FactorInfo } from "@blockchain-mfa/shared";

export type FactorListResult = {
  factors: FactorInfo[];
  mfaRequired: boolean;
};

export type EnrollmentFactorView =
  | { kind: "loading" }
  | { kind: "load_error"; message: string }
  | { kind: "enrollment" }
  | { kind: "factor"; factor: FactorInfo };

function errorMessage(cause: unknown): string {
  const apiError = cause as { error?: string };
  if (apiError?.error) return apiError.error;
  return cause instanceof Error ? cause.message : "Unable to load factor status";
}

export function useEnrollmentFactor(
  type: FactorInfo["type"],
  listFactors: () => Promise<FactorListResult>
) {
  const [view, setView] = useState<EnrollmentFactorView>({ kind: "loading" });

  const reload = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const result = await listFactors();
      const factor = result.factors.find((candidate) => candidate.type === type);
      setView(factor ? { kind: "factor", factor } : { kind: "enrollment" });
    } catch (cause) {
      setView({ kind: "load_error", message: errorMessage(cause) });
    }
  }, [listFactors, type]);

  useEffect(() => {
    void reload();
  }, [reload]);

  return {
    view,
    reload,
    restart: () => setView({ kind: "enrollment" }),
  };
}
```

- [ ] **Step 5: Create the initial enrollment gate**

Create `apps/web/src/components/security/EnrollmentFactorGate.tsx`:

```tsx
import React from "react";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import type { EnrollmentFactorView } from "../../hooks/useEnrollmentFactor";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { Skeleton, SkeletonText } from "../ui/Skeleton";

export function EnrollmentFactorGate({
  protocol,
  view,
  onReload,
  children,
}: {
  protocol: "ZKPass" | "zkAuth";
  view: EnrollmentFactorView;
  onReload(): void;
  children: React.ReactNode;
}) {
  if (view.kind === "loading") {
    return <Card padding="lg">
      <div className="space-y-4" aria-label={`Loading ${protocol} status`}>
        <Skeleton className="mx-auto h-10 w-10 rounded-full" />
        <SkeletonText lines={3} />
      </div>
    </Card>;
  }

  if (view.kind === "load_error") {
    return <Card padding="lg">
      <div className="space-y-4 text-center">
        <ShieldAlert className="mx-auto h-10 w-10 text-danger-600" />
        <h2 className="text-subtitle text-text">Unable to load {protocol} status</h2>
        <p role="alert" className="text-sm text-danger-600">{view.message}</p>
        <Button className="w-full" onClick={onReload}>Try again</Button>
      </div>
    </Card>;
  }

  if (view.kind === "enrollment") return <>{children}</>;

  if (view.factor.status === "active") {
    return <Card padding="lg">
      <div className="space-y-4 text-center">
        <CheckCircle2 className="mx-auto h-10 w-10 text-accent-green-500" />
        <h2 className="text-subtitle text-text">{protocol} is active</h2>
        <p className="text-sm text-text-muted">
          This authentication factor is already active for your account.
        </p>
      </div>
    </Card>;
  }

  return <Card padding="lg">
    <div className="space-y-4 text-center">
      <h2 className="text-subtitle text-text">{protocol} status: {view.factor.status}</h2>
    </div>
  </Card>;
}
```

- [ ] **Step 6: Integrate the gate into both enrollment pages**

Add to each service interface:

```ts
listFactors: typeof factorApi.list;
```

Add to each default service object:

```ts
listFactors: factorApi.list,
```

In ZKPass, replace the current `<Card padding="lg">` opening tag with:

```tsx
const factorState = useEnrollmentFactor("zk_passwordless", services.listFactors);

<EnrollmentFactorGate
  protocol="ZKPass"
  view={factorState.view}
  onReload={() => void factorState.reload()}
>
  <Card padding="lg">
```

Keep the current Card children in place, then replace the Card's matching closing tag with:

```tsx
  </Card>
</EnrollmentFactorGate>
```

In zkAuth, replace the current `<Card padding="lg">` opening tag with:

```tsx
const factorState = useEnrollmentFactor("zk_totp", services.listFactors);

<EnrollmentFactorGate
  protocol="zkAuth"
  view={factorState.view}
  onReload={() => void factorState.reload()}
>
  <Card padding="lg">
```

Keep the current Card children in place, then replace the Card's matching closing tag with:

```tsx
  </Card>
</EnrollmentFactorGate>
```

- [ ] **Step 7: Update existing browser call-order expectations**

Because every enrollment mount now loads factor state first, prepend `"factors.list"` to the expected call arrays in the existing ZKPass, zkAuth, confirmation-retry, and operation-disposal tests. Do not add a second factor-list call yet; post-success refresh belongs to Task 3.

- [ ] **Step 8: Run targeted and existing enrollment tests**

Run:

```bash
npm run test:browser -w apps/web -- --grep "active enrollment routes|factor status load failures|enrollment sends|retries only|disposes"
```

Expected: PASS.

- [ ] **Step 9: Commit Task 1**

```bash
git add apps/web/src/hooks/useEnrollmentFactor.ts apps/web/src/components/security/EnrollmentFactorGate.tsx apps/web/src/pages/EnrollZkPassPage.tsx apps/web/src/pages/EnrollZkAuthPage.tsx apps/web/tests/independent-zk-factors-harness.tsx apps/web/tests/independent-zk-factors.browser.spec.ts
git commit -m "feat(web): show active factors on enrollment routes"
```

### Task 2: Render Every Factor Status And Its Action

**Files:**
- Modify: `apps/web/src/components/security/EnrollmentFactorGate.tsx`
- Modify: `apps/web/src/pages/EnrollZkPassPage.tsx`
- Modify: `apps/web/src/pages/EnrollZkAuthPage.tsx`
- Modify: `apps/web/tests/independent-zk-factors-harness.tsx`
- Test: `apps/web/tests/independent-zk-factors.browser.spec.ts`

- [ ] **Step 1: Add status-action browser tests**

Add tests covering retryable statuses:

```ts
test("retryable factor statuses can restart enrollment", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "chain_failed" as any }));
  await expect(page.getByRole("heading", { name: "ZKPass blockchain enrollment failed" })).toBeVisible();
  await page.getByRole("button", { name: "Restart enrollment" }).click();
  await expect(page.getByRole("button", { name: "Enroll ZKPass" })).toBeVisible();

  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkAuthEnrollment({ factorStatus: "pending" as any }));
  await expect(page.getByRole("heading", { name: "zkAuth confirmation is pending" })).toBeVisible();
  await page.getByRole("button", { name: "Restart enrollment" }).click();
  await expect(page.getByRole("button", { name: "Prepare zkAuth" })).toBeVisible();
});
```

Add reload coverage:

```ts
test("pending blockchain confirmation can reload factor status", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx"))
    .mountZkPassEnrollment({ factorStatus: "pending_chain_confirm" as any }));
  await expect(page.getByRole("heading", { name: "ZKPass is waiting for blockchain confirmation" })).toBeVisible();
  await page.getByRole("button", { name: "Reload status" }).click();
  await expect.poll(() => page.evaluate(() => window.__independentZkHarness!.calls
    .filter((call) => call === "factors.list").length)).toBe(2);
});
```

Add Security navigation coverage for both blocked statuses:

```ts
for (const status of ["pending_revoke", "upgrade_required"] as const) {
  test(`${status} directs enrollment to Security`, async ({ page }) => {
    await page.goto("/");
    await page.evaluate(async ({ status }) => (await import("/tests/independent-zk-factors-harness.tsx"))
      .mountZkPassEnrollment({ factorStatus: status as any }), { status });
    await page.getByRole("button", { name: "Manage in Security" }).click();
    await expect(page.getByTestId("location")).toHaveText("/security");
  });
}
```

- [ ] **Step 2: Run the status-action tests and verify RED**

Run:

```bash
npm run test:browser -w apps/web -- --grep "retryable factor statuses|pending blockchain confirmation|directs enrollment to Security"
```

Expected: FAIL because non-active statuses still use the generic status card and have no actions.

- [ ] **Step 3: Expand the shared gate status mapping**

Add the factor type import:

```tsx
import type { FactorInfo } from "@blockchain-mfa/shared";
```

Update the component props:

```tsx
type EnrollmentFactorGateProps = {
  protocol: "ZKPass" | "zkAuth";
  view: EnrollmentFactorView;
  onReload(): void;
  onRestart(): void;
  onManage(): void;
  children: React.ReactNode;
};
```

Replace the generic non-active card with an exhaustive presentation function:

```tsx
function factorPresentation(
  protocol: "ZKPass" | "zkAuth",
  status: FactorInfo["status"]
) {
  switch (status) {
    case "active":
      return {
        title: `${protocol} is active`,
        description: "This authentication factor is already active for your account.",
        tone: "success" as const,
      };
    case "pending":
      return {
        title: `${protocol} confirmation is pending`,
        description: "Confirmation was not completed. Restart enrollment to create fresh client artifacts.",
        action: "restart" as const,
      };
    case "pending_chain_confirm":
      return {
        title: `${protocol} is waiting for blockchain confirmation`,
        description: "Do not submit a duplicate enrollment while the previous transaction is pending.",
        action: "reload" as const,
      };
    case "pending_revoke":
      return {
        title: `${protocol} revocation is in progress`,
        description: "Manage the existing factor before attempting another enrollment.",
        action: "manage" as const,
      };
    case "chain_failed":
      return {
        title: `${protocol} blockchain enrollment failed`,
        description: "The previous blockchain transaction did not activate this factor.",
        action: "restart" as const,
      };
    case "upgrade_required":
      return {
        title: `${protocol} requires a security upgrade`,
        description: "Revoke the legacy factor in Security before enrolling its encrypted replacement.",
        action: "manage" as const,
      };
    default:
      return {
        title: `${protocol} enrollment is unavailable`,
        description: `Current factor status: ${status}`,
      };
  }
}
```

Render the action with exact accessible labels:

```tsx
{presentation.action === "restart" && (
  <Button className="w-full" onClick={onRestart}>Restart enrollment</Button>
)}
{presentation.action === "reload" && (
  <Button className="w-full" onClick={onReload}>Reload status</Button>
)}
{presentation.action === "manage" && (
  <Button className="w-full" onClick={onManage}>Manage in Security</Button>
)}
```

- [ ] **Step 4: Wire restart and Security navigation in ZKPass**

Import `useNavigate`, create the callbacks, and pass them to the gate:

```tsx
const navigate = useNavigate();
const restartEnrollment = () => {
  setError("");
  setCompleted(false);
  factorState.restart();
};

<EnrollmentFactorGate
  protocol="ZKPass"
  view={factorState.view}
  onReload={() => void factorState.reload()}
  onRestart={restartEnrollment}
  onManage={() => navigate("/security")}
>
```

- [ ] **Step 5: Wire restart and Security navigation in zkAuth**

Reset all browser-local enrollment artifacts before exposing the setup UI:

```tsx
const navigate = useNavigate();
const restartEnrollment = () => {
  disposeOperation();
  setArtifacts(null);
  setAuthorization(null);
  setEnrollmentMetadata(null);
  setConfirmation(null);
  setToken("");
  setError("");
  setCompleted(false);
  factorState.restart();
};

<EnrollmentFactorGate
  protocol="zkAuth"
  view={factorState.view}
  onReload={() => void factorState.reload()}
  onRestart={restartEnrollment}
  onManage={() => navigate("/security")}
>
```

- [ ] **Step 6: Run the targeted status tests**

Run:

```bash
npm run test:browser -w apps/web -- --grep "retryable factor statuses|pending blockchain confirmation|directs enrollment to Security"
```

Expected: PASS.

- [ ] **Step 7: Commit Task 2**

```bash
git add apps/web/src/components/security/EnrollmentFactorGate.tsx apps/web/src/pages/EnrollZkPassPage.tsx apps/web/src/pages/EnrollZkAuthPage.tsx apps/web/tests/independent-zk-factors-harness.tsx apps/web/tests/independent-zk-factors.browser.spec.ts
git commit -m "feat(web): add enrollment status recovery actions"
```

### Task 3: Refresh Server State After Successful Enrollment

**Files:**
- Modify: `apps/web/src/pages/EnrollZkPassPage.tsx`
- Modify: `apps/web/src/pages/EnrollZkAuthPage.tsx`
- Modify: `apps/web/tests/independent-zk-factors-harness.tsx`
- Test: `apps/web/tests/independent-zk-factors.browser.spec.ts`

- [ ] **Step 1: Make the harness activate factors after successful protocol completion**

In the ZKPass harness, change the enroll service to update its closure state:

```tsx
enroll: async (data) => {
  harness.calls.push("zkpass.enroll");
  harness.enrollments.push(data);
  factorStatus = "active" as FactorInfo["status"];
  return { factorId: "factor", status: "active" };
},
```

In the zkAuth harness, update the confirm service only after a successful confirmation:

```tsx
confirm: async () => {
  confirmationAttempts++;
  harness.calls.push(`zkauth.confirm:${confirmationAttempts}`);
  if (options.confirmationMode === "retry" && confirmationAttempts === 1) {
    throw new Error("invalid confirmation");
  }
  factorStatus = "active" as FactorInfo["status"];
  return { status: "active" };
},
```

- [ ] **Step 2: Strengthen successful enrollment tests**

Update the existing ZKPass expected calls:

```ts
[
  "factors.list",
  "enrollment.metadata",
  "wallet:enroll",
  "zkpass.enrollment-challenge",
  "zkpass.secret",
  "zkpass.proof",
  "wallet:encrypt-zkpass",
  "zkpass.transaction",
  "zkpass.enroll",
  "factors.list",
  "wallet.dispose",
]
```

After the call-order assertion, add:

```ts
await expect(page.getByRole("heading", { name: "ZKPass is active" })).toBeVisible();
```

Update the successful zkAuth expected calls so the final entries are:

```ts
"zkauth.proof",
"zkauth.confirm:1",
"factors.list",
"wallet.dispose",
```

Then assert:

```ts
await expect(page.getByRole("heading", { name: "zkAuth is active" })).toBeVisible();
```

- [ ] **Step 3: Run successful enrollment tests and verify RED**

Run:

```bash
npm run test:browser -w apps/web -- --grep "ZKPass enrollment sends|zkAuth enrollment sends"
```

Expected: FAIL because successful flows still set local `completed` state without reloading `/factors`.

- [ ] **Step 4: Replace local completion state with server refresh in ZKPass**

Remove:

```tsx
const [completed, setCompleted] = useState(false);
```

After `services.enroll(...)`, call:

```tsx
await factorState.reload();
```

Remove the completed branch inside the enrollment card so the card only contains the existing enrollment explanation, error, and button. Remove `setCompleted(false)` from `restartEnrollment`.

- [ ] **Step 5: Replace local completion state with server refresh in zkAuth**

Remove:

```tsx
const [completed, setCompleted] = useState(false);
```

After successful `services.confirm(...)`, use this order:

```tsx
setToken("");
await factorState.reload();
disposeOperation();
```

Remove the completed branch from the card and remove `setCompleted(false)` from `restartEnrollment`. The page must continue to show the existing setup UI only when `factorState.view.kind === "enrollment"`.

- [ ] **Step 6: Preserve zkAuth retry semantics**

Update the existing confirmation-retry expected calls to include the initial `"factors.list"` and one final `"factors.list"` only after `zkauth.confirm:2`. Verify there is no factor reload after the first rejected confirmation.

- [ ] **Step 7: Run all enrollment browser tests**

Run:

```bash
npm run test:browser -w apps/web -- --grep "enrollment|factor status|confirmation|Security"
```

Expected: PASS.

- [ ] **Step 8: Commit Task 3**

```bash
git add apps/web/src/pages/EnrollZkPassPage.tsx apps/web/src/pages/EnrollZkAuthPage.tsx apps/web/tests/independent-zk-factors-harness.tsx apps/web/tests/independent-zk-factors.browser.spec.ts
git commit -m "fix(web): persist enrollment status from factor state"
```

### Task 4: Full Regression Verification

**Files:**
- Verify only; modify files only if a failing test exposes a regression in this feature.

- [ ] **Step 1: Run TypeScript checks**

Run:

```bash
npm run lint
```

Expected: shared, API, and web TypeScript checks exit `0`.

- [ ] **Step 2: Run the API test suite**

Run:

```bash
npm run test
```

Expected: all API Vitest files and tests pass.

- [ ] **Step 3: Run the complete browser suite**

Run:

```bash
npm run test:browser
```

Expected: all Playwright tests pass. Proxy warnings are acceptable because browser harness tests intentionally do not start the API; assertion failures and timeouts are not acceptable.

- [ ] **Step 4: Run the production build**

Run:

```bash
npm run build
```

Expected: shared, API, and web builds exit `0`. The existing Vite large-chunk warning is acceptable.

- [ ] **Step 5: Check repository state**

Run:

```bash
git diff --check
git status --short
```

Expected: no whitespace errors and no unrelated tracked changes. Preserve `docs/superpowers/plans/2026-07-11-wallet-bound-mfa-main-reset.md` as the user's existing untracked file.

- [ ] **Step 6: Handle verification failures without bundling unrelated work**

If a verification command fails, return to the task that owns the failing behavior, add or adjust its focused regression test, and repeat that task's RED-GREEN cycle. Do not create an empty commit and do not modify the user's existing untracked plan file.
