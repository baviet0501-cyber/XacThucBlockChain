# Password Reset Development OTP Terminal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove password-reset OTPs from browser responses and UI while logging known-account OTPs only to the API terminal in development.

**Architecture:** Keep OTP generation, hashing, expiry, attempt limits, and reset confirmation unchanged. Change the request endpoint's public contract to always return `{ status: "accepted" }`; a small API-only masking helper writes the OTP to `console.info` only when `config.isDev` is true. Frontend and shared contracts stop knowing that a development OTP exists.

**Tech Stack:** Express, TypeScript, Prisma, Vitest, Supertest, React 18, Playwright, npm workspaces.

---

## File Structure

- Modify `apps/api/src/modules/password-reset.ts`: mask the requested email, emit the development-only terminal message, and remove `devOtp` from the HTTP response.
- Modify `apps/api/src/password-reset.test.ts`: use a deterministic test OTP, verify terminal disclosure boundaries, and stop obtaining credentials from HTTP responses.
- Modify `packages/shared/src/index.ts`: remove `devOtp` from `PasswordResetRequestResponse`.
- Modify `apps/web/src/pages/ForgotPasswordPage.tsx`: remove development OTP state and rendering.
- Reuse `apps/web/tests/independent-zk-factors-harness.tsx`: its existing `includeDevOtp` scenario already simulates both a clean accepted response and an unexpected runtime extra field.
- Modify `apps/web/tests/forgot-password.browser.spec.ts`: verify no development OTP is rendered and the reset flow still submits user-entered values.

### Task 1: Move Development OTP Disclosure To The API Terminal

**Files:**
- Modify: `apps/api/src/modules/password-reset.ts`
- Test: `apps/api/src/password-reset.test.ts`

- [ ] **Step 1: Make reset OTPs deterministic inside the API test file**

Add the Node crypto import and stable OTP near the existing imports:

```ts
import crypto from "node:crypto";
import { beforeEach, describe, expect, it, vi } from "vitest";
import bcrypt from "bcryptjs";

const TEST_OTP = "123456";
```

After the module imports at the bottom of the mock declarations, create reusable spies:

```ts
const randomInt = vi.spyOn(crypto, "randomInt");
const consoleInfo = vi.spyOn(console, "info").mockImplementation(() => undefined);
```

Reset them in the existing `beforeEach` immediately after `vi.clearAllMocks()`:

```ts
randomInt.mockReturnValue(Number(TEST_OTP));
consoleInfo.mockClear();
```

Replace every use of `requested.body.devOtp`, `fresh.body.devOtp`, and `replacement.body.devOtp` as a confirmation credential with `TEST_OTP`. Keep response assertions separate from confirmation behavior. Update the audit assertion to:

```ts
expect(JSON.stringify((createAuthEvent as any).mock.calls)).not.toContain(TEST_OTP);
```

- [ ] **Step 2: Replace the response-disclosure tests with terminal-boundary tests**

Replace `returns dev OTPs only for known accounts in development` with:

```ts
it("logs a masked OTP only for known accounts in development", async () => {
  prismaMock.user.findUnique
    .mockResolvedValueOnce(member)
    .mockResolvedValueOnce(null);

  const existing = await requestReset(member.email);
  const unknown = await requestReset("unknown@example.com");

  expect(existing.status).toBe(202);
  expect(unknown.status).toBe(202);
  expect(existing.body).toEqual({ status: "accepted" });
  expect(unknown.body).toEqual(existing.body);
  expect(consoleInfo).toHaveBeenCalledTimes(1);
  expect(consoleInfo).toHaveBeenCalledWith(
    "[password-reset] development OTP for me***@example.com: 123456"
  );
});
```

Strengthen the production test so it verifies both output channels:

```ts
it("does not disclose reset OTPs in production", async () => {
  configMock.isDev = false;
  prismaMock.user.findUnique
    .mockResolvedValueOnce(member)
    .mockResolvedValueOnce(null);

  const existing = await requestReset(member.email);
  const unknown = await requestReset("unknown@example.com");

  expect(existing.status).toBe(202);
  expect(unknown.status).toBe(202);
  expect(existing.body).toEqual({ status: "accepted" });
  expect(unknown.body).toEqual(existing.body);
  expect(consoleInfo).not.toHaveBeenCalled();
});
```

- [ ] **Step 3: Run the focused API tests and verify RED**

Run:

```powershell
npx.cmd vitest run apps/api/src/password-reset.test.ts
```

Expected: FAIL because the endpoint still returns `devOtp` and does not call `console.info`.

- [ ] **Step 4: Add the masked development logger**

Add these helpers below `createOtp` in `apps/api/src/modules/password-reset.ts`:

```ts
function maskEmail(email: string): string {
  const separator = email.lastIndexOf("@");
  const local = email.slice(0, separator);
  const domain = email.slice(separator + 1);
  const visible = local.slice(0, Math.min(2, local.length));
  return `${visible}***@${domain}`;
}

function logDevelopmentOtp(email: string, otp: string): void {
  if (!config.isDev) return;
  console.info(`[password-reset] development OTP for ${maskEmail(email)}: ${otp}`);
}
```

In the known-user request path, after the successful `recordResetEvent(...)` call, replace the conditional response with:

```ts
logDevelopmentOtp(user.email, otp);
res.status(202).json({ status: "accepted" });
```

Do not call `logDevelopmentOtp` in the unknown-user path. Do not add the OTP to audit data, exceptions, database plaintext fields, or structured response objects.

- [ ] **Step 5: Run the focused API tests and verify GREEN**

Run:

```powershell
npx.cmd vitest run apps/api/src/password-reset.test.ts
```

Expected: all password-reset API tests PASS, including development logging, production silence, expiry, attempt limits, one-time use, and audit redaction.

- [ ] **Step 6: Run API lint and commit Task 1**

Run:

```powershell
npm.cmd run lint -w apps/api
git diff --check
```

Expected: both commands exit `0`.

Commit:

```powershell
git add apps/api/src/modules/password-reset.ts apps/api/src/password-reset.test.ts
git commit -m "fix(api): keep development reset OTPs out of responses"
```

### Task 2: Remove Development OTP Knowledge From Shared And Web Code

**Files:**
- Modify: `packages/shared/src/index.ts`
- Modify: `apps/web/src/pages/ForgotPasswordPage.tsx`
- Reuse: `apps/web/tests/independent-zk-factors-harness.tsx`
- Test: `apps/web/tests/forgot-password.browser.spec.ts`

- [ ] **Step 1: Rewrite the browser tests to require terminal-only behavior**

Replace the first browser test with:

```ts
test("password reset never renders an OTP returned as an unexpected extra field", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountForgotPassword(true));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByRole("button", { name: "Request reset code" }).click();
  await expect(page.getByText(/Development OTP:/)).toHaveCount(0);
  await page.getByLabel("One-time password").fill("123456");
  await page.getByLabel("New password").fill("NewSecurePass123");
  await page.getByRole("button", { name: "Reset password" }).click();

  const state = await page.evaluate(() => window.__independentZkHarness!);
  expect(state.calls).toEqual(["password-reset.request", "password-reset.confirm"]);
  expect(state.resetConfirmation).toEqual({
    email: "user@example.test",
    otp: "123456",
    password: "NewSecurePass123",
  });
});
```

Rename the second test and keep the clean-response scenario:

```ts
test("password reset shows the code entry form after an accepted response", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => (await import("/tests/independent-zk-factors-harness.tsx")).mountForgotPassword(false));

  await page.getByLabel("Email").fill("user@example.test");
  await page.getByRole("button", { name: "Request reset code" }).click();
  await expect(page.getByLabel("One-time password")).toBeVisible();
  await expect(page.getByText(/Development OTP:/)).toHaveCount(0);
});
```

Keep `mountForgotPassword(includeDevOtp)` temporarily returning the runtime extra field when `includeDevOtp` is true. This proves the page ignores unexpected response properties rather than merely trusting the TypeScript type.

- [ ] **Step 2: Run the browser tests and verify RED**

Run:

```powershell
npm.cmd run test:browser -w apps/web -- --grep "password reset"
```

Expected: the first test FAILS because `ForgotPasswordPage` still reads and renders `devOtp`.

- [ ] **Step 3: Narrow the shared response contract**

Change `PasswordResetRequestResponse` in `packages/shared/src/index.ts` to:

```ts
export interface PasswordResetRequestResponse {
  status: "accepted";
}
```

- [ ] **Step 4: Remove OTP response state from the page**

In `apps/web/src/pages/ForgotPasswordPage.tsx`:

Remove:

```ts
const [devOtp, setDevOtp] = useState<string | null>(null);
```

Replace:

```ts
const result = await services.request({ email });
setDevOtp(result.devOtp ?? null);
setRequested(true);
```

with:

```ts
await services.request({ email });
setRequested(true);
```

Remove the entire banner:

```tsx
{devOtp && <p className="rounded-lg border border-accent-yellow-200 bg-accent-yellow-50 p-3 text-sm text-accent-yellow-800">Development OTP: {devOtp}</p>}
```

Do not add another UI channel for the OTP.

- [ ] **Step 5: Run focused browser tests and workspace type checks**

Run:

```powershell
npm.cmd run build -w packages/shared
npm.cmd run lint -w apps/web
npm.cmd run test:browser -w apps/web -- --grep "password reset"
git diff --check
```

Expected: shared build and web lint exit `0`; both password-reset browser tests PASS; no whitespace errors.

- [ ] **Step 6: Commit Task 2**

```powershell
git add packages/shared/src/index.ts apps/web/src/pages/ForgotPasswordPage.tsx apps/web/tests/forgot-password.browser.spec.ts
git commit -m "fix(web): remove development reset OTP disclosure"
```

### Task 3: Full Regression Verification

**Files:**
- Verify only; modify scoped files only if a failing test exposes a regression in this change.

- [ ] **Step 1: Run all TypeScript checks**

```powershell
npm.cmd run lint
```

Expected: shared, API, contracts when applicable, and web TypeScript checks exit `0`.

- [ ] **Step 2: Run the complete API suite**

```powershell
npm.cmd test
```

Expected: all API Vitest files and tests PASS.

- [ ] **Step 3: Run the complete browser suite**

```powershell
npm.cmd run test:browser
```

Expected: all Playwright tests PASS. Existing Vite proxy connection warnings are acceptable; assertion failures and timeouts are not.

- [ ] **Step 4: Build production artifacts**

```powershell
npm.cmd run build
```

Expected: shared, API, and web builds exit `0`. The existing Vite large-chunk warning is acceptable.

- [ ] **Step 5: Verify repository state**

```powershell
git diff --check
git status --short
```

Expected: no whitespace errors and no unrelated tracked changes. Preserve `docs/superpowers/plans/2026-07-11-wallet-bound-mfa-main-reset.md` as the user's existing untracked file.
