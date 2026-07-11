# Independent ZK Factors and Password Reset Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let password-only accounts register and sign in, let authenticated users independently enroll and use either ZKPass or zkAuth with the same bound MetaMask wallet, and replace lost-wallet recovery with a development-only password-reset OTP.

**Architecture:** Replace the wallet-MFA enrollment bundle and ordered login chain with a per-account wallet binding that scopes each independent factor on-chain. Password login creates a normal session when no factor is active, otherwise a pending challenge completed by exactly one selected ZK proof. A database-backed OTP service handles password reset independently of all factors.

**Tech Stack:** Express, Prisma/PostgreSQL, Zod, Vitest/Supertest, React/Vite, TypeScript, viem, Groth16 ZKPass/zkAuth proofs, and Hardhat contract clients.

---

## File Structure

- `apps/api/prisma/schema.prisma`: password-reset persistence and a wallet binding without recovery/rebind behavior.
- `packages/shared/src/index.ts`: password-only registration, selected-factor login, independent enrollment, and reset API types.
- `apps/api/src/modules/password-reset.ts`: OTP generation, hashing, expiry, atomic consumption, password replacement, and session revocation.
- `apps/api/src/modules/mfa-completion.ts`: single-factor challenge completion, token issuance, cookie, and audit event.
- `apps/api/src/modules/auth.ts`: password-only registration and factor-selection policy.
- `apps/api/src/modules/zkpass.ts` and `apps/api/src/modules/zkauth.ts`: independent enrollment and login routes.
- `apps/web/src/pages/EnrollZkPassPage.tsx`, `apps/web/src/pages/EnrollZkAuthPage.tsx`, and `apps/web/src/pages/ForgotPasswordPage.tsx`: individual protocol and OTP screens.
- `apps/web/src/pages/LoginPage.tsx` and `apps/web/src/pages/SecurityPage.tsx`: factor selection and independent management.
- `apps/web/src/api.ts`, `apps/web/src/App.tsx`, and locale files: API client and routing cleanup.

### Task 1: Add password-reset persistence and shared contracts

**Files:**
- Modify: `apps/api/prisma/schema.prisma`
- Create: `apps/api/prisma/migrations/<timestamp>_add_password_reset_otps/migration.sql`
- Modify: `packages/shared/src/index.ts`
- Create: `apps/api/src/password-reset.test.ts`

- [ ] **Step 1: Write the failing password-reset tests**

Add tests for a one-time OTP, ten-minute expiration, five failed attempts, session revocation, and no email enumeration.

~~~ts
it("consumes a reset OTP once and revokes all sessions", async () => {
  const requested = await request(app)
    .post("/v1/auth/password-reset/request")
    .send({ email: "member@example.com" });
  const response = await request(app)
    .post("/v1/auth/password-reset/confirm")
    .send({ email: "member@example.com", otp: requested.body.devOtp, password: "NewPass123!" });

  expect(response.status).toBe(200);
  expect(prismaMock.session.updateMany).toHaveBeenCalledWith(
    expect.objectContaining({ data: { revokedAt: expect.any(Date) } })
  );
});
~~~

- [ ] **Step 2: Run the test to verify RED**

Run: `npm.cmd run test -w apps/api -- --reporter=verbose src/password-reset.test.ts`

Expected: FAIL because reset routes and the Prisma record do not exist.

- [ ] **Step 3: Add the model, migration, and contracts**

Add a user relation plus this Prisma model. The generated migration creates matching indexes.

~~~prisma
model PasswordResetOtp {
  id        String   @id @default(uuid())
  userId    String
  otpHash   String
  expiresAt DateTime
  attempts  Int      @default(0)
  consumedAt DateTime?
  createdAt DateTime @default(now())
  user      User     @relation(fields: [userId], references: [id], onDelete: Cascade)

  @@index([userId, expiresAt])
  @@index([expiresAt])
}
~~~

Replace wallet-setup response contracts with `RegisterResponse { user; status: "registered" }`, remove `requires_wallet_enrollment` from `LoginResponse`, and add `PasswordResetRequest`, `PasswordResetConfirmRequest`, and `PasswordResetRequestResponse { status: "accepted"; devOtp?: string }`.

- [ ] **Step 4: Verify Prisma generation**

Run: `npm.cmd run db:generate`

Expected: Prisma Client generates successfully; reset tests still fail only because handler code is absent.

- [ ] **Step 5: Commit the foundation**

~~~bash
git add apps/api/prisma packages/shared/src/index.ts apps/api/src/password-reset.test.ts
git commit -m "feat(shared): add password reset contracts"
~~~

### Task 2: Implement password-only registration, login policy, and OTP reset

**Files:**
- Create: `apps/api/src/modules/password-reset.ts`
- Modify: `apps/api/src/modules/auth.ts`
- Modify: `apps/api/src/app.ts`
- Modify: `apps/api/src/security.ts`
- Modify: `apps/api/src/auth.test.ts`
- Test: `apps/api/src/password-reset.test.ts`

- [ ] **Step 1: Extend failing API tests**

Add registration and password-only login tests.

~~~ts
it("registers without a wallet setup token, factor, challenge, or session", async () => {
  const response = await request(app).post("/v1/auth/register").send(validRegistration);
  expect(response.status).toBe(201);
  expect(response.body).toMatchObject({ status: "registered" });
  expect(response.body.setupToken).toBeUndefined();
});

it("authenticates a password-only user without an MFA challenge", async () => {
  const response = await request(app).post("/v1/auth/login").send(validCredentials);
  expect(response.body.status).toBe("authenticated");
  expect(response.body.accessToken).toEqual(expect.any(String));
});
~~~

- [ ] **Step 2: Verify RED**

Run: `npm.cmd run test -w apps/api -- --reporter=verbose src/auth.test.ts src/password-reset.test.ts`

Expected: FAIL because registration returns `requires_wallet_enrollment`, password-only login returns a setup token, and reset routes are absent.

- [ ] **Step 3: Implement password reset**

Create secure six-digit OTPs using the existing random helper and bcrypt hash them. Request always returns `{ status: "accepted" }`; add `devOtp` only under `config.isDev`. Confirm uses a transaction to reject consumed, expired, or exhausted records; then update the password hash and revoke every session.

~~~ts
const consumed = await tx.passwordResetOtp.updateMany({
  where: { id: otp.id, consumedAt: null, expiresAt: { gt: now }, attempts: { lt: 5 } },
  data: { consumedAt: now },
});
if (consumed.count !== 1 || !(await verifyPassword(input.otp, otp.otpHash))) {
  throw new AppError("AUTH_001", 401, "Invalid or expired reset code");
}
~~~

- [ ] **Step 4: Implement the optional-factor login policy**

Remove setup-token creation from registration. In password login, select active `ZkPasswordless` and `ZkTotp` factors. If none exist, issue tokens; otherwise create one pending challenge with `factorType: null` and return the selectable factors.

~~~ts
const selectedFactors = user.factors.filter((factor) =>
  factor.type === FactorType.ZkPasswordless || factor.type === FactorType.ZkTotp
);
if (selectedFactors.length === 0) {
  const tokens = await createTokens(user.id, user.email, user.roles, ip, ua);
  setRefreshCookie(res, tokens.refreshToken);
  return res.json({ status: "authenticated", accessToken: tokens.accessToken, user: toPublicUser(user) });
}
~~~

- [ ] **Step 5: Verify GREEN and commit**

Run: `npm.cmd run test -w apps/api -- --reporter=verbose src/auth.test.ts src/password-reset.test.ts`

Expected: PASS with tests covering enumeration, expiry, five-attempt limit, replay rejection, password change, and session revocation.

~~~bash
git add apps/api/src/modules/password-reset.ts apps/api/src/modules/auth.ts apps/api/src/app.ts apps/api/src/security.ts apps/api/src/auth.test.ts apps/api/src/password-reset.test.ts
git commit -m "feat(api): add password reset and optional MFA"
~~~

### Task 3: Decouple ZKPass and zkAuth API flows

**Files:**
- Create: `apps/api/src/modules/mfa-completion.ts`
- Modify: `apps/api/src/modules/zkpass.ts`
- Modify: `apps/api/src/modules/zkauth.ts`
- Modify: `apps/api/src/modules/factor.ts`
- Modify: `apps/api/src/modules/wallet-challenges.ts`
- Modify: `apps/api/src/modules/wallet-mfa.ts`
- Test: `apps/api/src/zk-routes.test.ts`
- Test: `apps/api/src/wallet-challenges.test.ts`
- Test: `apps/api/src/wallet-mfa.test.ts`

- [ ] **Step 1: Write failing selected-factor authentication tests**

Test both active factors independently. A ZKPass result must issue a session without invoking zkAuth; a zkAuth result must issue a session without invoking ZKPass.

~~~ts
it("issues a session from the selected ZKPass factor only", async () => {
  const login = await request(app).post("/v1/auth/login").send(validCredentials);
  const result = await request(app).post("/v1/zkpass/verify").send({
    challengeId: login.body.challengeId,
    factorId: zkPassFactor.id,
    proof: validZkPassProof,
  });

  expect(result.body.status).toBe("authenticated");
  expect(zkauthVerifier).not.toHaveBeenCalled();
});
~~~

Add equivalent zkAuth, wrong-owner, inactive-factor, expired-challenge, request-context mismatch, and replay tests.

- [ ] **Step 2: Verify RED**

Run: `npm.cmd run test -w apps/api -- --reporter=verbose src/zk-routes.test.ts src/wallet-mfa.test.ts`

Expected: FAIL because ZKPass returns `requires_zkauth` and zkAuth is blocked before ZKPass.

- [ ] **Step 3: Extract one shared challenge completion service**

Create `mfa-completion.ts`. It validates factor ownership, request context, factor status, active chain state, attempts, and expiry before atomically consuming the pending challenge. It creates tokens with password plus one factor, sets the refresh cookie, and writes an audit event.

~~~ts
export async function completeSelectedMfaChallenge(input: {
  challengeId: string;
  factor: { id: string; userId: string; type: FactorType };
  req: Request;
  res: Response;
}): Promise<void> {
  // The conditional pending-to-verified update is the replay barrier.
}
~~~

- [ ] **Step 4: Make each protocol own its verification result**

Keep independent ZKPass and zkAuth challenge routes. After only its own proof succeeds, each `verify` route calls `completeSelectedMfaChallenge`. Remove `/auth/wallet/start`, `/auth/wallet/verify-zkpass`, and `/auth/wallet/verify-zkauth` plus ordered-flow state.

Change wallet challenge purposes to `enroll` and `revoke`. First factor enrollment creates the binding; later enrollments require the same address. Each factor revoke operates only on its matching registry record.

- [ ] **Step 5: Remove lost-wallet recovery and rebind**

Delete `/auth/recovery/start`, `/auth/recovery/rebind`, recovery tokens, rebind challenges, recovery enrollment state, and reconciliation code used only for rebind. Do not leave an alias or redirect; removed endpoints must return Express `404`.

- [ ] **Step 6: Verify GREEN and commit**

Run: `npm.cmd run test -w apps/api -- --reporter=verbose src/zk-routes.test.ts src/wallet-challenges.test.ts src/wallet-mfa.test.ts src/auth.test.ts`

Expected: PASS; exactly one selected factor authenticates, no ordered dual-proof flow remains, and independent factor operations enforce the bound wallet.

~~~bash
git add apps/api/src/modules apps/api/src/zk-routes.test.ts apps/api/src/wallet-challenges.test.ts apps/api/src/wallet-mfa.test.ts apps/api/src/auth.test.ts
git commit -m "feat(api): separate zk factor authentication"
~~~

### Task 4: Build independent enrollment and selected-factor login UI

**Files:**
- Create: `apps/web/src/pages/EnrollZkPassPage.tsx`
- Create: `apps/web/src/pages/EnrollZkAuthPage.tsx`
- Modify: `apps/web/src/pages/LoginPage.tsx`
- Modify: `apps/web/src/pages/SecurityPage.tsx`
- Modify: `apps/web/src/App.tsx`
- Modify: `apps/web/src/api.ts`
- Modify: `apps/web/src/components/layout/Sidebar.tsx`
- Modify: `apps/web/src/components/layout/Topbar.tsx`
- Modify: `apps/web/src/i18n/en.ts`
- Modify: `apps/web/src/i18n/vi.ts`
- Create: `apps/web/tests/independent-zk-factors.browser.spec.ts`

- [ ] **Step 1: Write failing browser tests**

Render a login response with both factors. Selecting ZKPass calls only ZKPass APIs; selecting zkAuth calls only zkAuth APIs.

~~~ts
await user.click(screen.getByRole("button", { name: /ZKPass/i }));
expect(services.zkpassVerify).toHaveBeenCalledTimes(1);
expect(services.zkauthVerify).not.toHaveBeenCalled();
~~~

Add tests for two separate Security cards that each start an `enroll` MetaMask proof and complete without the other factor.

- [ ] **Step 2: Verify RED**

Run: `npm.cmd exec -w apps/web -- playwright test tests/independent-zk-factors.browser.spec.ts`

Expected: FAIL because routes redirect to the wallet-MFA wizard and login calls the ordered wallet API.

- [ ] **Step 3: Replace client API and routes**

Create `passwordResetApi`, `zkpassApi`, and `zkauthApi` clients. Remove wallet-MFA start, chained verification, recovery, and rebind methods. Route `/enroll/zkpass` and `/enroll/zkauth` to independent authenticated pages; do not route them through `/enroll/wallet-mfa`.

~~~ts
export const zkpassApi = {
  challenge: (data: ZkPassChallengeRequest) =>
    request<ZkPassChallengeResponse>("/zkpass/challenge", { method: "POST", body: JSON.stringify(data) }),
  verify: (data: ZkPassVerifyRequest) =>
    request<AuthenticatedResponse>("/zkpass/verify", { method: "POST", body: JSON.stringify(data) }),
};
~~~

- [ ] **Step 4: Implement pages and picker**

Split relevant protocol code out of `EnrollWalletMfaPage.tsx`. Each new page obtains a MetaMask `enroll` proof, generates one protocol proof, and returns to Security. In `LoginPage.tsx`, show a factor picker after password login and finish only the selected branch.

- [ ] **Step 5: Verify GREEN and commit**

Run: `npm.cmd exec -w apps/web -- playwright test tests/independent-zk-factors.browser.spec.ts`

Expected: PASS; both protocol routes and cards are independent, with no chained API calls.

~~~bash
git add apps/web/src apps/web/tests/independent-zk-factors.browser.spec.ts
git commit -m "feat(web): separate zk factor flows"
~~~

### Task 5: Replace wallet recovery UI with development OTP reset

**Files:**
- Create: `apps/web/src/pages/ForgotPasswordPage.tsx`
- Delete: `apps/web/src/pages/RecoverWalletPage.tsx`
- Modify: `apps/web/src/App.tsx`
- Modify: `apps/web/src/pages/LoginPage.tsx`
- Modify: `apps/web/src/api.ts`
- Modify: `apps/web/src/i18n/en.ts`
- Modify: `apps/web/src/i18n/vi.ts`
- Create: `apps/web/tests/forgot-password.browser.spec.ts`

- [ ] **Step 1: Write failing browser tests**

~~~ts
it("shows a development OTP only when the response contains devOtp", async () => {
  render(<ForgotPasswordPage services={servicesWithDevOtp} />);
  await user.type(screen.getByLabelText(/email/i), "member@example.com");
  await user.click(screen.getByRole("button", { name: /send code/i }));
  expect(screen.getByText(/development OTP/i)).toHaveTextContent("123456");
});
~~~

Also assert `/recover-wallet` has no route.

- [ ] **Step 2: Verify RED**

Run: `npm.cmd exec -w apps/web -- playwright test tests/forgot-password.browser.spec.ts`

Expected: FAIL because the page is missing and wallet recovery is still registered.

- [ ] **Step 3: Implement reset UI and delete recovery**

Build request and confirm form states. Show `devOtp` only when returned. Submit email, OTP, and new password; add a Forgot password link to login; register `/forgot-password`. Delete `RecoverWalletPage`, `/recover-wallet`, recovery API methods, and all recovery navigation copy.

- [ ] **Step 4: Verify GREEN and commit**

Run: `npm.cmd exec -w apps/web -- playwright test tests/forgot-password.browser.spec.ts`

Expected: PASS; reset works in development and no user-visible lost-wallet recovery remains.

~~~bash
git add apps/web/src apps/web/tests/forgot-password.browser.spec.ts
git commit -m "feat(web): add development password reset"
~~~

### Task 6: Document and verify the final feature

**Files:**
- Modify: `README.md`
- Modify: `docs/blockchain-onchain-offchain.md`
- Test: `apps/api/src/*.test.ts`
- Test: `apps/contracts/test/*.test.ts`
- Test: `apps/web/tests/*.browser.spec.ts`

- [ ] **Step 1: Add a regression test that recovery is absent**

~~~ts
it("does not expose lost-wallet recovery endpoints", async () => {
  expect((await request(app).post("/v1/auth/recovery/start")).status).toBe(404);
  expect((await request(app).post("/v1/auth/recovery/rebind")).status).toBe(404);
});
~~~

- [ ] **Step 2: Update documentation**

Document password-only registration, selected-factor login, MetaMask scope for independent enroll/revoke, development OTP disclosure, and the future Supabase delivery boundary. Remove all claims of atomic wallet-MFA enrollment or wallet recovery.

- [ ] **Step 3: Run complete verification**

Run:

~~~bash
npm.cmd run lint
npm.cmd run test
npm.cmd run test:contracts
npm.cmd run build
~~~

Expected: all checks pass. If a timeout remains, report its exact test name and resolve it rather than masking it with a broader timeout.

- [ ] **Step 4: Commit documentation and regression coverage**

~~~bash
git add README.md docs apps/api/src
git commit -m "docs: document independent zk authentication"
~~~

