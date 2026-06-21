# Real MFA Auth (TOTP 1-code, zkAuth Merkle, ZKPass passphrase) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make all three MFA factors actually authenticate securely in the login flow — TOTP enforces one active code per account, zkAuth uses real TOTP + Merkle proofs with a working confirm endpoint, ZKPass uses a user passphrase to derive a client-side private key and drops the bypass fallback.

**Architecture:** Four sequential parts. Part 0 fixes the broken browser crypto foundation (fake `sha256Hex` → real SHA-256, add RFC 6238 TOTP). Part 1 blocks duplicate TOTP enrollment and removes the `verificationCode` leak. Part 2 repairs the zkAuth flow (new confirm endpoint, real TOTP leaves, server-side Merkle verification at login). Part 3 converts ZKPass to passphrase-derived client-side keys and removes the `pub_signals.length >= 2` bypass. Parts 0 → 2/3 because async SHA-256 propagates.

**Tech Stack:** TypeScript ESM, Express, Prisma + PostgreSQL, Vitest + Supertest (backend); React 19, react-router-dom v7, Vite, TailwindCSS v4 (frontend); Web Crypto API (browser SHA-256/PBKDF2); otplib (server TOTP); shared types via `@blockchain-mfa/shared`.

**Spec:** `docs/superpowers/specs/2026-06-21-mfa-factors-real-auth-design.md`

---

## File Structure

**Shared (`packages/shared/`):**
- Modify: `src/index.ts` — add `FACTOR_008` error code; `ZkPassEnrollRequest.publicKey` → optional; new `ZkAuthConfirmRequest` type; new `ZkAuthEnrollResponse` type.

**Backend (`apps/api/`):**
- Modify: `src/modules/factor.ts` — TOTP/zkauth/zkpass enroll: block-when-active + upsert + drop `verificationCode`; new `POST /factors/zkauth/confirm`; drop ZKPass recoveryPhrase.
- Modify: `src/modules/auth.ts` — ZkTotp case: real TOTP verify + inline zkauth challenge + Merkle verify; ZkPasswordless case: drop bypass, pass commitment to verify.
- Modify: `src/zkp/passwordless.ts` — `verifyZKPassProof` gains `expectedCommitment` param; dev stub compares commitment.
- Modify: `src/modules/zkauth.ts` — `verifyZkAuthProof` confirms leaf = `sha256(code:timestep)` (no behavior change if already so; document).
- Modify: `src/factor.test.ts` — replace 3 "replaces existing" tests with "blocks when active" tests; add zkauth confirm + zkpass no-recovery tests.

**Frontend (`apps/web/`):**
- Modify: `src/crypto.ts` — `sha256Hex` → async real SHA-256; remove `sha256HexAsync`.
- Create: `src/crypto/totp.ts` — RFC 6238 `generateTotp`, `base32Decode`.
- Modify: `src/zkp/index.ts` — `deriveKey(uid, passphrase)` → async PBKDF2.
- Modify: `src/zkp/zkauth.ts` — async `buildMerkleTree`, `createZkAuthEnrollment`, `generateMerkleProofFromTree`; leaves use real TOTP.
- Modify: `src/api.ts` — `zkauthConfirm`; drop `verificationCode`/`recoveryPhrase`/`confirmToken` from response types.
- Modify: `src/pages/EnrollTotpPage.tsx` — check-for-active, hide Generate.
- Modify: `src/pages/EnrollZkauthPage.tsx` — rewrite: enroll → confirm API → recovery codes.
- Modify: `src/pages/EnrollZkpassPage.tsx` — passphrase input, derive key client-side, drop recoveryPhrase.
- Modify: `src/pages/LoginPage.tsx` — zk_totp branch (await async proof); new zk_passwordless branch.
- Modify: `src/i18n/en.ts` + `src/i18n/vi.ts` — new keys.

**Docs:**
- Modify: `README.md` — factor security models, new endpoint, crypto note, localStorage caveat.
- Modify: `AGENTS.md` — one security note about ZK client-side keys.

---

## Task 1: Add FACTOR_008 error code + loosen ZKPass request type

**Files:**
- Modify: `packages/shared/src/index.ts:60` (ErrorCodes) and `:206-212` (ZkPassEnrollRequest)

- [ ] **Step 1: Add FACTOR_008 to ErrorCodes**

In `packages/shared/src/index.ts`, find the Factor error block:

```ts
  FACTOR_001: "Factor not found",
  FACTOR_002: "Factor already active",
  FACTOR_003: "Factor not owned by user",
  FACTOR_004: "Invalid TOTP token",
  FACTOR_005: "Invalid ZK proof",
  FACTOR_006: "Invalid Merkle proof",
  FACTOR_007: "Circuit version not supported",
```

Add after `FACTOR_007`:

```ts
  FACTOR_008: "Active factor already exists — revoke it first",
```

- [ ] **Step 2: Make ZkPassEnrollRequest.publicKey optional + add ZkAuth types**

In the same file, change `ZkPassEnrollRequest`:

```ts
export interface ZkPassEnrollRequest {
  uid: string;
  commitment: string;
  publicKey?: string;
  circuitVersion: string;
  verifierAddress?: string;
}
```

Add after `ZkAuthEnrollRequest`:

```ts
export interface ZkAuthConfirmRequest {
  factorId: string;
  token: string;
}
```

- [ ] **Step 3: Rebuild shared package + verify typecheck**

Run:
```bash
npm run build -w packages/shared
```
Expected: builds cleanly, emits `dist/`.

Then run:
```bash
npm run lint
```
Expected: PASS (no new errors). Note: callers using `publicKey` as required will still compile (it's optional now).

- [ ] **Step 4: Commit**

```bash
git add packages/shared
git commit -m "feat(shared): add FACTOR_008 + ZkAuthConfirmRequest, make ZkPass publicKey optional"
```

---

## Task 2: Backend — TOTP enroll blocks when active + drops verificationCode

**Files:**
- Modify: `apps/api/src/modules/factor.ts:85-136` (TOTP enroll handler)
- Modify: `apps/api/src/factor.test.ts:128-153` (TOTP "replaces existing" test)

- [ ] **Step 1: Replace the failing test first (TDD)**

In `apps/api/src/factor.test.ts`, find the block:

```ts
  describe("POST /v1/factors/totp/enroll replaces existing", () => {
    it("should revoke any existing totp factor before creating a new one", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      const existing = { id: "old-factor", userId: "user-1", type: "totp", status: "active" };
      (prisma.factor.findFirst as any).mockResolvedValue(existing);
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-factor", userId: "user-1", type: "totp", status: "pending",
      });

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(201);
      // Old factor was revoked
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-factor" },
          data: expect.objectContaining({ status: "revoked" }),
        })
      );
    });
  });
```

Replace the whole describe block with:

```ts
  describe("POST /v1/factors/totp/enroll blocks when active", () => {
    it("should return 409 FACTOR_008 when an active totp factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      const existing = { id: "old-factor", userId: "user-1", type: "totp", status: "active" };
      (prisma.factor.findFirst as any).mockResolvedValue(existing);

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      // Must NOT create a new factor
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should upsert (reset) a revoked totp factor and return no verificationCode", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      const revoked = { id: "old-factor", userId: "user-1", type: "totp", status: "revoked" };
      (prisma.factor.findFirst as any).mockResolvedValue(revoked);
      (prisma.factor.update as any).mockResolvedValue({
        id: "old-factor", userId: "user-1", type: "totp", status: "pending",
      });

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(201);
      expect(res.body.factorId).toBe("old-factor");
      // verificationCode must be absent
      expect(res.body.verificationCode).toBeUndefined();
      // create() must NOT run — we update the existing row
      expect(prisma.factor.create).not.toHaveBeenCalled();
      // update() resets the row to pending with a fresh secret
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-factor" },
          data: expect.objectContaining({ status: "pending" }),
        })
      );
    });
  });
```

- [ ] **Step 2: Run test to verify it fails**

Run:
```bash
npm run test -- --run apps/api/src/factor.test.ts
```
Expected: the new tests FAIL (old code revokes+creates, returns verificationCode).

- [ ] **Step 3: Implement block-when-active + upsert + drop verificationCode**

In `apps/api/src/modules/factor.ts`, replace the entire `POST /factors/totp/enroll` handler body (from `router.post("/factors/totp/enroll",` through its closing `});`):

```ts
  // ── TOTP Enroll ──────────────────────────────────
  router.post(
    "/factors/totp/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { label } = totpEnrollSchema.parse(req.body);
      const user = await prisma.user.findUnique({
        where: { id: req.user!.userId },
      });
      if (!user) throw new AppError("AUTH_001", 404, "User not found");

      const existing = await prisma.factor.findFirst({
        where: { userId: user.id, type: FactorType.Totp },
      });

      const totpSecret = createTotpSecret();
      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);

      if (existing) {
        // Block re-enrollment while the factor is active — the user must revoke first.
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active TOTP factor already exists — revoke it first"
          );
        }
        // Otherwise (pending/revoked) reset the existing row to pending with a fresh secret.
        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Pending,
            revokedAt: null,
            confirmedAt: null,
            label: label ?? config.issuerName,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag,
          },
        });
        const factor = { ...existing, status: FactorStatus.Pending };

        const qrUrl = generateTotpQrUrl(totpSecret, user.email);
        const qrModule = await import("qrcode");
        const qrCode = await qrModule.default.toDataURL(qrUrl);

        res.status(201).json({
          factorId: factor.id,
          secret: totpSecret,
          qrCode,
        });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: user.id,
          type: FactorType.Totp,
          status: FactorStatus.Pending,
          label: label ?? config.issuerName,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
        },
      });

      const qrUrl = generateTotpQrUrl(totpSecret, user.email);
      const qrModule = await import("qrcode");
      const qrCode = await qrModule.default.toDataURL(qrUrl);

      res.status(201).json({
        factorId: factor.id,
        secret: totpSecret,
        qrCode,
      });
    })
  );
```

- [ ] **Step 4: Run test to verify it passes**

Run:
```bash
npm run test -- --run apps/api/src/factor.test.ts
```
Expected: PASS (both new totp tests, plus existing tests still green).

- [ ] **Step 5: Commit**

```bash
git add apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "fix(api): block TOTP enroll when active + drop verificationCode leak"
```

---

## Task 3: Backend — zkpass enroll blocks when active + drops recoveryPhrase

**Files:**
- Modify: `apps/api/src/modules/factor.ts:41-47` (zkpass schema) and `:193-241` (zkpass enroll handler)
- Modify: `apps/api/src/factor.test.ts:155-197` (zkpass "replaces existing" test)

- [ ] **Step 1: Replace the failing test first**

In `apps/api/src/factor.test.ts`, replace the whole `describe("POST /v1/factors/zkpass/enroll replaces existing", ...)` block with:

```ts
  describe("POST /v1/factors/zkpass/enroll blocks when active", () => {
    it("should return 409 FACTOR_008 when an active zkpass factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      const existing = {
        id: "old-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
      };
      // findFirst is called twice: UID uniqueness check (null), then user lookup (existing).
      (prisma.factor.findFirst as any)
        .mockResolvedValueOnce(null)            // UID uniqueness
        .mockResolvedValueOnce(existing);       // user's existing zkpass factor
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xnewcommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should enroll (create) when no existing factor and return no recoveryPhrase", async () => {
      const { prisma } = await import("./db/prisma.js");
      // No UID conflict, no existing user factor.
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
      });

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xnewcommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(201);
      expect(res.body.recoveryPhrase).toBeUndefined();
      expect(res.body.factorId).toBe("new-zkpass");
    });
  });
```

- [ ] **Step 2: Run test to verify it fails**

Run:
```bash
npm run test -- --run apps/api/src/factor.test.ts
```
Expected: zkpass tests FAIL (old code revokes+creates, returns recoveryPhrase).

- [ ] **Step 3: Loosen schema + implement block-when-active**

In `apps/api/src/modules/factor.ts`, change the `zkpassEnrollSchema`:

```ts
const zkpassEnrollSchema = z.object({
  uid: z.string().min(3).max(100),
  commitment: z.string(),
  publicKey: z.string().optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
});
```

Then replace the entire `POST /factors/zkpass/enroll` handler body with:

```ts
  // ── ZKPass Enroll ────────────────────────────────
  router.post(
    "/factors/zkpass/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { uid, commitment, publicKey, circuitVersion, verifierAddress } =
        zkpassEnrollSchema.parse(req.body);

      // Check UID uniqueness (global — a given commitment may only be enrolled once)
      const conflict = await prisma.factor.findFirst({
        where: { commitment, type: FactorType.ZkPasswordless },
      });
      if (conflict) throw new AppError("ZK_004", 409, "UID already registered");

      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkPasswordless },
      });
      if (existing) {
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active ZKPass factor already exists — revoke it first"
          );
        }
        // pending/revoked → reset row and activate with new commitment.
        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Active,
            confirmedAt: new Date(),
            revokedAt: null,
            label: uid,
            commitment,
            publicKey: publicKey ?? null,
            circuitVersion,
            verifierContract: verifierAddress,
          },
        });
        res.status(201).json({ factorId: existing.id, status: "active" });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: req.user!.userId,
          type: FactorType.ZkPasswordless,
          status: FactorStatus.Active,
          confirmedAt: new Date(),
          label: uid,
          commitment,
          publicKey,
          circuitVersion,
          verifierContract: verifierAddress,
        },
      });

      res.status(201).json({
        factorId: factor.id,
        status: "active",
      });
    })
  );
```

- [ ] **Step 4: Run test to verify it passes**

Run:
```bash
npm run test -- --run apps/api/src/factor.test.ts
```
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "fix(api): block ZKPass enroll when active + drop recoveryPhrase"
```

---

## Task 4: Backend — zkauth enroll blocks when active + stores secret + new confirm endpoint

**Files:**
- Modify: `apps/api/src/modules/factor.ts:49-55` (zkauth schema), `:243-297` (zkauth enroll), add confirm handler
- Modify: `apps/api/src/factor.test.ts:199-237` (zkauth "replaces existing" test)

- [ ] **Step 1: Replace the failing test + add confirm test**

In `apps/api/src/factor.test.ts`, replace the whole `describe("POST /v1/factors/zkauth/enroll replaces existing", ...)` block with:

```ts
  describe("POST /v1/factors/zkauth/enroll blocks when active", () => {
    it("should return 409 FACTOR_008 when an active zkauth factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      const existing = {
        id: "old-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
      };
      (prisma.factor.findFirst as any).mockResolvedValue(existing);

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          treeStorageUri: "ipfs://new",
          circuitVersion: "v1.0.0",
          totpSecret: "JBSWY3DPEHPK3PXP",
          otpauthUri: "otpauth://totp/Test:u@x?secret=JBSWY3DPEHPK3PXP",
          chainId: 10,
        });

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });
  });

  describe("POST /v1/factors/zkauth/confirm", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "123456" });
      expect(res.status).toBe(401);
    });

    it("should return 422 for invalid token length", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .set("Authorization", "Bearer mock-token")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "12345" });
      expect(res.status).toBe(422);
    });
  });
```

- [ ] **Step 2: Run test to verify it fails**

Run:
```bash
npm run test -- --run apps/api/src/factor.test.ts
```
Expected: zkauth enroll-block test FAILs (old revokes+creates); confirm tests fail with 404 (endpoint missing).

- [ ] **Step 3: Update zkauth schema + add confirm schema**

In `apps/api/src/modules/factor.ts`, replace `zkauthEnrollSchema`:

```ts
const zkauthEnrollSchema = z.object({
  merkleRoot: z.string(),
  treeStorageUri: z.string(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  totpSecret: z.string(),
  otpauthUri: z.string(),
  chainId: z.number(),
});
```

Add a new confirm schema right after `zkauthEnrollSchema`:

```ts
const zkauthConfirmSchema = z.object({
  factorId: z.string().uuid(),
  token: z.string().length(6),
});
```

- [ ] **Step 4: Replace zkauth enroll handler**

In `apps/api/src/modules/factor.ts`, replace the entire `POST /factors/zkauth/enroll` handler body with:

```ts
  // ── zkAuth Enroll ────────────────────────────────
  router.post(
    "/factors/zkauth/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { merkleRoot, treeStorageUri, circuitVersion, verifierAddress, totpSecret, otpauthUri, chainId } =
        zkauthEnrollSchema.parse(req.body);

      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkTotp },
      });

      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);

      if (existing) {
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active zkAuth factor already exists — revoke it first"
          );
        }
        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Pending,
            confirmedAt: null,
            revokedAt: null,
            label: `zkAuth-${chainId}`,
            merkleRoot,
            treeStorageUri,
            circuitVersion,
            verifierContract: verifierAddress,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag,
          },
        });
        await prisma.merkleTreeCache.upsert({
          where: { factorId: existing.id },
          update: { root: merkleRoot, storageUri: treeStorageUri },
          create: {
            factorId: existing.id,
            root: merkleRoot,
            treeJson: "{}",
            storageUri: treeStorageUri,
          },
        });
        res.status(201).json({
          factorId: existing.id,
          status: "pending",
          otpauthUri,
        });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: req.user!.userId,
          type: FactorType.ZkTotp,
          status: FactorStatus.Pending,
          label: `zkAuth-${chainId}`,
          merkleRoot,
          treeStorageUri,
          circuitVersion,
          verifierContract: verifierAddress,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
        },
      });

      await prisma.merkleTreeCache.upsert({
        where: { factorId: factor.id },
        update: { root: merkleRoot, storageUri: treeStorageUri },
        create: {
          factorId: factor.id,
          root: merkleRoot,
          treeJson: "{}",
          storageUri: treeStorageUri,
        },
      });

      res.status(201).json({
        factorId: factor.id,
        status: "pending",
        otpauthUri,
      });
    })
  );
```

- [ ] **Step 5: Add the new confirm handler**

In `apps/api/src/modules/factor.ts`, insert this handler immediately BEFORE the `// ── Revoke factor ──` comment:

```ts
  // ── zkAuth Confirm ───────────────────────────────
  router.post(
    "/factors/zkauth/confirm",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, token } = zkauthConfirmSchema.parse(req.body);

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId)
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      if (factor.status !== "pending")
        throw new AppError("FACTOR_002", 400, "Factor already confirmed");
      if (!factor.secretCiphertext)
        throw new AppError("FACTOR_004", 400, "Factor has no stored secret");

      const secret = decryptSecret(
        { ciphertext: factor.secretCiphertext, iv: factor.secretIv!, tag: factor.secretTag! },
        config.appEncryptionKey
      );

      if (!verifyTotpToken(token, secret)) {
        throw new AppError("FACTOR_004", 401, "Invalid TOTP token");
      }

      await prisma.factor.update({
        where: { id: factorId },
        data: {
          status: FactorStatus.Active,
          confirmedAt: new Date(),
        },
      });

      const recoveryCodes = createRecoveryCodes();
      await prisma.recoveryCode.createMany({
        data: recoveryCodes.map((code) => ({
          userId: req.user!.userId,
          factorId,
          codeHash: createRecoveryCodeHash(code, config.appEncryptionKey),
        })),
      });

      res.json({
        status: "active",
        recoveryCodes,
      });
    })
  );
```

- [ ] **Step 6: Run test to verify it passes**

Run:
```bash
npm run test -- --run apps/api/src/factor.test.ts
```
Expected: PASS (all factor tests green).

- [ ] **Step 7: Commit**

```bash
git add apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "feat(api): zkAuth confirm endpoint + block enroll when active + store secret"
```

---

## Task 5: Backend — drop ZKPass proof bypass + verify commitment in stub

**Files:**
- Modify: `apps/api/src/zkp/passwordless.ts:90-161` (verifyZKPassProof + stubVerify signatures)
- Modify: `apps/api/src/modules/auth.ts:488-508` (ZkPasswordless case)

- [ ] **Step 1: Update verifyZKPassProof signature to accept expectedCommitment**

In `apps/api/src/zkp/passwordless.ts`, replace the `verifyZKPassProof` function (lines ~90-122) with:

```ts
/**
 * Verify a ZKPass proof
 * @param proof The Groth16 proof from the client
 * @param uid The user's UID
 * @param nonce The nonce that was issued for this challenge
 * @param expectedCommitment The commitment registered on the factor (for dev stub)
 * @returns Whether the proof is valid
 */
export async function verifyZKPassProof(
  proof: ZKPassProof,
  uid: string,
  nonce: string,
  expectedCommitment: string
): Promise<boolean> {
  const vKey = getVerificationKey();

  // If no verification key, use stub (for development)
  if (!vKey) {
    return stubVerify(proof, uid, nonce, expectedCommitment);
  }

  try {
    const publicSignals = proof.pub_signals;

    if (publicSignals.length < 2) {
      return false;
    }

    // Verify the Groth16 proof
    const result = await snarkjs.groth16.verify(vKey, publicSignals, {
      pi_a: proof.pi_a,
      pi_b: proof.pi_b,
      pi_c: proof.pi_c,
    });

    return result;
  } catch (err) {
    console.error("ZK proof verification error:", err);
    return false;
  }
}
```

- [ ] **Step 2: Update stubVerify to compare commitment (no key-derivation bypass)**

In the same file, replace `stubVerify` (lines ~130-161) with:

```ts
/**
 * Stub verification for development without a real proving key.
 *
 * DEV-ONLY: the server cannot prove the prover owns the private key without a real
 * Groth16 circuit (it never sees the private key — that's the point of ZK). The only
 * meaningful off-chain check we can do is that the commitment in the proof's public
 * signals matches the commitment registered for this factor. This prevents random
 * garbage from passing, but is NOT a security boundary. Production requires the real
 * circuit + verification key (see zkp/build/verification_key.json).
 */
function stubVerify(
  proof: ZKPassProof,
  _uid: string,
  _nonce: string,
  expectedCommitment: string
): boolean {
  try {
    const publicSignals = proof.pub_signals;

    if (!publicSignals || publicSignals.length < 2) {
      return false;
    }

    const commitment = publicSignals[0];

    const isValidCommitment = /^0x[a-f0-9]{64}$/i.test(commitment);

    return isValidCommitment && commitment === expectedCommitment;
  } catch {
    return false;
  }
}
```

- [ ] **Step 3: Update the call site in generateStubProof helper (no signature change needed)**

`generateStubProof` (lines ~168-182) is a dev test helper that builds a stub proof. Leave it as-is — it already populates `pub_signals[0]` with a commitment. It will be matched against the real registered commitment by callers.

- [ ] **Step 4: Drop the bypass in auth.ts ZkPasswordless case**

In `apps/api/src/modules/auth.ts`, replace the `case FactorType.ZkPasswordless:` block (lines ~488-508) with:

```ts
          case FactorType.ZkPasswordless: {
            // Real ZK proof verification using snarkjs.
            // No bypass: if there's no proof, or no challenge data, verification fails.
            if (proofData && factor.commitment) {
              try {
                const { verifyZKPassProof } = await import("../zkp/passwordless.js");
                const store = getStore();
                const challengeData = await store.get(`zkpass:challenge:${challengeId}`);
                if (challengeData) {
                  const { uid, nonce } = JSON.parse(challengeData);
                  verified = await verifyZKPassProof(proofData, uid, nonce, factor.commitment);
                }
                // No challenge data → verified stays false (was previously bypassed).
              } catch {
                verified = false;
              }
            }
            break;
          }
```

- [ ] **Step 5: Typecheck + run auth tests**

Run:
```bash
npm run lint
npm run test -- --run apps/api/src/auth.test.ts
```
Expected: lint PASS; auth tests still PASS (update any test that relied on the bypass — search auth.test.ts for `zk_passwordless` / `pub_signals` and if a test asserts verified=true with invalid proof, change it to assert `401 AUTH_006`).

- [ ] **Step 6: Commit**

```bash
git add apps/api/src/zkp/passwordless.ts apps/api/src/modules/auth.ts
git commit -m "fix(api): drop ZKPass proof bypass, verify commitment in dev stub"
```

---

## Task 6: Backend — zkauth challenge at login (real TOTP + Merkle verify)

**Files:**
- Modify: `apps/api/src/modules/auth.ts:510-526` (ZkTotp case)
- No schema change: challenge is stored inline in the KV store, same pattern as zkpass.

- [ ] **Step 1: Implement real TOTP + Merkle verification in the ZkTotp case**

In `apps/api/src/modules/auth.ts`, replace the `case FactorType.ZkTotp:` block (lines ~510-526) with:

```ts
          case FactorType.ZkTotp: {
            // zkAuth = TOTP (RFC 6238) + Merkle proof that the code is a member of
            // the tree registered at enroll time.
            if (!factor.secretCiphertext) break;
            const zkSecret = decryptSecret(
              { ciphertext: factor.secretCiphertext, iv: factor.secretIv!, tag: factor.secretTag! },
              config.appEncryptionKey
            );
            // 1) The token must be a valid current TOTP for this factor's secret.
            if (!verifyTotpToken(token, zkSecret)) {
              verified = false;
              break;
            }
            // 2) The Merkle proof must anchor that code to the registered root.
            if (merkleProof && factor.merkleRoot) {
              try {
                const { verifyZkAuthProof } = await import("../zkp/zkauth.js");
                const store = getStore();
                const timestep = Math.floor(Date.now() / 30000);
                verified = verifyZkAuthProof(merkleProof, factor.merkleRoot, token, timestep);
              } catch {
                verified = false;
              }
            }
            break;
          }
```

Note: `verifyZkAuthProof(proof, root, code, timestep)` already re-derives `expectedLeaf = sha256Hex(code + ":" + timestep)` and checks it against `proof.leafHash`, then verifies the path. Because the token already passed real TOTP verification above, the leaf check confirms the client built its tree from the same secret.

- [ ] **Step 2: Verify verifyZkAuthProof leaf definition matches client**

Read `apps/api/src/zkp/zkauth.ts:61-75` — `expectedLeaf = sha256Hex(code + ":" + timestep)`. Confirm this is the leaf formula the client will use in Task 9. (No code change here — it already matches.)

- [ ] **Step 3: Typecheck + run auth tests**

Run:
```bash
npm run lint
npm run test -- --run apps/api/src/auth.test.ts apps/api/src/zkauth.test.ts
```
Expected: PASS. If `zkauth.test.ts` has tests asserting the old fake-TOTP leaf formula, update them to use `sha256Hex(code + ":" + timestep)`.

- [ ] **Step 4: Commit**

```bash
git add apps/api/src/modules/auth.ts
git commit -m "feat(api): zkauth login verifies real TOTP + Merkle proof"
```

---

## Task 7: Frontend foundation — real SHA-256 (async) in crypto.ts

**Files:**
- Modify: `apps/web/src/crypto.ts`

- [ ] **Step 1: Replace crypto.ts with real async SHA-256**

Replace the entire contents of `apps/web/src/crypto.ts` with:

```ts
/**
 * Browser-compatible crypto utilities.
 * Uses the Web Crypto API (subtle) for real SHA-256.
 * NOTE: all hashing here is async — callers must await.
 */

export async function sha256Hex(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(data));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}
```

(Deleted the old synchronous fake `sha256Hex` and the now-redundant `sha256HexAsync`.)

- [ ] **Step 2: Run lint to find every broken caller**

Run:
```bash
npm run lint -w apps/web
```
Expected: FAIL with type errors in `zkp/index.ts` and `zkp/zkauth.ts` (they use the now-async `sha256Hex` without `await`). These are fixed in Tasks 8 and 9. Do not commit yet.

- [ ] **Step 3: Commit the crypto.ts change alone**

```bash
git add apps/web/src/crypto.ts
git commit -m "fix(web): use real SHA-256 (Web Crypto) in crypto.ts, async"
```

---

## Task 8: Frontend foundation — TOTP RFC 6238 helper + ZKPass async deriveKey

**Files:**
- Create: `apps/web/src/crypto/totp.ts`
- Modify: `apps/web/src/zkp/index.ts`

- [ ] **Step 1: Create RFC 6238 TOTP helper**

Create `apps/web/src/crypto/totp.ts`:

```ts
/**
 * RFC 6238 TOTP (Time-based One-Time Password) for the browser.
 * Uses HMAC-SHA1 + dynamic truncation, 6 digits, 30s step — compatible with
 * Google Authenticator / Microsoft Authenticator / otplib (server).
 *
 * Base32 alphabet is RFC 4648 (A-Z2-7), the format authenticator apps use.
 */

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(input: string): Uint8Array {
  const clean = input.replace(/=+$/, "").toUpperCase().replace(/\s/g, "");
  const bits: string[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid base32 character: ${ch}`);
    bits.push(idx.toString(2).padStart(5, "0"));
  }
  const allBits = bits.join("");
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= allBits.length; i += 8) {
    bytes.push(parseInt(allBits.slice(i, i + 8), 2));
  }
  return new Uint8Array(bytes);
}

function intToBytes(num: bigint): Uint8Array {
  // 64-bit big-endian counter
  const buf = new Uint8Array(8);
  let v = num;
  for (let i = 7; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

/**
 * Generate a TOTP for a given timestep.
 * @param secretBase32 - base32 secret (e.g. "JBSWY3DPEHPK3PXP")
 * @param timestep - counter = floor(unixSeconds / step). Pass explicit for tests.
 * @param digits - default 6 (matches authenticator apps)
 * @param step - seconds per step, default 30
 */
export async function generateTotp(
  secretBase32: string,
  timestep: number,
  digits = 6,
  step = 30
): Promise<string> {
  const counter = BigInt(Math.floor(timestep));
  const key = base32Decode(secretBase32);
  const msg = intToBytes(counter);

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const hmac = new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, msg)
  );

  // Dynamic truncation (RFC 4226)
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return (binary % 10 ** digits).toString().padStart(digits, "0");
}

/** Current TOTP for now (uses system clock). */
export function currentTimestep(step = 30): number {
  return Math.floor(Date.now() / 1000 / step);
}
```

- [ ] **Step 2: Rewrite zkp/index.ts deriveKey as async PBKDF2**

Replace `apps/web/src/zkp/index.ts` with:

```ts
/**
 * ZKPass browser-side proof generation.
 *
 * In full production, this uses snarkjs to generate Groth16 proofs.
 * For development, we use a stub that simulates the proof.
 */

import { sha256Hex } from "../crypto";

// ─── Types ──────────────────────────────────────────

export interface ZKPassProof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface ZKPassGenerateInput {
  uid: string;
  nonce: string;
  privateKey: string;
}

// ─── Key Derivation ─────────────────────────────────

/**
 * Derive a private key from a UID and a user-chosen passphrase using PBKDF2
 * (Web Crypto). The passphrase is NEVER sent to the server.
 */
export async function deriveKey(uid: string, passphrase: string): Promise<string> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(uid),
      iterations: 100_000,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  const hashHex = Array.from(new Uint8Array(derived))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  // Reduce to a valid BN254 field element for snarkjs compatibility.
  const fieldPrime =
    21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  return (BigInt("0x" + hashHex) % fieldPrime).toString();
}

/** Compute the public commitment from a private key + uid. */
export async function computeCommitment(privateKey: string, uid: string): Promise<string> {
  return "0x" + (await sha256Hex(privateKey + ":" + uid));
}

// ─── Proof Generation ───────────────────────────────

/**
 * Generate a ZKPass proof.
 * In production, calls snarkjs.groth16.fullProve() with the circuit wasm + zkey.
 * For development, returns a stub proof whose pub_signals[0] is the commitment.
 */
export async function generateZKPassProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  try {
    const snarkjs = await import("snarkjs");

    const circuitWasm = "/zkp/passwordless.wasm";
    const provingKey = "/zkp/passwordless_final.zkey";

    const result = await (snarkjs as any).groth16.fullProve(
      { uid, nonce, privateKey },
      circuitWasm,
      provingKey
    );

    const proof = result.proof;
    const publicSignals = result.publicSignals;

    return {
      pi_a: [proof.pi_a[0] as string, proof.pi_a[1] as string] as [string, string],
      pi_b: [
        [proof.pi_b[0][0] as string, proof.pi_b[0][1] as string],
        [proof.pi_b[1][0] as string, proof.pi_b[1][1] as string],
      ] as [[string, string], [string, string]],
      pi_c: [proof.pi_c[0] as string, proof.pi_c[1] as string] as [string, string],
      pub_signals: publicSignals as string[],
    };
  } catch {
    return generateStubProof(uid, nonce, privateKey);
  }
}

// ─── Stub Proof (Development) ───────────────────────

async function generateStubProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  const commitment = await computeCommitment(privateKey, uid);
  const authHash = "0x" + (await sha256Hex(privateKey + ":" + nonce));

  return {
    pi_a: ["0", "0"],
    pi_b: [["0", "0"], ["0", "0"]],
    pi_c: ["0", "0"],
    pub_signals: [commitment, authHash],
  };
}
```

- [ ] **Step 3: Typecheck the web package**

Run:
```bash
npm run lint -w apps/web
```
Expected: errors gone in `zkp/index.ts`. Remaining errors only in `zkp/zkauth.ts` (fixed in Task 9) and any page still using sync `deriveKey` (fixed in later tasks). Do not commit yet.

- [ ] **Step 4: Commit**

```bash
git add apps/web/src/crypto/totp.ts apps/web/src/zkp/index.ts
git commit -m "feat(web): RFC 6238 TOTP helper + async PBKDF2 deriveKey for ZKPass"
```

---

## Task 9: Frontend foundation — async zkauth tree using real TOTP

**Files:**
- Modify: `apps/web/src/zkp/zkauth.ts`

- [ ] **Step 1: Rewrite zkauth.ts as async with real TOTP leaves**

Replace the entire contents of `apps/web/src/zkp/zkauth.ts` with:

```ts
/**
 * zkAuth browser-side service.
 * Generates TOTP Merkle trees and proofs in the browser using REAL RFC 6238 TOTP
 * (so Google Authenticator produces matching codes) and real SHA-256.
 */

import { sha256Hex } from "../crypto";
import { generateTotp, currentTimestep } from "../crypto/totp";

// ─── Constants ──────────────────────────────────────

const MERKLE_TREE_DEPTH = 8;
const MERKLE_TREE_LEAF_COUNT = 1 << MERKLE_TREE_DEPTH; // 256

// ─── Types ──────────────────────────────────────────

export interface MerkleTreeData {
  root: string;
  leaves: string[];
  layers: string[][];
  depth: number;
}

export interface MerkleProof {
  leafHash: string;
  branchHashes: string[];
  pathIndices: number[];
  root: string;
}

export interface ZkAuthEnrollmentResult {
  totpSecret: string;        // base32, for the authenticator app
  otpauthUri: string;        // otpauth:// URI to display/scan
  merkleRoot: string;
  treeJson: string;          // full tree for localStorage (login proofs)
}

// ─── Node Hash ──────────────────────────────────────

async function merkleNodeHash(left: string, right: string): Promise<string> {
  const [a, b] = left < right ? [left, right] : [right, left];
  return sha256Hex(a + b);
}

// ─── Tree Building ──────────────────────────────────

export async function buildMerkleTree(leaves: string[]): Promise<MerkleTreeData> {
  if (leaves.length === 0) throw new Error("Empty leaves");

  const paddedLeaves = [...leaves];
  while (paddedLeaves.length < MERKLE_TREE_LEAF_COUNT) {
    paddedLeaves.push(await sha256Hex("0"));
  }

  const layers: string[][] = [paddedLeaves];
  let currentLayer = paddedLeaves;

  while (currentLayer.length > 1) {
    const nextLayer: string[] = [];
    for (let i = 0; i < currentLayer.length; i += 2) {
      const left = currentLayer[i];
      const right = currentLayer[i + 1] || left;
      nextLayer.push(await merkleNodeHash(left, right));
    }
    layers.push(nextLayer);
    currentLayer = nextLayer;
  }

  return {
    root: currentLayer[0] || (await sha256Hex("0")),
    leaves: paddedLeaves,
    layers,
    depth: layers.length - 1,
  };
}

// ─── otpauth URI ────────────────────────────────────

function buildOtpauthUri(secret: string): string {
  const issuer = "BlockMFA";
  const label = encodeURIComponent(`${issuer}:zkAuth`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&digits=6&period=30`;
}

// ─── zkAuth Enrollment ──────────────────────────────

/**
 * Generate a base32 TOTP secret + build a Merkle tree over the next 256 TOTP
 * codes. Each leaf = SHA256(totpCode + ":" + timestep) — matches the server's
 * verifyZkAuthProof leaf formula.
 */
export async function createZkAuthEnrollment(): Promise<ZkAuthEnrollmentResult> {
  // Random 20-byte secret, base32-encoded (RFC 4648). 20 bytes → 32 base32 chars.
  const secretBytes = crypto.getRandomValues(new Uint8Array(20));
  const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let totpSecret = "";
  let bits = 0;
  let value = 0;
  for (const b of secretBytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      totpSecret += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    totpSecret += BASE32[(value << (5 - bits)) & 31];
  }

  const otpauthUri = buildOtpauthUri(totpSecret);

  // Build leaves over the next 256 timesteps using REAL TOTP for each timestep.
  const baseStep = currentTimestep();
  const leaves: string[] = [];
  for (let i = 0; i < MERKLE_TREE_LEAF_COUNT; i++) {
    const timestep = baseStep + i;
    const code = await generateTotp(totpSecret, timestep);
    leaves.push(await sha256Hex(code + ":" + timestep));
  }

  const tree = await buildMerkleTree(leaves);

  const treeForStorage = {
    root: tree.root,
    depth: tree.depth,
    leaves: tree.leaves,
    layers: tree.layers,
    secret: totpSecret,
  };

  return {
    totpSecret,
    otpauthUri,
    merkleRoot: tree.root,
    treeJson: JSON.stringify(treeForStorage),
  };
}

// ─── Proof Generation (Login) ───────────────────────

/**
 * Generate a Merkle proof for the current TOTP code.
 *
 * @param treeJson - serialized Merkle tree from enrollment (localStorage)
 * @param code - current 6-digit TOTP code from the authenticator app
 * @returns Merkle proof, or null if the code isn't found in the tree (expired)
 */
export async function generateMerkleProofFromTree(
  treeJson: string,
  code: string
): Promise<MerkleProof | null> {
  try {
    const tree: MerkleTreeData & { secret: string } = JSON.parse(treeJson);
    if (!tree.leaves || !tree.layers || !tree.depth) return null;

    const step = currentTimestep();
    // Allow ±1 step clock drift.
    for (const ts of [step, step - 1, step + 1]) {
      const leafHash = await sha256Hex(code + ":" + ts);
      const leafIndex = tree.leaves.indexOf(leafHash);
      if (leafIndex !== -1) {
        const branchHashes: string[] = [];
        const pathIndices: number[] = [];
        let idx = leafIndex;
        for (let level = 0; level < tree.depth && level < tree.layers.length; level++) {
          const layer = tree.layers[level];
          const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
          const sibling = layer[siblingIdx] || layer[idx];
          branchHashes.push(sibling);
          pathIndices.push(idx % 2);
          idx = Math.floor(idx / 2);
        }
        return {
          leafHash: tree.leaves[leafIndex],
          branchHashes,
          pathIndices,
          root: tree.root,
        };
      }
    }
    return null;
  } catch {
    return null;
  }
}
```

- [ ] **Step 2: Typecheck the web package**

Run:
```bash
npm run lint -w apps/web
```
Expected: no errors originating in `zkp/zkauth.ts`. (Remaining errors only in pages using these now-async functions — fixed in later tasks.)

- [ ] **Step 3: Commit**

```bash
git add apps/web/src/zkp/zkauth.ts
git commit -m "feat(web): async zkauth tree using real RFC 6238 TOTP leaves"
```

---

## Task 10: Frontend — update api.ts response types + add zkauthConfirm

**Files:**
- Modify: `apps/web/src/api.ts:125-160` (factorApi)

- [ ] **Step 1: Update factorApi response types + add zkauthConfirm**

In `apps/web/src/api.ts`, replace the entire `factorApi` object (lines 125-160) with:

```ts
export const factorApi = {
  list: () =>
    request<{ factors: FactorInfo[]; mfaRequired: boolean }>("/factors"),

  totpEnroll: (data: TotpEnrollRequest = {}) =>
    request<{ factorId: string; secret: string; qrCode: string }>("/factors/totp/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  totpConfirm: (data: TotpConfirmRequest) =>
    request<{ status: string; recoveryCodes: string[] }>(
      "/factors/totp/confirm",
      { method: "POST", body: JSON.stringify(data) }
    ),

  zkpassEnroll: (data: ZkPassEnrollRequest) =>
    request<{ factorId: string; status: string }>("/factors/zkpass/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  zkauthEnroll: (data: ZkAuthEnrollRequest) =>
    request<{ factorId: string; status: string; otpauthUri: string }>("/factors/zkauth/enroll", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  zkauthConfirm: (data: ZkAuthConfirmRequest) =>
    request<{ status: string; recoveryCodes: string[] }>("/factors/zkauth/confirm", {
      method: "POST",
      body: JSON.stringify(data),
    }),

  revoke: (id: string) =>
    request<{ message: string }>(`/factors/${id}`, { method: "DELETE" }),
};
```

Add `ZkAuthConfirmRequest` to the type import at the top of the file:

```ts
import type {
  RegisterRequest,
  RegisterResponse,
  LoginRequest,
  LoginResponse,
  VerifyChallengeRequest,
  FactorInfo,
  TotpEnrollRequest,
  TotpConfirmRequest,
  ZkPassEnrollRequest,
  ZkAuthEnrollRequest,
  ZkAuthConfirmRequest,
  AuditEventResponse,
  AuditStatsResponse,
  BlockchainStatusResponse,
  HealthResponse,
  PublicUser,
} from "@blockchain-mfa/shared";
```

- [ ] **Step 2: Typecheck**

Run:
```bash
npm run lint -w apps/web
```
Expected: factorApi types resolve. (Page-level errors remain until those tasks.)

- [ ] **Step 3: Commit**

```bash
git add apps/web/src/api.ts
git commit -m "feat(web): add zkauthConfirm, drop leaked enroll response fields"
```

---

## Task 11: Frontend i18n — add new keys (en + vi)

**Files:**
- Modify: `apps/web/src/i18n/en.ts`
- Modify: `apps/web/src/i18n/vi.ts`

- [ ] **Step 1: Add English keys**

In `apps/web/src/i18n/en.ts`, find the `enroll.totp.*` block and add (anywhere within the totp group, before the closing of that section):

```ts
  "enroll.totp.alreadyActive": "TOTP is already active",
  "enroll.totp.alreadyActiveDesc": "Each account can have only one active authenticator code. Revoke the existing factor to generate a new one.",
  "enroll.totp.goToSecurity": "Go to Security",
```

Find the `zkpass.*` block and add:

```ts
  "zkpass.passphrase": "Secret passphrase",
  "zkpass.passphrasePlaceholder": "A secret only you know",
  "zkpass.passphraseHint": "Used to derive your private key. Never shared with the server. Save it — if lost, you must revoke and re-enroll.",
  "zkpass.saveKeysWarning": "Your private key is stored only in this browser. If you clear browser storage, revoke this factor and re-enroll.",
```

Find the `enroll.zkauth.*` block and add:

```ts
  "enroll.zkauth.confirmCode": "Enter the 6-digit code from your authenticator app to activate zkAuth",
  "enroll.zkauth.scanUri": "Add to authenticator",
  "enroll.zkauth.scanUriDesc": "Copy this URI into your authenticator app, or scan a QR generated from it.",
  "enroll.zkauth.recoveryCodes": "Recovery codes",
  "enroll.zkauth.confirmFailed": "Activation failed",
```

- [ ] **Step 2: Add matching Vietnamese keys**

In `apps/web/src/i18n/vi.ts`, add the same keys with Vietnamese values:

```ts
  "enroll.totp.alreadyActive": "TOTP đã được kích hoạt",
  "enroll.totp.alreadyActiveDesc": "Mỗi tài khoản chỉ có một mã xác thực đang hoạt động. Hãy thu hồi factor hiện tại để tạo mã mới.",
  "enroll.totp.goToSecurity": "Đi tới Bảo mật",

  "zkpass.passphrase": "Cụm từ bí mật",
  "zkpass.passphrasePlaceholder": "Một bí mật chỉ bạn biết",
  "zkpass.passphraseHint": "Dùng để sinh private key. Không bao giờ gửi lên server. Hãy lưu lại — nếu mất phải thu hồi và đăng ký lại.",
  "zkpass.saveKeysWarning": "Private key chỉ lưu trong trình duyệt này. Nếu xoá bộ nhớ trình duyệt, hãy thu hồi factor và đăng ký lại.",

  "enroll.zkauth.confirmCode": "Nhập mã 6 chữ số từ ứng dụng xác thực để kích hoạt zkAuth",
  "enroll.zkauth.scanUri": "Thêm vào ứng dụng xác thực",
  "enroll.zkauth.scanUriDesc": "Sao chép URI này vào ứng dụng xác thực, hoặc quét QR tạo từ nó.",
  "enroll.zkauth.recoveryCodes": "Mã khôi phục",
  "enroll.zkauth.confirmFailed": "Kích hoạt thất bại",
```

- [ ] **Step 3: Typecheck (catches missing keys / typo mismatch)**

Run:
```bash
npm run lint -w apps/web
```
Expected: PASS — `vi.ts` is typed `Dict` from `en.ts`, so a missing or extra key fails typecheck. Both files must match exactly.

- [ ] **Step 4: Commit**

```bash
git add apps/web/src/i18n/en.ts apps/web/src/i18n/vi.ts
git commit -m "feat(web): i18n keys for totp-block, zkpass passphrase, zkauth confirm"
```

---

## Task 12: Frontend — EnrollTotpPage checks for active + hides Generate

**Files:**
- Modify: `apps/web/src/pages/EnrollTotpPage.tsx`

- [ ] **Step 1: Rewrite EnrollTotpPage to check for active factor on mount**

Replace the entire contents of `apps/web/src/pages/EnrollTotpPage.tsx` with:

```tsx
import React, { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import {
  Smartphone,
  QrCode,
  CheckCircle2,
  ShieldAlert,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollTotpPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [step, setStep] = useState<"loading" | "blocked" | "enroll" | "confirm" | "done">("loading");
  const [qrCode, setQrCode] = useState("");
  const [factorId, setFactorId] = useState("");
  const [secret, setSecret] = useState("");
  const [token, setToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  // Check whether an active TOTP factor already exists — block enrollment if so.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await factorApi.list();
        if (!active) return;
        const hasActiveTotp = data.factors.some(
          (f) => f.type === "totp" && f.status === "active"
        );
        setStep(hasActiveTotp ? "blocked" : "enroll");
      } catch {
        if (active) setStep("enroll");
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleEnroll = async () => {
    setLoading(true);
    try {
      const data = await factorApi.totpEnroll();
      setQrCode(data.qrCode);
      setSecret(data.secret);
      setFactorId(data.factorId);
      setStep("confirm");
    } catch (err: any) {
      if (err.code === "FACTOR_008") {
        setStep("blocked");
      } else {
        toast(err.error || t("enroll.totp.enrollFailed"), "error");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setConfirmLoading(true);
    try {
      const data = await factorApi.totpConfirm({ factorId, token });
      setRecoveryCodes(data.recoveryCodes);
      setStep("done");
      toast(t("enroll.totp.activated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.totp.confirmFailed"), "error");
    } finally {
      setConfirmLoading(false);
    }
  };

  if (step === "loading") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg">
          <p className="text-center text-sm text-text-muted">{t("common.loading")}</p>
        </Card>
      </div>
    );
  }

  if (step === "blocked") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-yellow-50 text-accent-yellow-600 dark:bg-accent-yellow-500/10 dark:text-accent-yellow-400">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.alreadyActive")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.totp.alreadyActiveDesc")}
            </p>
            <div className="mt-6">
              <Button onClick={() => navigate("/security")}>
                {t("enroll.totp.goToSecurity")}
              </Button>
            </div>
          </div>
        </Card>
      </div>
    );
  }

  if (step === "done") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg" className="animate-fade-in">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.activated")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.totp.activatedDesc")}
            </p>

            <div className="mt-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 text-left dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
              <div className="mb-2 flex items-center justify-between">
                <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                  {t("enroll.totp.recoveryCodes")}
                </p>
                <CopyButton value={recoveryCodes.join("\n")} label={t("ui.copyAll")} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                {recoveryCodes.map((code, i) => (
                  <code
                    key={i}
                    className="rounded-lg border border-accent-yellow-200 bg-white px-2 py-1.5 text-center font-mono text-xs text-surface-800 dark:border-accent-yellow-500/20 dark:bg-surface-900 dark:text-surface-200"
                  >
                    {code}
                  </code>
                ))}
              </div>
            </div>
          </div>
        </Card>
      </div>
    );
  }

  if (step === "confirm") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg" className="animate-fade-in">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
              <QrCode className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.scanQr")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.totp.scanQrDesc")}
            </p>
          </div>

          <div className="mb-6 flex justify-center">
            <img
              src={qrCode}
              alt="TOTP QR"
              className="h-48 w-48 rounded-xl border border-border-default bg-white p-3 shadow-sm"
            />
          </div>

          <div className="mb-6 rounded-lg border border-border-default bg-surface-card-hover p-3">
            <div className="mb-1 flex items-center justify-between">
              <p className="text-micro font-medium text-text-muted">{t("enroll.totp.secret")}</p>
              <CopyButton value={secret} />
            </div>
            <code className="block select-all rounded-lg bg-input-bg px-2.5 py-1.5 font-mono text-xs text-text">
              {secret}
            </code>
          </div>

          <form onSubmit={handleConfirm} className="space-y-4">
            <Input
              label={t("enroll.totp.verifyCode")}
              placeholder="000000"
              value={token}
              onChange={(e) =>
                setToken(e.target.value.replace(/\D/g, "").slice(0, 6))
              }
              maxLength={6}
              autoFocus
            />
            <Button
              type="submit"
              loading={confirmLoading}
              size="lg"
              className="w-full"
            >
              {t("enroll.totp.confirm")}
            </Button>
          </form>
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.subtitle")}</p>
      </div>
      <Card padding="lg" className="animate-fade-in">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
            <Smartphone className="h-6 w-6" />
          </div>
          <h3 className="text-subtitle text-text">{t("enroll.totp.googleAuth")}</h3>
          <p className="mt-1 text-sm text-text-muted">
            {t("enroll.totp.googleAuthDesc")}
          </p>
        </div>
        <Button
          onClick={handleEnroll}
          loading={loading}
          size="lg"
          className="w-full"
        >
          {t("enroll.totp.generate")}
        </Button>
      </Card>
    </div>
  );
}
```

- [ ] **Step 2: Typecheck**

Run:
```bash
npm run lint -w apps/web
```
Expected: PASS for this file.

- [ ] **Step 3: Commit**

```bash
git add apps/web/src/pages/EnrollTotpPage.tsx
git commit -m "feat(web): EnrollTotpPage blocks enrollment when active factor exists"
```

---

## Task 13: Frontend — rewrite EnrollZkauthPage (enroll → confirm → recovery)

**Files:**
- Modify: `apps/web/src/pages/EnrollZkauthPage.tsx`

- [ ] **Step 1: Rewrite EnrollZkauthPage with the real confirm flow**

Replace the entire contents of `apps/web/src/pages/EnrollZkauthPage.tsx` with:

```tsx
import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ShieldCheck,
  CheckCircle2,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { CodeBlock } from "../components/ui/CodeBlock";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkauthPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [step, setStep] = useState<"intro" | "confirm" | "done">("intro");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [factorId, setFactorId] = useState("");
  const [token, setToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  const generateMerkle = async () => {
    setLoading(true);
    try {
      const { createZkAuthEnrollment } = await import("../zkp/zkauth");
      const result = await createZkAuthEnrollment();

      // Persist the tree so the login flow can later build a Merkle proof.
      localStorage.setItem("zkauth:tree", result.treeJson);
      localStorage.setItem("zkauth:root", result.merkleRoot);

      const data = await factorApi.zkauthEnroll({
        merkleRoot: result.merkleRoot,
        treeStorageUri: `local:${result.merkleRoot.slice(0, 16)}`,
        circuitVersion: "v1.0.0",
        totpSecret: result.totpSecret,
        otpauthUri: result.otpauthUri,
        chainId: 10,
      });
      setFactorId(data.factorId);
      setOtpauthUri(data.otpauthUri);
      setStep("confirm");
      toast(t("enroll.zkauth.generated"), "success");
    } catch (err: any) {
      if (err.code === "FACTOR_008") {
        toast(t("enroll.totp.alreadyActive"), "error");
      } else {
        toast(err.error || t("enroll.zkauth.genFailed"), "error");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (token.length !== 6) {
      toast(t("enroll.zkauth.enterTotp"), "error");
      return;
    }
    setConfirmLoading(true);
    try {
      const data = await factorApi.zkauthConfirm({ factorId, token });
      setRecoveryCodes(data.recoveryCodes);
      setStep("done");
      toast(t("enroll.zkauth.activated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.zkauth.confirmFailed"), "error");
    } finally {
      setConfirmLoading(false);
    }
  };

  if (step === "done") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg" className="animate-fade-in">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.zkauth.activated")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.zkauth.activatedDesc")}
            </p>

            <div className="mt-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 text-left dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
              <div className="mb-2 flex items-center justify-between">
                <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                  {t("enroll.zkauth.recoveryCodes")}
                </p>
                <CopyButton value={recoveryCodes.join("\n")} label={t("ui.copyAll")} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                {recoveryCodes.map((code, i) => (
                  <code
                    key={i}
                    className="rounded-lg border border-accent-yellow-200 bg-white px-2 py-1.5 text-center font-mono text-xs text-surface-800 dark:border-accent-yellow-500/20 dark:bg-surface-900 dark:text-surface-200"
                  >
                    {code}
                  </code>
                ))}
              </div>
            </div>

            <div className="mt-6">
              <Button onClick={() => navigate("/security")}>
                {t("common.back")}
              </Button>
            </div>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.zkauth.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.desc")}</p>
      </div>

      <Card padding="lg" className="animate-fade-in">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h3 className="text-subtitle text-text">{t("enroll.zkauth.title")}</h3>
          <p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.desc")}</p>
        </div>

        <div className="mb-4 rounded-lg border border-primary-200 bg-primary-50 p-4 text-sm text-primary-700 dark:border-primary-500/20 dark:bg-primary-500/10 dark:text-primary-300">
          {t("enroll.zkauth.how")}
        </div>

        {step === "intro" && (
          <Button
            onClick={generateMerkle}
            loading={loading}
            size="lg"
            className="w-full"
          >
            {t("enroll.zkauth.generate")}
          </Button>
        )}

        {step === "confirm" && (
          <div className="space-y-4">
            <div className="rounded-lg border border-accent-green-200 bg-accent-green-50 p-4 dark:border-accent-green-500/20 dark:bg-accent-green-500/10">
              <p className="mb-1 text-sm font-medium text-accent-green-800 dark:text-accent-green-300">
                {t("enroll.zkauth.scanUri")}
              </p>
              <p className="mb-2 text-micro text-accent-green-700 dark:text-accent-green-400/80">
                {t("enroll.zkauth.scanUriDesc")}
              </p>
              <div className="flex items-start justify-between gap-2">
                <code className="block select-all overflow-x-auto rounded-lg border border-accent-green-200 bg-white px-3 py-2 font-mono text-xs text-surface-800 dark:border-accent-green-500/20 dark:bg-surface-900 dark:text-surface-200">
                  {otpauthUri}
                </code>
                <CopyButton value={otpauthUri} />
              </div>
            </div>

            <form onSubmit={handleConfirm} className="space-y-4">
              <p className="text-sm text-text-muted">{t("enroll.zkauth.confirmCode")}</p>
              <Input
                label={t("login.verifyCode")}
                placeholder="000000"
                value={token}
                onChange={(e) => setToken(e.target.value.replace(/\D/g, "").slice(0, 6))}
                maxLength={6}
                autoFocus
              />
              <Button
                type="submit"
                loading={confirmLoading}
                size="lg"
                className="w-full"
              >
                {t("enroll.zkauth.activate")}
              </Button>
            </form>
          </div>
        )}
      </Card>
    </div>
  );
}
```

- [ ] **Step 2: Typecheck**

Run:
```bash
npm run lint -w apps/web
```
Expected: PASS for this file.

- [ ] **Step 3: Commit**

```bash
git add apps/web/src/pages/EnrollZkauthPage.tsx
git commit -m "feat(web): EnrollZkauthPage real enroll→confirm→recovery flow"
```

---

## Task 14: Frontend — rewrite EnrollZkpassPage (passphrase + client key)

**Files:**
- Modify: `apps/web/src/pages/EnrollZkpassPage.tsx`

- [ ] **Step 1: Rewrite EnrollZkpassPage with passphrase-derived key**

Replace the entire contents of `apps/web/src/pages/EnrollZkpassPage.tsx` with:

```tsx
import React, { useState } from "react";
import {
  Fingerprint,
  Key,
  Lock,
  Zap,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { Button } from "../components/ui/Button";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkpassPage() {
  const { t } = useI18n();
  const [uid, setUid] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [commitment, setCommitment] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{ factorId: string } | null>(null);

  const canDerive = uid.trim().length >= 3 && passphrase.length >= 8;

  const deriveAndShowCommitment = async () => {
    if (!canDerive) {
      toast(t("zkpass.genFirst"), "error");
      return;
    }
    setLoading(true);
    try {
      const { deriveKey, computeCommitment } = await import("../zkp");
      const privateKey = await deriveKey(uid, passphrase);
      const c = await computeCommitment(privateKey, uid);
      setCommitment(c);
      // Keep the private key client-side only — never send it to the server.
      localStorage.setItem("zkpass:keys", JSON.stringify({ privateKey, uid }));
      toast(t("zkpass.keysGenerated"), "success");
    } catch {
      toast(t("zkpass.genFirst"), "error");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commitment) {
      toast(t("zkpass.genFirst"), "error");
      return;
    }
    setLoading(true);
    try {
      const data = await factorApi.zkpassEnroll({
        uid,
        commitment,
        circuitVersion: "v1.0.0",
      });
      setResult({ factorId: data.factorId });
      toast(t("zkpass.enrolled"), "success");
    } catch (err: any) {
      if (err.code === "FACTOR_008") {
        toast(t("enroll.totp.alreadyActive"), "error");
      } else {
        toast(err.error || t("zkpass.enrollFailed"), "error");
      }
    } finally {
      setLoading(false);
    }
  };

  const steps = [
    { num: 1, icon: Fingerprint, title: t("zkpass.step1.title"), desc: t("zkpass.step1.desc") },
    { num: 2, icon: Key, title: t("zkpass.step2.title"), desc: t("zkpass.step2.desc") },
    { num: 3, icon: Lock, title: t("zkpass.step3.title"), desc: t("zkpass.step3.desc") },
    { num: 4, icon: Zap, title: t("zkpass.step4.title"), desc: t("zkpass.step4.desc") },
  ];

  if (result) {
    return (
      <div className="mx-auto max-w-lg animate-fade-in">
        <Card padding="lg">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h2 className="text-subtitle text-text">{t("zkpass.enrolledTitle")}</h2>
            <p className="mt-1 text-sm text-text-muted">
              {t("zkpass.enrolledDesc")}
            </p>
          </div>

          <div className="mb-6 flex items-start gap-2 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-accent-yellow-600 dark:text-accent-yellow-400" />
            <p className="text-micro leading-relaxed text-accent-yellow-700 dark:text-accent-yellow-400/80">
              {t("zkpass.saveKeysWarning")}
            </p>
          </div>

          <CodeBlock value={result.factorId} label={t("zkpass.factorId")} />
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-lg animate-fade-in">
      <div className="mb-8">
        <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400">
          <Fingerprint className="h-6 w-6" />
        </div>
        <h1 className="text-title text-text">{t("zkpass.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("zkpass.subtitle")}</p>
      </div>

      <div className="mb-8 grid grid-cols-2 gap-3">
        {steps.map((s) => {
          const Icon = s.icon;
          return (
            <div
              key={s.num}
              className="rounded-xl border border-border-default bg-surface-card p-4 transition-colors hover:border-border-strong hover:bg-surface-card-hover"
            >
              <div className="mb-2 flex items-center gap-2">
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-accent-purple-100 text-accent-purple-600 text-micro font-bold dark:bg-accent-purple-500/10 dark:text-accent-purple-400">
                  {s.num}
                </div>
                <Icon className="h-4 w-4 text-accent-purple-500" />
              </div>
              <p className="text-sm font-semibold text-text">{s.title}</p>
              <p className="mt-0.5 text-micro leading-relaxed text-text-muted">{s.desc}</p>
            </div>
          );
        })}
      </div>

      <Card padding="lg">
        <form onSubmit={handleSubmit} className="space-y-4">
          <Input
            label={t("zkpass.uid")}
            placeholder="yourname@domain"
            value={uid}
            onChange={(e) => setUid(e.target.value)}
            required
            hint={t("zkpass.uidHint")}
          />

          <Input
            label={t("zkpass.passphrase")}
            type={showPass ? "text" : "password"}
            placeholder={t("zkpass.passphrasePlaceholder")}
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            required
            hint={t("zkpass.passphraseHint")}
            trailingIcon={
              <button
                type="button"
                onClick={() => setShowPass((s) => !s)}
                className="rounded p-1 text-text-subtle hover:text-text"
                tabIndex={-1}
              >
                {showPass ? "🙈" : "👁"}
              </button>
            }
          />

          <Button
            type="button"
            variant="outline"
            onClick={deriveAndShowCommitment}
            className="w-full"
            disabled={!canDerive || loading}
          >
            <Key className="h-4 w-4" />
            {t("zkpass.generateKeys")}
          </Button>

          {commitment && (
            <div className="space-y-3 animate-fade-in">
              <CodeBlock value={commitment} label={t("zkpass.commitment")} />
              <div className="flex items-center gap-2">
                <Badge variant="success" dot>
                  {t("zkpass.ready")}
                </Badge>
              </div>
            </div>
          )}

          <Button
            type="submit"
            loading={loading}
            size="lg"
            className="w-full"
            disabled={!commitment}
          >
            {t("zkpass.submit")}
          </Button>
        </form>
      </Card>
    </div>
  );
}
```

- [ ] **Step 2: Typecheck**

Run:
```bash
npm run lint -w apps/web
```
Expected: PASS for this file.

- [ ] **Step 3: Commit**

```bash
git add apps/web/src/pages/EnrollZkpassPage.tsx
git commit -m "feat(web): EnrollZkpassPage passphrase-derived client key, no recoveryPhrase"
```

---

## Task 15: Frontend — LoginPage handles zk_totp (async) + zk_passwordless branches

**Files:**
- Modify: `apps/web/src/pages/LoginPage.tsx:121-150` (handleMfaVerify)

- [ ] **Step 1: Update handleMfaVerify for async proof + zkpass branch**

In `apps/web/src/pages/LoginPage.tsx`, replace the `handleMfaVerify` function (lines ~121-150) with:

```tsx
  const handleMfaVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaLoading(true);

    try {
      let merkleProof: any = undefined;
      let proofData: any = undefined;
      let token = mfaToken;

      if (selectedFactorType === "zk_totp") {
        const { generateMerkleProofFromTree } = await import("../zkp/zkauth");
        const treeJson = localStorage.getItem("zkauth:tree");
        if (treeJson) {
          merkleProof = await generateMerkleProofFromTree(treeJson, mfaToken);
          if (!merkleProof) {
            toast(t("login.verifyFailed"), "error");
            setMfaLoading(false);
            return;
          }
        }
      } else if (selectedFactorType === "zk_passwordless") {
        const keysRaw = localStorage.getItem("zkpass:keys");
        if (!keysRaw) {
          toast(t("login.verifyFailed"), "error");
          setMfaLoading(false);
          return;
        }
        const { privateKey, uid } = JSON.parse(keysRaw);
        const { generateZKPassProof } = await import("../zkp");
        // The challenge nonce is minted server-side; fetch it before proving.
        const challengeRes = await fetch(`/v1/zkpass/challenge`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ uid, challengeId }),
        });
        if (!challengeRes.ok) {
          toast(t("login.verifyFailed"), "error");
          setMfaLoading(false);
          return;
        }
        const { nonce } = await challengeRes.json();
        proofData = await generateZKPassProof(uid, nonce, privateKey);
        // token is unused for zk_passwordless but the schema requires the field.
        token = "zkpass";
      }

      const result = await authApi.verifyChallenge({
        challengeId: challengeId!,
        factorId: selectedFactor,
        token,
        proofData,
        merkleProof,
      });

      onLogin(result.accessToken, result.refreshToken);
      toast(t("login.authSuccess"), "success");
      navigate("/");
    } catch (err: any) {
      toast(err.error || t("login.verifyFailed"), "error");
    } finally {
      setMfaLoading(false);
    }
  };
```

- [ ] **Step 2: Typecheck**

Run:
```bash
npm run lint -w apps/web
```
Expected: PASS (whole web package clean now).

- [ ] **Step 3: Commit**

```bash
git add apps/web/src/pages/LoginPage.tsx
git commit -m "feat(web): login handles async zk_totp proof + zk_passwordless branch"
```

---

## Task 16: Full workspace verification

**Files:** none (verification only)

- [ ] **Step 1: Rebuild shared package**

Run:
```bash
npm run build -w packages/shared
```
Expected: clean build.

- [ ] **Step 2: Lint the whole workspace**

Run:
```bash
npm run lint
```
Expected: PASS — no type errors anywhere (api + web + shared).

- [ ] **Step 3: Run API tests**

Run:
```bash
npm run test
```
Expected: all suites PASS (factor, auth, zkauth, merkle, security, audit).

- [ ] **Step 4: Build everything**

Run:
```bash
npm run build
```
Expected: builds shared → api → web cleanly.

- [ ] **Step 5: Manual smoke test (optional but recommended)**

Start dev servers and verify the three flows end-to-end:
```bash
npm run dev
```
- TOTP: enroll, scan QR in Google Authenticator, confirm with a real 6-digit code, then try enrolling again → should be blocked.
- zkAuth: enroll, copy otpauth URI into an authenticator app, confirm with the real code → factor goes active.
- ZKPass: enter uid + passphrase, derive key, enroll, then log out and back in selecting the zk_passwordless factor.

- [ ] **Step 6: Commit if any fixes were needed**

Only commit if smoke testing surfaced fixable issues. Otherwise no commit in this task.

---

## Task 17: Update README.md

**Files:**
- Modify: `README.md` (Tính năng, API REST, ZKP, Bảo mật sections)

- [ ] **Step 1: Update the factor descriptions in "Tính năng chính"**

In `README.md`, find:

```markdown
- **Nhiều loại yếu tố xác thực**:
  - `password` – mật khẩu (Argon/BCrypt).
  - `totp` – mã 6 chữ số theo RFC 6238 (otplib).
  - `zk_passwordless` – đăng nhập không mật khẩu dùng ZKPass (circom `passwordless`).
  - `zk_totp` – TOTP có ZK, che giấu bước thời gian.
```

Replace with:

```markdown
- **Nhiều loại yếu tố xác thực**:
  - `password` – mật khẩu (Argon/BCrypt).
  - `totp` – mã 6 chữ số RFC 6238 (otplib). **Một tài khoản chỉ có một mã active**; phải thu hồi factor cũ mới sinh được mã mới.
  - `zk_passwordless` (ZKPass) – người dùng nhập passphrase → derive private key (PBKDF2, Web Crypto) **ở client**; chỉ commitment công khai gửi lên server; login sinh ZK proof. Phải có circuit Groth16 thật để verify đầy đủ (demo dùng stub chỉ đối chiếu commitment).
  - `zk_totp` (zkAuth) – TOTP RFC 6238 + Merkle proof chứng minh mã thuộc cây đã đăng ký lúc enroll. Secret mã hoá server-side để verify token; Merkle tree lưu client-side (localStorage).
```

- [ ] **Step 2: Add the new endpoint to the Factors API table**

In `README.md`, find the Factors API table rows:

```markdown
| POST   | `/v1/factors/zkauth/enroll` | ✅ | Đăng ký factor zkAuth         |
| DELETE | `/v1/factors/:id`         | ✅   | Thu hồi factor                |
```

Replace with:

```markdown
| POST   | `/v1/factors/zkauth/enroll` | ✅ | Đăng ký factor zkAuth (sinh TOTP secret + Merkle root; trả otpauthUri) |
| POST   | `/v1/factors/zkauth/confirm`| ✅ | Kích hoạt zkAuth bằng mã TOTP đầu tiên (lên active + sinh recovery codes) |
| DELETE | `/v1/factors/:id`         | ✅   | Thu hồi factor                |
```

Also, under the TOTP enroll row, add a note below the table:

```markdown
> **Lưu ý enroll:** `POST /v1/factors/totp/enroll` trả `409 FACTOR_008` nếu user đã có factor TOTP đang active. Response không còn trả `verificationCode` (tránh rò rỉ mã).
```

- [ ] **Step 3: Update the ZKP browser-side section**

In `README.md`, find:

```markdown
- **Browser-side**: `apps/web/src/zkp/zkauth.ts` – sinh proof trong trình duyệt bằng snarkjs.
```

Replace with:

```markdown
- **Browser-side**: 
  - `apps/web/src/crypto.ts` – SHA-256 thật (Web Crypto `subtle`), **async**.
  - `apps/web/src/crypto/totp.ts` – TOTP RFC 6238 (HMAC-SHA1) tương thích Google Authenticator.
  - `apps/web/src/zkp/zkauth.ts` – dựng Merkle tree & sinh Merkle proof trong trình duyệt.
  - `apps/web/src/zkp/index.ts` – derive key PBKDF2 + sinh proof ZKPass.
```

- [ ] **Step 4: Update the Bảo mật section with the localStorage caveat**

In `README.md`, find the `## 🛡 Bảo mật` section and add these bullets at the end (before the closing blockquote/`> 📖 Xem thêm`):

```markdown
- **Private key ZKPass nằm ở localStorage**: đúng model zero-knowledge (server không thấy key), nhưng nếu xoá bộ nhớ trình duyệt sẽ mất key → phải thu hồi factor và đăng ký lại. Cảnh báo hiển thị rõ trong UI.
- **Dev-mode ZKPass**: khi chưa có circuit Groth16 thật (`zkp/build/verification_key.json`), server chỉ đối chiếu commitment trong public signals — đây là kiểm tra tối thiểu, **không phải ranh giới bảo mật đầy đủ**. Production cần compile circuit (`npm run setup -w zkp`) +部署 verification key.
- **zkAuth Merkle tree** cũng lưu localStorage; mỗi tree gồm 256 mã TOTP tương lai (~128 phút). Hết hạn → phải re-enroll.
```

- [ ] **Step 5: Commit**

```bash
git add README.md
git commit -m "docs: update README with real factor security models + new endpoints"
```

---

## Task 18: Update AGENTS.md security note

**Files:**
- Modify: `AGENTS.md` (Security & Configuration Tips section)

- [ ] **Step 1: Add a ZK security note to the Security section**

In `AGENTS.md`, find:

```markdown
Treat auth, roles, CORS, cookies, ZKP verification, Prisma migrations, and Hardhat network settings as security-sensitive; prefer small reviewed changes with tests.
```

Add immediately after that sentence:

```markdown
Note the zero-knowledge boundaries: ZKPass private keys are derived client-side (PBKDF2) from a user passphrase and stored only in the browser — never send them to the API, and never commit a passphrase. The dev-mode ZKPass stub only matches the registered commitment; it is not a full proof and requires the real Groth16 circuit + verification key for production-grade verification. zkAuth TOTP secrets are encrypted server-side (the server must decrypt to verify tokens), while the Merkle tree lives client-side.
```

- [ ] **Step 2: Commit**

```bash
git add AGENTS.md
git commit -m "docs: add ZK client-side key + dev-stub security note to AGENTS.md"
```

---

## Self-Review

**1. Spec coverage:**
- Part 0 (crypto foundation): Tasks 7, 8, 9 ✓ (crypto.ts, totp.ts, deriveKey, zkauth async)
- Part 1 (TOTP block + drop verificationCode): Task 2 ✓
- Part 1 UI (check-before-enroll): Task 12 ✓
- Part 1 error code FACTOR_008: Task 1 ✓
- Part 2 (zkAuth): enroll block + confirm endpoint (Task 4), real TOTP+Merkle at login (Task 6), frontend enroll flow (Task 13), login branch (Task 15) ✓
- Part 3 (ZKPass): drop bypass + commitment stub (Task 5), passphrase + client key (Task 14), login branch (Task 15) ✓
- Drop ZKPass recoveryPhrase: Task 3 ✓
- README + AGENTS: Tasks 17, 18 ✓
- Verification: Task 16 ✓

**2. Placeholder scan:** No TBD/TODO. Every code step has full code. ✓

**3. Type consistency:**
- `ZkAuthConfirmRequest` defined Task 1, used Task 10 (api.ts), Task 4 (backend), Task 13/15 (pages) ✓
- `verifyZKPassProof(proof, uid, nonce, expectedCommitment)` Task 5 signature matches Task 8 caller? Task 8 is client-side `generateZKPassProof` (different function); the server caller is in auth.ts (Task 5 Step 4) ✓
- `createZkAuthEnrollment()` returns `otpauthUri` (Task 9) — consumed in Task 13 ✓
- `factorApi.zkauthConfirm` (Task 10) matches `zkauthConfirm` used in Task 13 ✓
- `currentTimestep` exported Task 8, used Task 9 ✓
- `computeCommitment` exported Task 8, used Task 14 ✓
- `verifyZkAuthProof(proof, root, code, timestep)` — server signature unchanged (Task 6 uses existing) ✓
- `merkleProof`/`proofData` field names in `VerifyChallengeRequest` (shared, existing) match usage in Task 15 ✓
