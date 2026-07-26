# zkAuth Epoch Root Rotation Implementation Plan

## Goal

Remove the architectural ~128-minute lifetime of zkAuth factors without storing a backend-decryptable TOTP secret or requiring users to scan a new QR for every epoch.

A newly enrolled zkAuth factor will store the TOTP secret only inside the MetaMask-encrypted plaintext payload. When its 256-leaf Poseidon tree nears or passes expiry, the browser decrypts the payload, builds a new tree beginning at the current timestep, registers the new root on-chain, proves the current authenticator code against that root, and only then moves the factor to the new epoch.

## Security decisions

- Keep the outer `x25519-xsalsa20-poly1305` envelope format at version 1. Only the encrypted zkAuth plaintext payload moves from version 1 to version 2.
- The API never receives or decrypts `totpSecret`, `treeJson`, TOTP codes, or Merkle witnesses in plaintext.
- Do not modify the circuit or `MerkleRootRegistry` ABI for the first implementation. The existing 256-leaf circuit and `setRoot`/`revokeRoot` registry are sufficient.
- A rotation is accepted only after wallet authorization, strict receipt/calldata/state checks when blockchain strict mode is enabled, and a valid Groth16 proof bound to the new root, current timestep, and one-time rotation nonce.
- Login-triggered rotation never issues a session until the proof against the new root succeeds.
- Existing payload-v1 factors remain MFA-enforcing and usable while their current tree is valid. They cannot rotate because they do not contain the secret; the UI marks them as requiring one-time revoke/re-enrollment. Do not bulk-change them to `upgrade_required`, because excluding them from active MFA could create a password-only bypass.
- Rotation starts the next tree at the current server-issued timestep (within the existing ±1 clock window), not at the old tree's future end. This permits confirmation with the currently displayed Authenticator code and refreshes the full ~128-minute horizon.

## Phase 1: Data model and shared contracts

### Prisma

Extend `Factor` in `apps/api/prisma/schema.prisma` and add a migration:

- `zkAuthEpoch Int?` — current monotonic epoch; new v2 enrollment starts at 0.
- `zkAuthPayloadVersion Int?` — 1 for legacy encrypted payloads, 2 for rotatable payloads.
- `zkAuthPreviousRoot String?`
- `zkAuthPreviousBaseStep Int?`
- `zkAuthPreviousEpoch Int?`
- `zkAuthPreviousValidUntil DateTime?`
- `zkAuthRotationTxHash String?`

The previous-root fields support a short grace period for challenges issued immediately before a rotation. New challenges always use the current root. Existing rows are interpreted as payload version 1 and epoch 0 without weakening their active status.

### Shared types

Update `packages/shared/src/index.ts`:

- Keep `EncryptedFactorEnvelope.version` fixed at `1`.
- Extend `FactorInfo` with optional zkAuth lifecycle metadata: epoch, base step, expiry timestamp, payload version, rotation state, and previous-root cleanup state.
- Add discriminated `ZkAuthChallengeResponse` modes:
  - `mode: "verify"` for normal proof generation.
  - `mode: "rotate"` when the current tree has expired and the pending password-login challenge must rotate before authentication.
- Add proactive rotation prepare/submit request and response types.
- Add login rotate-and-verify request/response types.
- Extend wallet proof purpose with `"rotate"` for authenticated proactive rotation only. Login-triggered rotation continues to use the wallet proof already scoped to the pending MFA challenge.

Rebuild `packages/shared` before checking API/web consumers.

## Phase 2: Browser zkAuth payload and tree generation

### `apps/web/src/zkp/zkauth.ts`

Refactor enrollment/tree generation into reusable primitives:

- Export the tree depth/count constants and a helper that derives an expiry step.
- Return `totpSecret` from `createZkAuthEnrollment()` only as an in-memory enrollment artifact.
- Add `createZkAuthEpoch(totpSecret, baseStep, epoch)` to generate a deterministic 256-leaf Poseidon tree for a supplied timestep range.
- Validate base step, epoch, generated tree depth, and root consistently.
- Keep proof generation and circuit public-signal order unchanged.

### `apps/web/src/wallet/factorEnvelope.ts`

Represent the decrypted zkAuth payload as a strict union:

- v1: existing `{ version, factorType, walletAddress, merkleRoot, baseStep, treeJson }`.
- v2: v1 fields plus `totpSecret` and `epoch`.

Add exact-key validation for both variants, validate Base32 secret shape/length, epoch monotonicity inputs, wallet address, root, base step, and embedded tree. Add helpers that narrow v2/rotatable payloads. Preserve the outer encrypted-envelope serializer/version.

### Enrollment

Update `apps/web/src/pages/EnrollZkAuthPage.tsx` to encrypt payload v2 with `totpSecret` and `epoch: 0`. Do not render or log the raw secret separately from the existing one-time `otpauth://` enrollment URI.

## Phase 3: Rotation service and API invariants

Create a focused API rotation service (for example `apps/api/src/zkp/zkauth-rotation.ts`) used by both authenticated and pending-login routes. It should own:

- Tree expiry calculations (`baseStep + 256`) and server clock-window validation.
- Creation/storage of one-time rotation challenges containing user, factor, old root/base step/epoch, new base step, nonce, request context, and flow (`authenticated` or `login`).
- Verification that the factor and wallet binding still match the cached old state when submitted (optimistic concurrency control).
- New epoch must equal current epoch + 1; new root must differ from current/previous roots.
- Groth16 verification against `newRoot`, server-issued base/current step, and rotation nonce.
- Strict-mode chain confirmation by reusing the existing sender/target/calldata/state validation for `setRoot(newRoot)`.
- Transactional update of current root/base step/epoch/payload metadata/envelope while moving the old values into previous-root grace fields.
- One-time challenge consumption and replay rejection. On validation failure, no factor/envelope state changes.

Refactor the currently factor-local `isExpectedMerkleRootRegistration` and `confirmWalletScopedEnrollment` helpers into a reusable module rather than copying receipt-validation logic.

### Authenticated proactive rotation

Add routes protected by `authGuard`:

1. `POST /factors/zkauth/rotation/prepare`
   - Requires a single-use wallet proof scoped to `rotate` and the bound wallet.
   - Allows rotation only inside a configured warning window (recommended: final 30 steps / 15 minutes) or after expiry.
   - Returns current encrypted envelope, current epoch/root/base step, server-selected next base step, one-time nonce, and trusted registry metadata.

2. `POST /factors/zkauth/rotation/submit`
   - Accepts factor ID, rotation challenge ID, next epoch/root/base step, new encrypted envelope, optional chain transaction hash, proof, and proof timestep.
   - Performs all service invariants and updates the factor atomically.
   - Does not create or change an application session.

### Login-triggered rotation after expiry

Modify `POST /zkauth/challenge`:

- Keep password MFA challenge/context/factor/wallet checks.
- If the current server timestep is inside the current tree, return `mode: "verify"` exactly as today plus lifecycle metadata.
- If it is outside the tree, return `mode: "rotate"`, the current encrypted envelope, server-selected next base step/epoch, rotation nonce, and trusted registry metadata.
- If decrypted payload is legacy v1, the browser fails closed with a clear one-time re-enrollment requirement; the API must not downgrade the account to password-only.

Add `POST /zkauth/rotate-and-verify`:

- Uses the existing pending password/MFA challenge and cached login-scoped rotation challenge.
- Validates new root transaction, encrypted envelope metadata, state monotonicity, and Groth16 proof against the new root.
- Rotates factor state first; only after successful rotation calls `completeMfaChallenge` and issues the session.
- If session completion fails after a valid factor rotation, fail closed; the next login uses the newly committed root.

### Normal proof grace handling

Update `POST /zkauth/verify` so a challenge cached before rotation can finish against `zkAuthPreviousRoot` only until `zkAuthPreviousValidUntil`. New challenges never select the previous root. Keep the existing challenge nonce, timestep window, factor ownership, attempt limits, and one-time completion rules.

## Phase 4: Web rotation flows

### API and wallet helpers

- Add the new endpoints to `apps/web/src/api.ts`.
- Extend `authorizeWallet`/wallet challenge types with `rotate`.
- Reuse `registerZkAuthOnChain` for `setRoot(newRoot)`; do not duplicate transaction construction.
- Add an optional `revokeZkAuthRootOnChain` helper using the existing `revokeRoot(address,root)` ABI for explicit previous-root cleanup after the grace period.

### Proactive Security-page rotation

Update the factor-list response and `SecurityPage`/factor card:

- Show current epoch and approximate expiry/remaining time for zkAuth.
- Show “Extend zkAuth” only within the warning window or after expiry for v2 payloads.
- For v1, show “Re-enrollment required for continuous use” and direct the already-authenticated user through revoke then standard enrollment; never silently replace the factor.
- Rotation flow: authorize wallet (`rotate`) → prepare → decrypt v2 payload → generate current-step epoch → encrypt v2 payload → `setRoot` transaction → generate proof from the currently entered TOTP → submit.
- Keep all secret/tree material in component memory and dispose wallet operations on completion/unmount/error.

### Login rotation

Update `LoginPage`:

- Handle the challenge response union.
- `verify` mode retains the current flow and accepts either v1 or v2 payload if root/baseStep match.
- `rotate` mode requires v2, creates the new current-step tree from the same secret, encrypts the next payload, submits `setRoot`, builds the Groth16 proof using the entered current TOTP, and calls rotate-and-verify.
- Preserve one wallet operation across decrypt, transaction, proof generation, and submit so account/chain changes abort the flow.
- Give a specific fail-closed message for legacy v1 factors that have expired; if another active factor exists, allow the user to go back and select it.

## Phase 5: Previous-root cleanup

Core authentication will stop issuing old-root challenges immediately and accept only already-issued challenges during the short database grace period. On-chain old-root cleanup is separate from the critical rotation transaction:

- Expose cleanup-needed metadata after rotation/grace.
- For authenticated users, submit `revokeRoot(boundWallet, previousRoot)` from MetaMask and add an API confirmation endpoint that verifies sender, target, calldata, receipt, and inactive chain state before clearing previous-root fields.
- A failed/missed cleanup does not make the old root usable in the application after grace, but remains visible as cleanup debt until retried.
- Do not use the backend encryption key or backend wallet to automate rotation/secret access.

## Phase 6: Tests

### API Vitest

Extend `apps/api/src/factor.test.ts`, `apps/api/src/zk-routes.test.ts`, `apps/api/src/zkauth.test.ts`, `apps/api/src/wallet-challenges.test.ts`, and chain-client tests as appropriate:

- New enrollment records payload version 2 and epoch 0.
- Rotation prepare enforces auth/login context, bound wallet, purpose, warning window, and one-time proof token.
- Valid simulated and strict-chain rotations update root/base step/epoch/envelope atomically.
- Receipt wrong sender/target/calldata, reverted/missing transaction, inactive new root, stale old root, skipped/repeated epoch, reused rotation challenge, wrong nonce/timestep/root/proof, or malformed envelope leave state unchanged.
- Login-triggered rotation does not issue a session before a valid new-root proof.
- Rotation followed by completion failure remains fail-closed and the next login sees the new current root.
- A challenge issued before rotation can use the previous root only within grace; new/late old-root challenges fail.
- Legacy v1 factor remains MFA-required and cannot rotate; it never becomes password-only.
- Previous-root cleanup verifies transaction/state before clearing metadata.

### Browser tests

Extend `apps/web/tests/factor-envelope.browser.spec.ts`, `zkauth.browser.spec.ts`, and `independent-zk-factors.browser.spec.ts`/harness:

- v1 and v2 strict payload validation; v2 round-trip includes secret/epoch but no plaintext leaks outside decrypted memory.
- Enrollment encrypts v2 while QR remains one-time.
- Deterministic next-epoch tree uses the same secret and selected base step.
- Proactive rotation and expired-login rotation use the same Authenticator code without showing another QR.
- v1 normal login still works before expiry; expired v1 displays re-enrollment/alternate-factor guidance.
- Account/chain change aborts rotation; failed chain/API/proof steps do not report success.

### Contracts/circuit

- Keep existing `MerkleRootRegistry` and zkAuth circuit tests as regression coverage.
- No new contract deployment or trusted setup is required unless implementation discovers an ABI/circuit incompatibility.

### Validation commands

```bash
npm run db:generate
npm run build -w packages/shared
npm exec -w apps/api -- vitest run src/zkauth.test.ts src/zk-routes.test.ts src/factor.test.ts src/wallet-challenges.test.ts
npm exec -w apps/web -- playwright test tests/factor-envelope.browser.spec.ts tests/zkauth.browser.spec.ts tests/independent-zk-factors.browser.spec.ts
npm run test:contracts
npm run zk:test:zkauth
npm run lint
npm run build
npm test
npm run test:browser
```

## Documentation and rollout

- Update `docs/zkauth-architecture.md` from “proposed” to “implemented” only after all paths and tests pass.
- Update README lifecycle wording and add migration/re-enrollment guidance for legacy v1 factors.
- Do not modify or overwrite the unrelated untracked `docs/superpowers/plans/2026-07-11-wallet-bound-mfa-main-reset.md`.
- Roll out with new enrollments producing v2 first; existing active v1 factors remain fail-closed and are migrated by explicit re-enrollment while the user has a valid session or another active factor.
