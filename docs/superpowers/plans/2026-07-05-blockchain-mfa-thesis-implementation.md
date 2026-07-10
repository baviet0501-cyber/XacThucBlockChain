# Blockchain MFA Thesis Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish the thesis prototype as testnet-first Blockchain MFA with Google Authenticator-compatible TOTP, real Groth16 ZKPass, real Groth16 zkAuth main login proof, and documented security boundaries.

**Architecture:** Keep current npm workspace. Harden existing API/web/contracts before adding ZKP depth. Use testnet contracts as demo source of truth; keep simulated mode for local tests and CI.

**Tech Stack:** TypeScript, Express, Prisma/PostgreSQL, React/Vite, Hardhat/Solidity, viem, circom, snarkjs, circomlib, Google Authenticator-compatible RFC 6238 TOTP.

---

## Scope split

This spec spans independent subsystems. Implement in this order, with review after each task:

1. Security and contract drift blockers.
2. Testnet blockchain as primary demo mode.
3. ZKPass real Groth16 end-to-end.
4. zkAuth real Groth16 main login proof.
5. Web demo polish and mode badges.
6. Tests, report evidence, and optional stretch goals.

Do not start Task 3/4 before Task 1 passes. ZKP on broken token/session/secret handling creates false confidence.

---

## File map

### Shared contracts
- Modify: `packages/shared/src/index.ts` — fix request/response type drift for Merkle proof and zkAuth enroll.

### API security/auth
- Modify: `apps/api/src/security.ts` — keep `sessionId` in JWT payload.
- Modify: `apps/api/src/modules/auth.ts` — create DB session with JWT `sessionId`, normalize refresh token body, all-devices logout behavior.
- Modify: `apps/api/src/middleware/auth.ts` — reject revoked/expired sessions, not only denylisted tokens.
- Test: `apps/api/src/auth.test.ts` — refresh/logout/session regression tests.

### API factors/ZKP/blockchain
- Modify: `apps/api/src/modules/factor.ts` — no plaintext zkAuth tree cache, accurate chain status, strict mode gating.
- Modify: `apps/api/src/modules/zkpass.ts` — real proof challenge stays canonical and fail-closed.
- Modify: `apps/api/src/modules/zkauth.ts` — switch zkAuth verify to Groth16 proof after Task 4.
- Modify: `apps/api/src/zkp/passwordless.ts` — decimal commitment handling and verification checks.
- Create/modify: `apps/api/src/zkp/zkauth-proof.ts` — zkAuth Groth16 verifier after Task 4.
- Modify: `apps/api/src/modules/chain/client.ts` — per-contract config, decimal bytes32 normalization, configured chain id.
- Modify: `apps/api/src/modules/blockchain.ts` — admin guard for contract state.
- Test: `apps/api/src/factor.test.ts`, `apps/api/src/zk-routes.test.ts`, `apps/api/src/zkauth.test.ts`, `apps/api/src/chain-client.test.ts`.

### Web
- Modify: `apps/web/src/hooks/useSession.ts` — access token memory-only.
- Modify: `apps/web/src/api.ts` — typed proof request shapes if needed.
- Modify: `apps/web/src/zkp/index.ts` — ZKPass real proof always produces decimal commitment matching circuit.
- Modify: `apps/web/src/zkp/zkauth.ts` — no plaintext secret upload/cache; later Poseidon tree/proof helpers.
- Modify: `apps/web/src/pages/LoginPage.tsx` — use challenge-scoped ZKPass/zkAuth proof flows; no protected tree restore during MFA.
- Modify: `apps/web/src/pages/EnrollZkpassPage.tsx`, `apps/web/src/pages/EnrollZkauthPage.tsx`, `apps/web/src/pages/SecurityPage.tsx` — real proof/testnet UX.

### ZKP tooling
- Modify: `zkp/circuits/passwordless.circom` only if public signal order changes. Prefer no change.
- Create: `zkp/circuits/zkauth.circom` — Poseidon Merkle membership proof for zkAuth login.
- Modify: `zkp/scripts/setup.mjs` — support multiple circuits or create separate setup script.
- Create: `zkp/scripts/setup-zkauth.mjs` — compile/setup/export assets for zkAuth.
- Modify: `zkp/scripts/test-circuit.mjs` — keep ZKPass smoke test.
- Create: `zkp/scripts/test-zkauth-circuit.mjs` — zkAuth proof positive/negative smoke test.
- Modify: `scripts/sync-zkp-web-assets.mjs` — copy ZKPass + zkAuth wasm/zkey assets.

### Contracts/deploy/docs
- Modify: `apps/contracts/deploy/deploy.ts` — persist deployment record usable by API and optionally SQL seed.
- Test: `apps/contracts/test/AuthAuditTrail.test.ts` plus new tests for registries if missing.
- Create/modify docs after implementation: `docs/de-cuong-blockchain-mfa.md`, `docs/demo-script-blockchain-mfa.md`.

---

## Task 1: Security and API contract blockers

**Files:**
- Modify: `packages/shared/src/index.ts`
- Modify: `apps/web/src/hooks/useSession.ts`
- Modify: `apps/api/src/modules/auth.ts`
- Modify: `apps/api/src/middleware/auth.ts`
- Modify: `apps/api/src/modules/blockchain.ts`
- Modify: `apps/api/src/modules/chain/client.ts`
- Test: `apps/api/src/auth.test.ts`
- Test: `apps/api/src/chain-client.test.ts`

- [ ] **Step 1: Fix shared Merkle proof type**

Change `packages/shared/src/index.ts`:

```ts
export interface MerkleProofData {
  leafHash: string;
  branchHashes: string[];
  pathIndices: number[];
  root: string;
}
```

Change `ZkAuthEnrollRequest` only after Task 4 removes server-side TOTP secret:

```ts
export interface ZkAuthEnrollRequest {
  merkleRoot: string;
  treeStorageUri: string;
  treeJson?: string;
  circuitVersion: string;
  verifierAddress?: string;
  otpauthUri: string;
  chainId: number;
}
```

Run: `npm run build -w packages/shared`
Expected: exit 0.

- [ ] **Step 2: Make frontend access token memory-only**

Replace `apps/web/src/hooks/useSession.ts` session snapshot logic with user-only state. Remove `SESSION_STORAGE_KEY`, `SessionSnapshot`, `readSessionSnapshot`, and `writeSessionSnapshot`. Use this shape:

```ts
export function useSession() {
  const [state, setState] = useState<AuthState>({
    user: null,
    loading: true,
    error: null,
  });

  const fetchUser = useCallback(async () => {
    try {
      const data = await authApi.me();
      setState({ user: data.user, loading: false, error: null });
    } catch {
      setAccessToken(null);
      setState({ user: null, loading: false, error: null });
    }
  }, []);

  useEffect(() => {
    let active = true;
    authApi
      .refresh()
      .then(({ accessToken }) => {
        if (!active) return;
        setAccessToken(accessToken);
        return fetchUser();
      })
      .catch(() => {
        setAccessToken(null);
        if (active) setState({ user: null, loading: false, error: null });
      });
    return () => {
      active = false;
    };
  }, [fetchUser]);

  const setTokens = (accessToken: string, user: PublicUser) => {
    setAccessToken(accessToken);
    setState({ user, loading: false, error: null });
  };

  const logout = async () => {
    try {
      await authApi.logout();
    } catch {
      // Ignore errors on logout
    }
    setAccessToken(null);
    setState({ user: null, loading: false, error: null });
  };
```

Run: `npm run lint -w apps/web`
Expected: exit 0.

- [ ] **Step 3: Bind JWT sessionId to DB session id**

In `apps/api/src/modules/auth.ts:createTokens`, keep existing `sessionId = randomId()` and add it to `prisma.session.create.data`:

```ts
await prisma.session.create({
  data: {
    id: sessionId,
    userId,
    tokenHash: sha256Hex(refreshToken),
    factorsUsed: 1,
    factorsRequired: 1,
    ipHash,
    userAgentHash: uaHash,
    expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
  },
});
```

Run: `npm run test -w apps/api -- src/auth.test.ts`
Expected: current tests may fail until Step 4 updates mocks and guard.

- [ ] **Step 4: Make authGuard reject revoked/expired sessions**

In `apps/api/src/middleware/auth.ts`, import Prisma and rewrite guard as async:

```ts
import { prisma } from "../db/prisma.js";

export async function authGuard(
  req: Request,
  _res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    return next(new AppError("AUTH_001", 401, "Missing or invalid authorization header"));
  }

  const token = authHeader.slice(7);
  try {
    const payload = verifyAccessToken(token);
    const store = getStore();
    const [revoked, session] = await Promise.all([
      store.get(`denylist:${token}`),
      prisma.session.findFirst({
        where: {
          id: payload.sessionId,
          userId: payload.userId,
          revokedAt: null,
          expiresAt: { gt: new Date() },
        },
      }),
    ]);

    if (revoked) {
      return next(new AppError("AUTH_001", 401, "Token has been revoked"));
    }
    if (!session) {
      return next(new AppError("AUTH_001", 401, "Session not found or revoked"));
    }

    req.user = payload;
    return next();
  } catch (err) {
    if (err instanceof AppError) return next(err);
    return next(new AppError("AUTH_001", 401, "Invalid or expired token"));
  }
}
```

Update API test mocks that use authGuard to include `prisma.session.findFirst`. For factor tests, add:

```ts
session: { findFirst: vi.fn(async () => ({ id: "session-1" })) },
```

Run: `npm run test -w apps/api -- src/auth.test.ts src/factor.test.ts src/zk-routes.test.ts`
Expected: exit 0 after mocks updated.

- [ ] **Step 5: Normalize blank refreshToken in logout/refresh schemas**

In `apps/api/src/modules/auth.ts`, change schemas:

```ts
const refreshTokenField = z
  .string()
  .trim()
  .min(1)
  .max(4096)
  .optional();

const refreshSchema = z.object({
  refreshToken: refreshTokenField,
});

const logoutSchema = z.object({
  refreshToken: refreshTokenField,
  allDevices: z.boolean().optional(),
});
```

Add regression in `apps/api/src/auth.test.ts`:

```ts
it("should use the refresh cookie when logout body omits refreshToken", async () => {
  // Existing keep-session-usable test already covers cookie path.
  // Add explicit blank body rejection so empty string cannot mask cookie.
  const res = await request(app)
    .post("/v1/auth/logout")
    .set("Authorization", "Bearer mock-token")
    .send({ refreshToken: "" });
  expect(res.status).toBe(422);
});
```

Run: `npm run test -w apps/api -- src/auth.test.ts`
Expected: exit 0.

- [ ] **Step 6: Add admin guard to `/blockchain/contracts`**

In `apps/api/src/modules/blockchain.ts`, extract:

```ts
function isAdmin(req: { user?: { roles?: string[] } }) {
  return req.user?.roles?.includes("admin") || req.user?.roles?.includes("owner");
}
```

Use same check in both routes:

```ts
if (!isAdmin(req)) {
  res.status(403).json({ error: "Admin access required" });
  return;
}
```

Add API test in a blockchain/auth test file: member gets 403, admin gets 200.

Run: `npm run test -w apps/api -- src/auth.test.ts`
Expected: exit 0.

- [ ] **Step 7: Fix chain config and bytes32 normalization**

In `apps/api/src/modules/chain/client.ts`, replace `padBytes32` with decimal/hex-safe normalizer:

```ts
function toBytes32(value: string): `0x${string}` {
  const raw = value.trim();
  let n: bigint;
  if (/^0x[0-9a-fA-F]+$/.test(raw)) {
    const hex = raw.slice(2);
    if (hex.length > 64) throw new Error("bytes32 value too large");
    n = BigInt(raw);
  } else if (/^[0-9]+$/.test(raw)) {
    n = BigInt(raw);
  } else if (/^[0-9a-fA-F]+$/.test(raw)) {
    if (raw.length > 64) throw new Error("bytes32 value too large");
    n = BigInt(`0x${raw}`);
  } else {
    throw new Error("invalid bytes32 value");
  }
  if (n < 0n || n >= (1n << 256n)) throw new Error("bytes32 value out of range");
  return `0x${n.toString(16).padStart(64, "0")}`;
}

export { toBytes32 as padBytes32 };
```

Add per-contract config getters:

```ts
function hasBaseChainConfig() {
  return Boolean(config.rpcUrl && config.privateKey);
}
function hasCommitmentRegistryConfig() {
  return hasBaseChainConfig() && Boolean(config.commitmentRegistryAddress);
}
function hasMerkleRootRegistryConfig() {
  return hasBaseChainConfig() && Boolean(config.merkleRootRegistryAddress);
}
function hasAuditTrailConfig() {
  return hasBaseChainConfig() && Boolean(config.auditContractAddress);
}
```

Make `chainClient.enabled` return `config.hasChainConfig`. Use per-contract config in each method. Build chain id from config:

```ts
const configuredChain = defineChain({
  id: config.chainId,
  name: `Configured EVM Chain ${config.chainId}`,
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [config.rpcUrl || "http://localhost:8545"] } },
  testnet: config.chainId !== 1,
});
```

Replace `zkSyncSepolia` references with `configuredChain`.

Run: `npm run test -w apps/api -- src/chain-client.test.ts`
Expected: decimal public signal converts to 32-byte hex and oversized input throws.

- [ ] **Step 8: Commit checkpoint if user explicitly permits commits**

```bash
git add packages/shared/src/index.ts apps/web/src/hooks/useSession.ts apps/api/src/modules/auth.ts apps/api/src/middleware/auth.ts apps/api/src/modules/blockchain.ts apps/api/src/modules/chain/client.ts apps/api/src/auth.test.ts apps/api/src/chain-client.test.ts
git commit -m "fix(security): harden sessions and blockchain mode gates"
```

Do not commit without explicit user permission.

---

## Task 2: Testnet blockchain as primary demo mode

**Files:**
- Modify: `apps/contracts/deploy/deploy.ts`
- Create: `apps/contracts/test/CommitmentRegistry.test.ts`
- Create: `apps/contracts/test/MerkleRootRegistry.test.ts`
- Modify: `scripts/release-preflight.mjs`
- Create: `docs/demo-script-blockchain-mfa.md`

- [ ] **Step 1: Add registry contract tests**

Create `apps/contracts/test/CommitmentRegistry.test.ts`:

```ts
import { expect } from "chai";
import { ethers } from "hardhat";

describe("CommitmentRegistry", () => {
  it("registers, verifies, and revokes a commitment", async () => {
    const Factory = await ethers.getContractFactory("CommitmentRegistry");
    const registry = await Factory.deploy();
    await registry.waitForDeployment();

    const commitment = "0x" + "11".repeat(32);
    await registry.register(commitment, "uid-hash");
    expect(await registry.verify(commitment)).to.equal(true);

    await registry.revoke(commitment);
    expect(await registry.verify(commitment)).to.equal(false);
  });
});
```

Create `apps/contracts/test/MerkleRootRegistry.test.ts`:

```ts
import { expect } from "chai";
import { ethers } from "hardhat";

describe("MerkleRootRegistry", () => {
  it("sets and revokes an active root", async () => {
    const Factory = await ethers.getContractFactory("MerkleRootRegistry");
    const registry = await Factory.deploy();
    await registry.waitForDeployment();

    const root = "0x" + "22".repeat(32);
    await registry.setRoot(root);
    const entry = await registry.getRoot(root);
    expect(entry.active).to.equal(true);

    await registry.revokeRoot(root);
    const revoked = await registry.getRoot(root);
    expect(revoked.active).to.equal(false);
  });
});
```

Run: `npm run test:contracts`
Expected: all contract tests pass.

- [ ] **Step 2: Persist deployment record for API consumption**

In `apps/contracts/deploy/deploy.ts`, keep JSON output. Add an `.env` snippet file next to deployment:

```ts
const envPath = path.join(deploymentsDir, `${hre.network.name}.api.env`);
fs.writeFileSync(
  envPath,
  [
    `CHAIN_ID=${chainId}`,
    `AUDIT_CONTRACT_ADDRESS=${auditAddr}`,
    `COMMITMENT_REGISTRY_ADDRESS=${commitmentAddr}`,
    `MERKLE_ROOT_REGISTRY_ADDRESS=${merkleAddr}`,
    "BLOCKCHAIN_MODE=strict",
    "ZKPASS_PROOF_MODE=real",
    "",
  ].join("\n")
);
console.log(`API env snippet: ${envPath}`);
```

Run: `npm run deploy:zksync -w apps/contracts` with real `apps/contracts/.env`.
Expected: deployment JSON + `.api.env` produced. If testnet unavailable, run local deploy and keep command output for report.

- [ ] **Step 3: Tighten release preflight**

In `scripts/release-preflight.mjs`, also require zkAuth assets after Task 4:

```js
const zkauthWasmPath = path.join(root, "apps/web/public/zkp/zkauth.wasm");
const zkauthZkeyPath = path.join(root, "apps/web/public/zkp/zkauth_final.zkey");
```

Add checks only when `ZKAUTH_PROOF_MODE=real` or after that config exists.

Run: `npm run release:preflight`
Expected before env setup: fail with clear missing env/assets. After env setup: pass.

- [ ] **Step 4: Write demo script skeleton**

Create `docs/demo-script-blockchain-mfa.md` with sections:

```md
# Blockchain MFA Demo Script

## Preflight
- `npm run lint`
- `npm run test`
- `npm run test:contracts`
- `npm run build`
- `npm run release:preflight`

## Demo path
1. Register user.
2. Enroll TOTP and scan with Google Authenticator.
3. Login with password + TOTP.
4. Enroll ZKPass and show CommitmentRegistry tx.
5. Login with ZKPass proof.
6. Enroll zkAuth and show MerkleRootRegistry tx.
7. Login with zkAuth proof.
8. Open audit dashboard and show anchored event.

## Fallback
Use `BLOCKCHAIN_MODE=simulated` only if testnet RPC fails during defense; show saved explorer tx hashes.
```

---

## Task 3: ZKPass real Groth16 end-to-end

**Files:**
- Modify: `apps/web/src/zkp/index.ts`
- Modify: `apps/api/src/zkp/passwordless.ts`
- Modify: `apps/api/src/modules/factor.ts`
- Modify: `apps/api/src/modules/auth.ts`
- Modify: `apps/api/src/modules/zkpass.ts`
- Modify: `scripts/sync-zkp-web-assets.mjs`
- Test: `apps/api/src/passwordless-production.test.ts`
- Test: `apps/api/src/passwordless-public-inputs-production.test.ts`

- [ ] **Step 1: Verify current circuit public signal order**

Run: `npm run setup -w zkp && npm run test -w zkp`
Expected output includes `publicSignals bind commitment + authHash + uid + nonce`.

- [ ] **Step 2: Make web commitment use same circuit output as login proof**

In `apps/web/src/zkp/index.ts`, keep real path:

```ts
export async function computeCommitment(privateKey: string, uid: string): Promise<string> {
  if (useRealProofs()) {
    const result = await fullProveZKPass(uid, "0", privateKey);
    const commitment = result.publicSignals?.[0];
    if (typeof commitment !== "string" || !/^[0-9]+$/.test(commitment)) {
      throw new Error("ZKPass commitment generation failed");
    }
    return commitment;
  }
  return "0x" + (await sha256Hex(privateKey + ":" + uid));
}
```

Run: `npm run lint -w apps/web`
Expected: exit 0.

- [ ] **Step 3: Server verifies decimal commitment and nonce**

In `apps/api/src/zkp/passwordless.ts`, real mode already checks:

```ts
if (publicSignals[0] !== expectedCommitment) return false;
if (publicSignals[2] !== normalizeUidToField(uid)) return false;
if (publicSignals[3] !== nonce) return false;
```

Add explicit decimal commitment acceptance test in `apps/api/src/passwordless-public-inputs-production.test.ts`:

```ts
expect(/^[0-9]+$/.test(publicSignals[0])).toBe(true);
expect(publicSignals[2]).toBe(normalizeUidToField(input.uid));
expect(publicSignals[3]).toBe(input.nonce);
```

Run: `npm run test -w apps/api -- src/passwordless-public-inputs-production.test.ts`
Expected: exit 0.

- [ ] **Step 4: Strict mode rejects stub enrollment/login**

Add/keep tests in `apps/api/src/factor.test.ts` and `apps/api/src/zk-routes.test.ts`:

```ts
expect(res.status).toBe(503);
expect(res.body.error).toContain("proof mode");
```

Run: `npm run test -w apps/api -- src/factor.test.ts src/zk-routes.test.ts`
Expected: exit 0.

- [ ] **Step 5: Sync browser proving assets**

Ensure `scripts/sync-zkp-web-assets.mjs` copies:

```js
{
  from: path.join(root, "zkp/build/passwordless_js/passwordless.wasm"),
  to: path.join(root, "apps/web/public/zkp/passwordless.wasm"),
},
{
  from: path.join(root, "zkp/build/passwordless_final.zkey"),
  to: path.join(root, "apps/web/public/zkp/passwordless_final.zkey"),
},
```

Run: `npm run build -w apps/web`
Expected: copied assets and build exit 0.

---

## Task 4: zkAuth real Groth16 main login proof

**Files:**
- Create: `zkp/circuits/zkauth.circom`
- Create: `zkp/scripts/setup-zkauth.mjs`
- Create: `zkp/scripts/test-zkauth-circuit.mjs`
- Modify: `zkp/package.json`
- Modify: `scripts/sync-zkp-web-assets.mjs`
- Modify: `apps/web/src/zkp/zkauth.ts`
- Create: `apps/api/src/zkp/zkauth-proof.ts`
- Modify: `apps/api/src/modules/zkauth.ts`
- Modify: `apps/api/src/modules/auth.ts`
- Modify: `apps/api/src/modules/factor.ts`
- Test: `apps/api/src/zkauth.test.ts`

### zkAuth proof model

Use Poseidon Merkle tree for the ZK proof path. Public inputs: `root`, `timestep`, `nullifier`. Private inputs: `code`, `pathElements[8]`, `pathIndices[8]`. The circuit proves `root = MerkleRoot(Poseidon(code, timestep), path)` and `nullifier = Poseidon(code, timestep, root)`. It does not compute HMAC-SHA1 TOTP inside circuit; Google Authenticator compatibility comes from the browser building leaves from real TOTP codes during enrollment.

- [ ] **Step 1: Add zkauth circuit**

Create `zkp/circuits/zkauth.circom`:

```circom
// SPDX-License-Identifier: MIT
pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";
include "../node_modules/circomlib/circuits/mux1.circom";


template ZkAuth(depth) {
    signal input root;
    signal input timestep;
    signal input code;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output nullifier;

    component leafHash = Poseidon(2);
    leafHash.inputs[0] <== code;
    leafHash.inputs[1] <== timestep;

    signal hashes[depth + 1];
    hashes[0] <== leafHash.out;

    component selectors[depth];
    component nodeHashes[depth];

    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        selectors[i] = MultiMux1(2);
        selectors[i].c[0] <== pathIndices[i];
        selectors[i].inp[0][0] <== hashes[i];
        selectors[i].inp[0][1] <== pathElements[i];
        selectors[i].inp[1][0] <== pathElements[i];
        selectors[i].inp[1][1] <== hashes[i];

        nodeHashes[i] = Poseidon(2);
        nodeHashes[i].inputs[0] <== selectors[i].out[0];
        nodeHashes[i].inputs[1] <== selectors[i].out[1];
        hashes[i + 1] <== nodeHashes[i].out;
    }

    hashes[depth] === root;

    component nullifierHash = Poseidon(3);
    nullifierHash.inputs[0] <== code;
    nullifierHash.inputs[1] <== timestep;
    nullifierHash.inputs[2] <== root;
    nullifier <== nullifierHash.out;
}

component main { public [root, timestep] } = ZkAuth(8);
```

Run: `npm run setup:zkauth -w zkp` after Step 2 exists.
Expected: compile/setup succeeds.

- [ ] **Step 2: Add zkAuth setup script**

Create `zkp/scripts/setup-zkauth.mjs` by copying `zkp/scripts/setup.mjs` and changing constants:

```js
const CIRCUIT_NAME = "zkauth";
const CIRCUIT = path.join(REPO, "zkp/circuits/zkauth.circom");
const R1CS = path.join(BUILD, `${CIRCUIT_NAME}.r1cs`);
const ZKEY_INIT = path.join(BUILD, `${CIRCUIT_NAME}_0000.zkey`);
const ZKEY_FINAL = path.join(BUILD, `${CIRCUIT_NAME}_final.zkey`);
const VKEY_BUILD = path.join(BUILD, `${CIRCUIT_NAME}_verification_key.json`);
const VKEY_COMMIT = path.join(REPO, "zkp/zkauth_verification_key.json");
```

Update output paths and messages to `zkauth`.

Update `zkp/package.json`:

```json
"scripts": {
  "setup": "node scripts/setup.mjs",
  "setup:zkauth": "node scripts/setup-zkauth.mjs",
  "test": "node scripts/test-circuit.mjs",
  "test:zkauth": "node scripts/test-zkauth-circuit.mjs"
}
```

Run: `npm run setup:zkauth -w zkp`
Expected: `zkp/build/zkauth_js/zkauth.wasm`, `zkp/build/zkauth_final.zkey`, `zkp/zkauth_verification_key.json` exist.

- [ ] **Step 3: Add zkAuth circuit smoke test**

Create `zkp/scripts/test-zkauth-circuit.mjs`. Use `circomlibjs` if added; otherwise use witness-generated known values from a helper. Recommended dependency: add `circomlibjs` because Poseidon JS implementation is not trivial.

Install only if missing:

```bash
npm install circomlibjs --workspace zkp
npm install circomlibjs --workspace apps/web
```

Smoke test outline:

```js
const { buildPoseidon } = require("circomlibjs");
const snarkjs = require("snarkjs");

const poseidon = await buildPoseidon();
const F = poseidon.F;
const p = (xs) => F.toString(poseidon(xs.map(BigInt)));

const depth = 8;
const code = "123456";
const timestep = "60000000";
let leaf = p([code, timestep]);
const pathElements = Array.from({ length: depth }, (_, i) => BigInt(i + 1).toString());
const pathIndices = Array.from({ length: depth }, () => 0);
let root = leaf;
for (const sibling of pathElements) root = p([root, sibling]);

const input = { root, timestep, code, pathElements, pathIndices };
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
const valid = await snarkjs.groth16.verify(vkey, publicSignals, proof);
if (!valid) throw new Error("zkAuth proof failed");
```

Run: `npm run test:zkauth -w zkp`
Expected: positive verify true, tampered root false.

- [ ] **Step 4: Make browser zkAuth tree not store/upload secret**

In `apps/web/src/zkp/zkauth.ts`, change stored type:

```ts
interface StoredZkAuthTree {
  root: string;
  depth: number;
  leaves: string[];
  layers: string[][];
  baseStep: number;
}
```

Return `totpSecret` only for QR/enroll request until server secret is removed in Step 6. Do not include `secret` in `treeJson`:

```ts
const treeForStorage = {
  root: tree.root,
  depth: tree.depth,
  leaves: tree.leaves,
  layers: tree.layers,
  baseStep,
};
```

Run: `npm run lint -w apps/web`
Expected: exit 0.

- [ ] **Step 5: Switch browser zkAuth tree hash to Poseidon for proof path**

After adding `circomlibjs`, add lazy Poseidon helper in `apps/web/src/zkp/zkauth.ts`:

```ts
let poseidonPromise: Promise<any> | null = null;
async function poseidonHash(values: Array<string | number | bigint>): Promise<string> {
  if (!poseidonPromise) {
    poseidonPromise = import("circomlibjs").then((m: any) => m.buildPoseidon());
  }
  const poseidon = await poseidonPromise;
  return poseidon.F.toString(poseidon(values.map((v) => BigInt(v))));
}
```

For zkAuth Groth16 mode, build leaves as:

```ts
leaves.push(await poseidonHash([code, timestep]));
```

Build parent nodes as ordered or positional consistently with circuit. Use positional for circuit simplicity:

```ts
async function merkleNodeHash(left: string, right: string): Promise<string> {
  return poseidonHash([left, right]);
}
```

Regenerate proof using `pathIndices` where `0` means current hash is left and sibling right.

Run: `npm run build -w apps/web`
Expected: exit 0.

- [ ] **Step 6: Remove server-side plaintext zkAuth secret dependency**

In `apps/api/src/modules/factor.ts`, change `zkauthEnrollSchema`:

```ts
const zkauthEnrollSchema = z.object({
  merkleRoot: z.string(),
  treeStorageUri: z.string(),
  treeJson: z.string().min(10).optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  otpauthUri: z.string(),
  chainId: z.number(),
});
```

Remove encrypt/store of `totpSecret` for zkAuth. Store only `merkleRoot`, `treeStorageUri`, `circuitVersion`, `verifierContract`, and sanitized `treeJson` if needed. Confirm route should no longer decrypt secret; for demo activation, require a valid proof or keep confirmation as “user entered 6 digits after QR scan” only until login proof validates. Prefer no separate confirm for zkAuth; if UI needs confirm, mark pending until first successful zkAuth proof.

Update shared `ZkAuthEnrollRequest` to remove `totpSecret`.

Run: `npm run test -w apps/api -- src/factor.test.ts src/zkauth.test.ts`
Expected: tests updated to no longer expect server secret.

- [ ] **Step 7: Add API zkAuth Groth16 verifier**

Create `apps/api/src/zkp/zkauth-proof.ts`:

```ts
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const snarkjs = require("snarkjs");
const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface ZkAuthGroth16Proof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

let vKey: any = null;
function getZkAuthVerificationKey() {
  if (vKey) return vKey;
  const paths = [
    path.join(process.cwd(), "zkp/build/zkauth_verification_key.json"),
    path.join(process.cwd(), "zkp/zkauth_verification_key.json"),
    path.join(__dirname, "../../../zkp/zkauth_verification_key.json"),
  ];
  for (const p of paths) {
    if (fs.existsSync(p)) {
      vKey = JSON.parse(fs.readFileSync(p, "utf8"));
      return vKey;
    }
  }
  return null;
}

export async function verifyZkAuthGroth16Proof(args: {
  proof: ZkAuthGroth16Proof;
  root: string;
  timestep: string;
}) {
  const key = getZkAuthVerificationKey();
  if (!key) return false;
  const publicSignals = args.proof.pub_signals;
  if (publicSignals[0] !== args.root) return false;
  if (publicSignals[1] !== args.timestep) return false;
  return snarkjs.groth16.verify(key, publicSignals, {
    pi_a: args.proof.pi_a,
    pi_b: args.proof.pi_b,
    pi_c: args.proof.pi_c,
  });
}
```

Run: `npm run lint -w apps/api`
Expected: exit 0.

- [ ] **Step 8: Wire zkAuth challenge/verify to proof flow**

In `apps/api/src/modules/zkauth.ts`, replace `token + merkleProof` schema with `proof` and selected `timestep`:

```ts
const verifyProofSchema = z.object({
  challengeId: z.string().uuid(),
  factorId: z.string().uuid(),
  timestep: z.string(),
  proof: z.object({
    pi_a: z.tuple([z.string(), z.string()]),
    pi_b: z.tuple([
      z.tuple([z.string(), z.string()]),
      z.tuple([z.string(), z.string()]),
    ]),
    pi_c: z.tuple([z.string(), z.string()]),
    pub_signals: z.array(z.string()),
  }),
});
```

Verify timestep within challenge window:

```ts
const allowed = [timestep, timestep - 1, timestep + 1].map(String);
if (!allowed.includes(reqTimestep)) {
  throw new AppError("FACTOR_006", 401, "Invalid zkAuth timestep");
}
```

Call `verifyZkAuthGroth16Proof({ proof, root: merkleRoot, timestep: reqTimestep })`.

Run: `npm run test -w apps/api -- src/zkauth.test.ts src/zk-routes.test.ts`
Expected: valid proof mock passes, wrong owner/root revoked fails.

- [ ] **Step 9: Wire LoginPage to zkAuth proof generation**

In `apps/web/src/pages/LoginPage.tsx`, for `zk_totp` call `/v1/zkauth/challenge`, then generate proof from local tree and code. Do not call protected `factorApi.zkauthTree` during MFA. If local tree missing, show recovery/re-enroll message.

Pseudo-code to replace current restore path:

```ts
const challenge = await fetch("/v1/zkauth/challenge", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ challengeId, factorId: selectedFactor }),
}).then((r) => r.json());

const treeJson = getStoredZkAuthTree();
if (!treeJson) {
  toast(t("login.zkauthMissingTree"), "error");
  setMfaLoading(false);
  return;
}
const { proof, timestep } = await generateZkAuthProofFromTree(treeJson, mfaToken, challenge);
const verifyRes = await fetch("/v1/zkauth/verify", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ challengeId, factorId: selectedFactor, timestep, proof }),
});
if (!verifyRes.ok) throw await verifyRes.json();
```

Then call existing `/auth/challenge/verify` with `token = "zkauth"` only if API still centralizes final challenge issue there. Better: keep one final endpoint in `auth.ts` and move Groth16 verification there to avoid double-verify drift.

Run: `npm run build -w apps/web`
Expected: exit 0.

---

## Task 5: Web demo polish and mode visibility

**Files:**
- Modify: `apps/web/src/pages/SecurityPage.tsx`
- Modify: `apps/web/src/pages/LoginPage.tsx`
- Modify: `apps/web/src/pages/EnrollZkpassPage.tsx`
- Modify: `apps/web/src/pages/EnrollZkauthPage.tsx`
- Modify: `apps/web/src/hooks/useI18n.ts` or locale files used in project

- [ ] Add visible badges for `testnet`, `simulated`, `real proof`, `stub disabled`.
- [ ] ZKPass enroll page must say passphrase never leaves browser.
- [ ] zkAuth enroll page must say TOTP secret never uploads to API after Task 4.
- [ ] Login missing local zkAuth tree must show recovery/re-enroll guidance, not generic failure.
- [ ] Run: `npm run build -w apps/web`.
- [ ] Expected: exit 0.

---

## Task 6: Final verification and report evidence

**Files:**
- Modify: `docs/de-cuong-blockchain-mfa.md`
- Modify: `docs/demo-script-blockchain-mfa.md`
- Create: `docs/test-results-YYYY-MM-DD.md`

- [ ] Run full checks:

```bash
npm run lint
npm run test
npm run test:contracts
npm run build
npm run release:preflight
```

Expected: lint/test/contracts/build pass. `release:preflight` passes only with strict/testnet env configured; otherwise record exact failures as setup requirements.

- [ ] Create `docs/test-results-YYYY-MM-DD.md` with command, date, exit code, summary.
- [ ] Update `docs/de-cuong-blockchain-mfa.md` with final limitations:
  - prototype, not production-ready;
  - testnet dependency;
  - browser proving cost;
  - social recovery out of scope unless stretch done;
  - on-chain proof verification only if actually implemented.

---

## Stretch goals after main demo passes

1. Basic dependency audit triage:
   - Run `npm audit --audit-level=moderate`.
   - Group vulnerabilities by runtime/dev/toolchain.
   - Upgrade only low-risk packages.
   - Do not run `npm audit fix --force` without separate approval.
2. Simple zkAuth social recovery:
   - Only document/design or implement a tiny threshold contract if all main checks pass.
   - No ERC4337/paymaster.

---

## Self-review checklist

- Spec coverage: core auth, factor management, blockchain testnet, ZKPass real, zkAuth real, security checklist, docs all mapped to tasks.
- No production claim: plan keeps production deploy/mobile/ERC4337/full monitoring out of scope.
- Critical blockers first: token storage, session revoke, type drift, chain gating, secret leak precede ZKP work.
- Risk accepted: zkAuth circuit proves membership in a tree derived from TOTP codes; it does not implement HMAC-SHA1 inside circuit. Report must state this boundary clearly.
