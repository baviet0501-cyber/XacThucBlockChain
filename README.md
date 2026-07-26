# Blockchain MFA

Prototype MFA that lets an account use independent ZKPass and zkAuth factors with a MetaMask-bound on-chain registry. It supports password-only accounts; a wallet and a ZK factor are optional security choices, not registration prerequisites.

## Authentication model

1. Register with email, display name, and password only. Registration neither connects MetaMask nor creates a factor.
2. A password login for an account with no active ZK factor returns an application session with `factorsUsed: 1` and `factorsRequired: 1`.
3. If one or more ZK factors are active, password verification returns the active-factor list and a short-lived challenge. The user chooses exactly one protocol, signs a login-scoped SIWE challenge with the bound MetaMask wallet, decrypts that factor's ciphertext with `eth_decrypt`, and completes that one ZK proof. The protocols are not ordered or chained.

## Wallet-bound independent factors

MetaMask signs single-use SIWE proofs scoped to `enroll`, `revoke`, `rotate`, or a pending password-login MFA challenge.

- The first ZKPass or zkAuth enrollment creates the account's MetaMask binding.
- A later enrollment or either factor's revocation must prove control of that same address; another address is rejected.
- A factor is selectable only with an active binding owned by that account on the configured chain; legacy TOTP and unbound ZK rows are retired.
- ZKPass owns a wallet-scoped commitment in `CommitmentRegistry`; zkAuth owns a wallet-scoped Merkle root in `MerkleRootRegistry`.
- Each factor has its own lifecycle. Revoking ZKPass does not revoke zkAuth, and revoking zkAuth does not revoke ZKPass.

ZKPass enrollment has no UID or passphrase input. The API creates an opaque UUID and the browser creates a random BN254 secret, proves the resulting commitment, and encrypts the UID/secret payload for the bound MetaMask account. zkAuth encrypts its validated tree, TOTP secret, and epoch metadata the same way. The API stores one opaque `x25519-xsalsa20-poly1305` ciphertext per factor and cannot decrypt it; plaintext exists only in browser memory while enrolling, signing in, or rotating an epoch.

The encryption boundary is MetaMask-specific and uses the deprecated `eth_getEncryptionPublicKey` and `eth_decrypt` RPC methods. Unsupported wallets fail closed; the application never falls back to a passphrase or plaintext browser storage.

See [`docs/zkauth-architecture.md`](docs/zkauth-architecture.md) for the detailed zkAuth data flow. Each Merkle tree still covers 256 codes (~128 minutes), but wallet-encrypted epoch rotation now lets the same Authenticator continue without rescanning its QR. Rotation can run proactively from Security or during login after expiry; the previous root receives a short grace period and is then revoked by the bound wallet.

## Strict blockchain enrollment

In strict mode, the browser uses this factor-specific workflow:

1. An authenticated user requests `GET /v1/factors/enrollment/metadata`, which returns public enrollment metadata: the chain ID and the relevant public registry address.
2. The browser obtains its MetaMask enrollment proof, then submits one MetaMask transaction for the factor being enrolled: `CommitmentRegistry.register` for ZKPass or `MerkleRootRegistry.setRoot` for zkAuth.
3. The browser waits for that transaction receipt and sends the transaction hash with the factor enrollment request. The API confirms the receipt, sender, target registry, exact registry calldata, and registered state before activating the factor (zkAuth then requires its factor-specific confirmation proof).

The enrollment UI uses authenticated public enrollment metadata and the relevant registry receipt. It does not use the operational blockchain-status endpoint as an enrollment authority.

## Password reset and removed wallet recovery

Lost-wallet recovery and wallet rebind are removed. `POST /v1/auth/recovery/start` and `POST /v1/auth/recovery/rebind` return `404`; an account cannot replace its bound wallet through this application flow.

Use the password reset endpoints instead:

| Endpoint | Purpose |
| --- | --- |
| `POST /v1/auth/password-reset/request` | Accepts an email without revealing whether the account exists and creates a one-time reset OTP for an existing account. |
| `POST /v1/auth/password-reset/confirm` | Consumes a valid OTP, changes the password, and revokes active sessions. It does not enroll, remove, or bypass ZK factors. |

The request response is always `{ status: "accepted" }`, and the UI never displays the OTP. For a known account, the API terminal logs a development OTP with a masked email only when the API runs through `npm run dev`; `npm start`, an unset or non-development npm lifecycle, an unknown account, and production do not log it. A future Supabase or email provider integration owns OTP delivery and its provider-side delivery/storage boundary.

## Workspace

- `apps/api`: Express API, Prisma, authentication, password reset, factor, wallet-proof, and ZK verification modules.
- `apps/web`: Vite/React UI for password login, the one-factor picker, independent ZKPass/zkAuth enrollment, factor management, and forgot-password reset.
- `apps/contracts`: Hardhat contracts for the wallet-scoped commitment/root registries and audit trail.
- `packages/shared`: shared request, response, schema, and error contracts.
- `zkp`: circuit artifacts and local ZK tooling.

## Development

Requirements: Node.js 20+, PostgreSQL 14+, and a MetaMask version that supports the encryption RPCs for enrolling, revoking, and using a ZK factor. Strict blockchain checks additionally require a funded wallet on the configured network.

```bash
npm install
cp apps/api/.env.example apps/api/.env
npm run db:generate
npm run db:migrate
npm run dev
```

Do not commit `.env` files, private keys, wallet mnemonics, passwords, decrypted ZK secrets, OTPs, or plaintext zkAuth trees.

## Verification

```bash
npm run lint
npm run test
npm run build
```

For contract changes, also run `npm run test:contracts`. Production-grade ZKPass verification requires the real Groth16 circuit and verification key; the development stub is not a production proof system.
