# Demo script: Independent ZKPass and zkAuth factors

Primary strict environment: MetaMask desktop, the configured chain, `BLOCKCHAIN_MODE=strict`, and real Groth16 artifacts. A simulated rehearsal may be shown separately, but it is not testnet evidence.

## Pre-demo checklist

1. Use a dedicated funded testnet wallet and never display its private key.
2. Deploy the current registry contracts and copy only their public addresses and RPC configuration into git-ignored environment files.
3. Enable strict mode and real-proof configuration, then open DevTools Network/Console with a redaction plan for screenshots.
4. Create a fresh account with email, display name, and password. Do not connect MetaMask during registration.

## Password-only account walkthrough

1. Register the fresh account with email/password only.
2. Sign in before enrolling any factor.
3. Show that the API returns an authenticated application session with `factorsUsed: 1` and `factorsRequired: 1`; no wallet or ZK proof is required.

## Independent factor enrollment

Both factors are optional and can be enrolled separately from the authenticated Security page. The first enrollment creates the MetaMask binding; a later enrollment must use the same address.

### ZKPass

1. While authenticated, choose Enroll ZKPass. Confirm that there are no UID or passphrase fields.
2. The API creates an opaque UID; the browser creates a random secret, obtains a one-time MetaMask SIWE enrollment proof, derives the commitment, and encrypts the UID/secret payload for MetaMask.
3. In strict mode, sign the single `CommitmentRegistry.register` transaction. Wait for its successful receipt, then submit the transaction hash with the ZKPass enrollment request.
4. Show the active ZKPass factor and server-side ciphertext record. Capture the registry address, transaction hash, receipt status, `gasUsed`, and public commitment/UID hash; do not capture decrypted payloads.

### zkAuth

1. While authenticated, choose Enroll zkAuth using the same bound MetaMask address.
2. The browser requests authenticated public enrollment metadata, obtains a one-time MetaMask SIWE enrollment proof, creates the QR/TOTP tree, and encrypts the validated tree payload for MetaMask before sending ciphertext to the API.
3. In strict mode, sign the single `MerkleRootRegistry.setRoot` transaction. Wait for its receipt, submit its hash with enrollment, scan the QR code, and confirm the current six-digit authenticator code with the factor-specific proof.
4. Show that zkAuth becomes active without changing ZKPass. Capture the root transaction evidence with the TOTP secret redacted.

## Selected-factor login walkthrough

1. Enter email/password for an account with active factors.
2. Show the returned factor picker and choose ZKPass. Sign the login SIWE prompt, approve the MetaMask decrypt prompt, and complete only the ZKPass proof to reach the application session.
3. Sign out, repeat the password login, choose zkAuth, and complete only the zkAuth proof using the local tree and current authenticator code.
4. Explain that login uses exactly one selected protocol, ZKPass OR zkAuth. It never decrypts a shared bundle or chains both proofs.

## Independent revocation walkthrough

1. From the authenticated Security page, revoke one active factor with a fresh MetaMask SIWE proof for the bound address.
2. Show that only the selected factor is revoked; the other factor remains available.
3. In strict mode, capture the corresponding registry revoke event and receipt. The contract owner may perform the on-chain revoke, while the API still requires the user's bound-wallet proof to initiate the application action.

## Password reset and recovery-code walkthrough

1. Open Forgot password and request a reset for an account email. The response does not reveal whether the email exists.
2. Show that the response is always `{ status: "accepted" }` and the UI never displays the OTP. For a known account with the API running through `npm run dev`, show the masked-email development OTP in the API terminal; confirm that `npm start`, an unset or non-development npm lifecycle, an unknown account, and production do not log it. Explain that a Supabase/email provider must eventually own OTP delivery and its provider-side delivery/storage boundary.
3. Confirm the OTP and a new password. Show that active sessions are revoked while existing ZK factors and the wallet binding are unchanged.
4. For lost-wallet / locked-out MFA recovery, redeem one of the 8 single-use recovery codes minted at enrollment (or regenerated via `POST /v1/factors/recovery-codes/regenerate`) against the pending password-login MFA challenge via `POST /v1/auth/recovery/reset-factors`. Show that ZK factors, envelopes, wallet binding, and live sessions are torn down, **no session token is minted**, and the user returns to the password login screen to sign in and re-enroll.
5. Request `POST /v1/auth/recovery/start` and `POST /v1/auth/recovery/rebind` with legacy-shaped bodies and show both return `404`. Direct wallet rebind without factor teardown does not exist.

## Negative checks

- Reject a later enrollment or revoke proof from a wallet address other than the existing binding.
- Reject expired or replayed SIWE proofs, wrong chain, and account/network changes during enrollment.
- Reject a wrong wallet, malformed/decryption-mismatched ZKPass payload/proof, and a wrong or expired zkAuth TOTP/tree/proof.
- Confirm that decrypted ZKPass secret, zkAuth tree/TOTP secret, wallet private key, and witnesses never appear in API requests or logs; only ciphertext is stored.
- Confirm that one active factor does not require the other factor's proof at login or revocation.

## Evidence and closing

For every strict transaction, record the deployed contract address, transaction hash, explorer URL, receipt status/block number/`gasUsed`, and public registry value. Do not present a legacy deployment, transaction, recovery flow, or ordered two-factor run as evidence for this model.

Browser Groth16 WASM/zkey assets can consume substantial bandwidth, CPU, and RAM. Record proving time on the actual demo device. If RPC, faucet, MetaMask, or an explorer fails, state that the run is a simulated/local rehearsal and keep the missing strict evidence `PENDING MANUAL`.
