# Demo script: Wallet-bound ZKPass + zkAuth

Primary environment: MetaMask desktop, zkSync Era Sepolia `chainId=300`, `BLOCKCHAIN_MODE=strict`, real Groth16 artifacts. A simulated rehearsal may be shown separately but is never testnet evidence.

## Pre-demo checklist

1. Use a dedicated testnet wallet with faucet funds. Never display or paste its private key during the demo.
2. Revoke legacy factors first. Apply all Prisma migrations.
3. Deploy the wallet-scoped contracts from current source:

   ```bash
   npm run deploy:zksync -w apps/contracts
   ```

4. Verify the generated deployment record matches the new ABI. Tracked pre-wallet addresses are incompatible and must not be reused.
5. Copy only public RPC/contract values from `apps/contracts/deployments/<network>.api.env`; keep `.env` files git-ignored.
6. Set strict chain 300 and real-proof configuration; run `npm run release:preflight`.
7. Open DevTools Network/Console and enable “Preserve log”. Prepare a redaction plan before screenshots.

## Enrollment walkthrough

1. Sign in with the account and open `/enroll/wallet-mfa`.
2. Connect MetaMask and switch to zkSync Era Sepolia. Explain that changing account/network aborts the operation.
3. Sign the SIWE bind challenge. Point out its one-time nonce, five-minute TTL, domain/URI, wallet and chain binding.
4. Browser generates a high-entropy ZK secret; there is no user-created ZKPass passphrase and no PBKDF2 derivation.
5. Browser creates the ZKPass commitment and the Google Authenticator QR/tree. Scan QR and enter the current TOTP.
6. Browser produces both enrollment proofs and encrypts bundle v1 through MetaMask using `x25519-xsalsa20-poly1305`.
7. Inspect Network: API receives ciphertext/public values/proofs, never ZK secret, TOTP generator secret, TOTP code, plaintext tree, proof witness or wallet private key.
8. Sign both MetaMask register transactions. Show explorer receipts and confirm the event owner is the connected wallet.
9. API reads receipts/state and activates both factors atomically only when commitment and root belong to that wallet.
10. Display eight recovery codes once, then store them outside the browser demo profile.

Evidence to capture: QR (secret redacted), ZKPass/zkAuth proving times, proof success screens, new contract addresses, register tx hashes/explorer links and `gasUsed`. Until captured, mark every item `PENDING MANUAL`.

## Ordered login walkthrough

Demonstrate both entry modes:

### Direct MetaMask login

1. Click wallet login, connect the bound account and sign the SIWE login challenge.
2. API returns ciphertext only after wallet ownership verification.
3. Approve MetaMask decrypt; browser creates ZKPass proof.
4. Only after ZKPass succeeds, enter current Google Authenticator code and create zkAuth proof.
5. Show that application session appears only after the second proof.

### Email/password-started login

1. Enter email/password.
2. Show that this does not bypass wallet MFA.
3. Complete the same MetaMask decrypt → ZKPass proof → TOTP/zkAuth proof order.

## Negative tests

- Reject wrong wallet, wrong chain, expired/replayed SIWE and account/network change mid-flow.
- Reject MetaMask decrypt denial without exposing plaintext.
- Reject wrong ZK secret/proof and verify zkAuth cannot be submitted first.
- Reject wrong/expired TOTP, wrong tree/timestep and reused proof.
- Unmount/navigate during proving and confirm the in-flight operation cannot update state or complete.
- Confirm there is no passphrase field, stub-proof switch, PBKDF2 output or plaintext zkAuth localStorage entry.

## Recovery/rebind walkthrough

1. Start recovery with email/password and one unused account recovery code.
2. Show that the returned token is scoped to wallet rebind/setup and cannot access the dashboard or normal authenticated APIs.
3. Bind a new wallet, revoke/reconcile the old commitment and root, then run the unified enrollment again.
4. Retry after a simulated timeout and show idempotency: no duplicate factor or chain registration.
5. Reuse the recovery code and show rejection.

State the limitation: loss of both wallet access and recovery material requires the configured emergency/operator recovery path; this prototype does not provide decentralized social recovery.

## Strict chain evidence

Show `/v1/blockchain/status` with `connected=true`, `chainId=300` and a fresh RPC block number. For register, revoke and audit anchor, record:

- contract address and deployed bytecode/version;
- tx hash and explorer URL;
- receipt status/block number/`gasUsed`;
- expected wallet owner and public commitment/root/hash;
- database state before and after reconcile.

Do not show old transaction hashes as proof of the wallet-scoped ABI.

## Performance and threat-model closing

- Record download size and wall time for both Groth16 proofs; browser WASM/zkey proving is CPU/RAM intensive.
- zkAuth tree has 256 × 30-second steps, about 2 hours 8 minutes, then requires re-enrollment.
- MetaMask encryption RPCs used by the prototype are legacy/deprecated and desktop-extension-specific.
- Wallet unlocks both ZKPass secret and zkAuth tree. If the client is compromised after decrypt, the six-digit TOTP space can be brute-forced; do not claim two fully independent factors under client compromise.

## Fallback wording

If RPC, faucet, MetaMask or explorer fails, explicitly say: “This is a simulated/local rehearsal, not wallet-scoped testnet evidence.” Do not fabricate addresses, hashes, gas or screenshots. Keep all affected rows `PENDING MANUAL` and resume strict testing later.
