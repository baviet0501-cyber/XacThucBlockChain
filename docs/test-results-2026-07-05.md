# Historical test evidence — retired wallet-bound MFA update

> **Historical and superseded on 2026-07-11.** This snapshot describes the retired credential-bundle, ordered-two-proof, and wallet-recovery/rebind design. It must not be used as a description of the current system or as current verification evidence. See `README.md` and `docs/blockchain-onchain-offchain.md` for the independent-factor and password-reset model.

Recorded and verified at the time: **2026-07-10**, clean commit **`b597ade`**. The commands, test counts, manual matrix, and security assertions below are retained only as historical project evidence.

## Evidence policy

- Automated tests prove code behavior under test doubles/local tooling; they do not prove a real MetaMask extension, faucet-funded wallet, zkSync receipt or explorer state.
- No transaction hash, contract address, gas value or screenshot is recorded unless produced after deployment of the wallet-scoped ABI.
- Existing deployment records and historical tx hashes predate the wallet-scoped contract ABI. They are **legacy/pre-wallet only** and must not be reused as evidence for this release.
- The automated matrix below was run from clean HEAD `b597ade`; manual wallet/testnet evidence remains a separate requirement.

## Historical automated verification snapshot

| Command | Status | Evidence |
| --- | --- | --- |
| `npm run lint` | PASS | Workspace TypeScript/lint verification completed successfully. |
| `npm run test` | PASS | API: **21 test files, 179/179 tests passed**. |
| `npm run test:browser` | PASS | Browser: **38/38 tests passed**. |
| `npm run test:contracts` | PASS | Contracts: **22/22 tests passed**. |
| `npm run zk:test:zkauth` | PASS | Real Groth16 prove/verify passed; tampered Merkle root and tampered nonce were both rejected. |
| `npm run build` | PASS | Shared package, API and production web build completed successfully. |
| `npm run release:preflight` | PASS | Real-proof artifacts and release configuration preflight completed successfully. |

These counts supersede earlier snapshots such as 108, 109, 123, 147 and the earlier 31-browser-test result.

## Historical security coverage expected

- SIWE: valid/invalid signature, wallet, domain, URI, chain 300, expiry, purpose and nonce replay.
- Wallet proof token: short TTL, one-time use and binding to user, address, purpose and request context.
- Bundle: version/scheme/size/schema validation; API stores/returns ciphertext only after valid wallet proof.
- Enrollment: ZKPass and zkAuth public values bind their separate nonces; factor/binding remain pending until both wallet-owned chain registrations reconcile.
- Ordered login: zkAuth cannot run before ZKPass; wrong secret/TOTP/tree/wallet/timestep and reused proof fail.
- Timestep rollover: enrollment allows the actual leaf inside the 256-step tree; login refreshes server timestep after ZKPass.
- Recovery: code one-time; recovery/setup tokens cannot access application APIs; rebind revoke/retry is idempotent.
- Browser: account/network change and component unmount abort in-flight work; no passphrase/PBKDF2/stub switch/zkAuth localStorage key.
- Contracts: wallet self-register/revoke, other wallet cannot revoke, owner emergency revoke, correct wallet in events and no raw email.
- Reconciliation: a timeout with successful on-chain state activates once; failed/missing state remains retryable without duplicate factor/registration.

## Historical MetaMask and browser matrix

All rows require a fresh run with MetaMask desktop and the wallet-scoped deployment.

| Scenario | Status | Evidence required |
| --- | --- | --- |
| Connect/switch MetaMask to chain 300 | PENDING MANUAL | Screenshot of network/account, sanitized console/network trace. |
| SIWE bind and direct wallet login | PENDING MANUAL | One-time nonce behavior; no reusable signature in logs. |
| Email/password-started ordered login | PENDING MANUAL | Both ZKPass then zkAuth required before application session. |
| QR scan in Google Authenticator | PENDING MANUAL | QR/Authenticator screenshot with TOTP secret redacted. |
| Browser creates random ZK secret and commitment | PENDING MANUAL | Sanitized timing; Network contains no plaintext secret. |
| MetaMask encrypts/decrypts bundle | PENDING MANUAL | Reject decrypt/wrong account; no plaintext/localStorage leak. |
| Correct ZKPass proof | PENDING MANUAL | Proof success screenshot and proving duration. |
| Wrong ZK secret | PENDING MANUAL | Rejected without session. |
| Correct zkAuth TOTP/proof | PENDING MANUAL | Proof success screenshot and proving duration. |
| Wrong/expired TOTP and wrong tree | PENDING MANUAL | Rejected without session. |
| Account/network change mid-flow | PENDING MANUAL | Flow aborted and proof/tx not accepted. |
| Recovery code + new-wallet rebind | PENDING MANUAL | Recovery token cannot enter app; code cannot be reused. |
| Lost-wallet/emergency recovery limitation | PENDING MANUAL | Document operator/service-wallet dependency and user experience. |

Network inspection must confirm that requests do not contain ZK secret, TOTP generator secret, six-digit TOTP code, plaintext tree, proof witness, wallet private key or recovery code after it is consumed. Ciphertext, public proof inputs, Groth16 proof and transaction hash are expected.

## Historical strict zkSync Era Sepolia matrix

Required network: zkSync Era Sepolia, `chainId=300`, `BLOCKCHAIN_MODE=strict`.

| Item | Status | Value/evidence |
| --- | --- | --- |
| New `CommitmentRegistry` address | PENDING MANUAL | Do not use tracked pre-wallet address. |
| New `MerkleRootRegistry` address | PENDING MANUAL | Do not use tracked pre-wallet address. |
| `AuthAuditTrail` address | PENDING MANUAL | Record deployment/version explicitly. |
| ZKPass register tx/hash/gas/explorer | PENDING MANUAL | Owner must equal the user MetaMask address. |
| zkAuth root set tx/hash/gas/explorer | PENDING MANUAL | Owner must equal the user MetaMask address. |
| Commitment/root revoke tx/hash/gas | PENDING MANUAL | Other wallet revoke must fail. |
| Audit anchor tx/hash/gas/explorer | PENDING MANUAL | Event contains hashes only, no raw email. |
| Timeout-after-mining reconciliation | PENDING MANUAL | Retry activates same factors without duplicate registration. |
| Failed/missing receipt retry | PENDING MANUAL | Remains pending/retryable; DB matches chain. |
| `/blockchain/status` | PENDING MANUAL | `connected=true`, `chainId=300`, fresh RPC block number. |

## Historical evidence (legacy/pre-wallet; not release evidence)

The 2026-07-05/earlier manual run exercised separate passphrase-based ZKPass, locally encrypted zkAuth tree and an older registry ABI. Its QR, passphrase negative case, old contract addresses, tx hashes and gas values remain useful as project history only. They do **not** demonstrate:

- random wallet-encrypted ZK secret;
- unified two-proof ordering;
- SIWE and scoped recovery;
- wallet-scoped chain ownership;
- the new receipt reconciliation behavior.

Therefore those values were intentionally removed from the active evidence tables rather than relabeled as current results.

## Performance and security limitations to measure

- The credential bundle encryption RPC is MetaMask-specific and deprecated/legacy.
- The 256-step zkAuth tree covers about 128 minutes; re-enrollment is required after expiry.
- Once wallet/browser compromise exposes the decrypted tree, a six-digit TOTP search is feasible; the two proofs are not fully independent under client compromise.
- The production web build at `b597ade` emitted `index-CF-5KOmR.js` at **559.42 kB** (**165.96 kB gzip**) and `zkauth-BVFo3-V6.js` at **1,909.08 kB** (**887.84 kB gzip**). Vite warned that chunks exceeded the 500 kB threshold.
- Groth16 WASM/zkey downloads and proving can consume substantial bandwidth, CPU and RAM. The chunk sizes above are automated build evidence; per-proof wall time and peak-memory observations still require the real demo machine.
- Gas estimates from old ABI are invalid for the new registry. Record fresh `gasUsed` from receipts.
