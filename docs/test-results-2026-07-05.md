# Test results — baseline 2026-07-05, updated 2026-07-10

Last updated: 2026-07-10 (Asia/Saigon)

Workspace: `E:\DOANTN`

## Summary

| Command | Exit code | Result | Evidence summary |
| --- | ---: | --- | --- |
| `npm run lint` | 0 | PASS | Shared build plus API/Web TypeScript checks passed. |
| `npm run test` | 0 | PASS | Vitest API suite: 15 files, 123 tests passed. |
| `npm run test:browser` | 0 | PASS | Playwright Chromium Poseidon/Vite regression: 1 test passed. |
| `npm run test:contracts` | 0 | PASS | Hardhat suite: 15 tests passed. |
| `npm run zk:test:zkauth` | 0 | PASS | Groth16 round trip passed; tampered root and nonce were rejected. |
| `npm run build` | 0 | PASS | Shared, API and Web production builds passed. |
| `npm run release:preflight` | 0 | PASS | API/Web real-proof modes matched and the verification key was present. |

## Automated verification details

### API and TypeScript

- Date: 2026-07-10.
- Vitest: 15 files passed, 123 tests passed.
- Added regression coverage that real chain operations remain disabled when
  `BLOCKCHAIN_MODE=simulated`, even if RPC, key and contract addresses exist.
- Added concurrent-request regressions: one MFA challenge can issue only one
  session, and the final allowed attempt is reserved atomically.
- Added factor reconciliation regressions: enrollment/revoke first compare
  current contract state, and a receipt timeout is accepted only when the
  expected on-chain state is already observable.
- Expired challenges are transitioned with a conditional write, and the
  ZKPass nonce endpoint rejects expiry before the browser spends time proving.
- The development stub-proof endpoint has explicit regression coverage showing
  HTTP 403 in real-proof mode.
- Blockchain health now probes live chain ID/block number, while contract
  deployment status checks bytecode with `eth_getCode` instead of inferring
  connectivity/deployment from configuration alone.
- Runtime simulated regression returned `blockchain: "simulated"`; after the
  rotated-wallet deployment, strict runtime returned `status: "ok"` and
  `blockchain: "connected"`.
- Workspace lint passed for `packages/shared`, `apps/api` and `apps/web`.

### Browser regression

- Playwright Chromium: 1/1 passed.
- The test imports `apps/web/src/zkp/zkauth.ts` through Vite and checks a known
  Poseidon Merkle-root vector. This reproduces the browser boundary that
  previously failed with `global is not defined`.
- The Playwright server starts Vite directly, so the test does not copy or
  modify ZKP artifacts.

### Contracts and circuits

- Hardhat: 15 passing.
  - `AuthAuditTrail`: 8.
  - `CommitmentRegistry`: 4.
  - `MerkleRootRegistry`: 3.
- zkAuth circuit:
  - positive Groth16 prove/verify passed;
  - tampered root rejected;
  - tampered nonce rejected;
  - four public signals bind nullifier, root, timestep and nonce.

### Production build

- Vite transformed 2,093 modules and completed the Web build in 4.68 seconds.
- Largest chunk: `zkauth-CEbje3X8.js`, 1,911.08 kB
  (888.49 kB gzip).
- The earlier `assert`/`events` browser-externalization warnings were removed
  by routing zkAuth to the browser-safe Poseidon entry.
- Remaining build warning: a chunk is larger than 500 kB.

## Manual browser evidence - 2026-07-10

### zkAuth real-proof flow

| Check | Result | Evidence |
| --- | --- | --- |
| QR usable in Google Authenticator | PASS | User scanned the generated QR and supplied a current code. |
| Merkle generation/browser stability | PASS | The 256-leaf tree completed in the observed sampling window; Edge did not crash. |
| Local tree encryption | PASS | `localStorage` contains a versioned PBKDF2-SHA256/AES-GCM envelope (`salt`, `iv`, `ciphertext`) and no legacy plaintext root. |
| Wrong local passphrase | PASS | Decrypt returned `null`; UI rejected the attempt before proof verification. |
| Wrong TOTP | PASS (local proof boundary) | Browser returned `null` in 305.2 ms and `apiDelta=0`; no Groth16 proof or verify request was produced. |
| Correct TOTP/login | PASS | DB challenge was consumed and audit recorded `factor.zk_totp.verify.success`. |
| Replay binding | PASS (automated + source review) | Circuit and API bind root, timestep, nonce and challenge marker; tampered nonce test failed verification. |
| Secret/tree leakage | PASS | Enrollment/login request schemas contain root/proof/challenge data only; browser negative check emitted no API request. |

Successful-login browser timings from Resource Timing:

- challenge request: 10.1 ms;
- proof window (challenge response to verify request): 497.5 ms;
- zkAuth verify API: 390.6 ms;
- final challenge verify/session issue: 670.2 ms;
- technical end-to-end: 1,563.9 ms;
- WASM load: 5.9 ms; zkey load: 5.2 ms.

DB challenge timing including human input was approximately 11.2 seconds.

### ZKPass real-proof login

| Check | Result | Evidence |
| --- | --- | --- |
| Real mode/stub disabled | PASS | Web and API use real mode; release preflight passed and proof payload was non-stub. |
| Correct passphrase/login | PASS | User confirmed successful login; DB challenge was verified/consumed and audit recorded `factor.zk_passwordless.verify.success`. |
| Passphrase excluded from Network | PASS | Captured request keys were `challengeId,uid` and `challengeId,factorId,proofData,token`; sensitive-field flags were false. |
| Wrong passphrase on a fresh challenge | PASS | A fresh browser-generated real proof reached verification and was rejected with HTTP 401 in 947 ms; the page remained on the login flow. |
| Fresh enrollment in this session | PENDING | The existing account already has an active real ZKPass factor; no revoke was performed. |

Sanitized Network evidence for the negative run:

- `/v1/zkpass/challenge`: request keys `uid,challengeId`, HTTP 200;
- `/v1/auth/challenge/verify`: request keys
  `challengeId,factorId,token,proofData`, HTTP 401;
- neither request contained a password/passphrase, private key, TOTP secret or
  zkAuth tree field/value.

The successful ZKPass challenge was created at
`2026-07-10T04:38:15.518Z` and consumed at
`2026-07-10T04:38:28.476Z` (about 13.0 seconds including user interaction).

## Safety fix discovered during manual testing

Before the fix, complete chain credentials made `chainClient.enabled=true` even
when `BLOCKCHAIN_MODE=simulated`, so factor enrollment/revoke could submit a
real testnet transaction. The client, health route and blockchain status route
now require explicit strict mode for real chain access. Regression tests pass.

No factor revoke or re-enrollment transaction was sent during the simulated
manual flow.

The clean wrong-passphrase event was stored with `anchorStatus=simulated`,
`txHash=null` and `chainId=null`. The exposed test wallet was subsequently
rotated before the funded strict-mode deployment below.

## Strict zkSync Sepolia evidence — chain ID 300

Deployment wallet: `0xaab70715D40403eb43842CCB813b805EFAc69496`.
No private key is recorded in this document.

### Contract deployment

| Contract | Address | Deploy tx | Gas used | Result |
| --- | --- | --- | ---: | --- |
| AuthAuditTrail | [`0x4350…2dFe`](https://sepolia.explorer.zksync.io/address/0x4350902ebA12DE31463914C9b86702DE52612dFe) | [`0xa37c…5b43`](https://sepolia.explorer.zksync.io/tx/0xa37c7d0505183db3e42a2270191dd14c449e6cc82c722890172e3e43523f5b43) | 135,146 | success, block 7,842,664 |
| CommitmentRegistry | [`0x0853…626c`](https://sepolia.explorer.zksync.io/address/0x08530699f798Fdb3B7f9edaaE6c8A5AfDFa2626c) | [`0x09ef…9741`](https://sepolia.explorer.zksync.io/tx/0x09ef72dd6e153fa05a6ad562a839212f00c426754cec78e733cd7a141bc39741) | 118,068 | success, block 7,842,667 |
| MerkleRootRegistry | [`0x5e6c…A056`](https://sepolia.explorer.zksync.io/address/0x5e6c0633325a7159759B8D73b62Ac920eEF6A056) | [`0x6cef…d82a`](https://sepolia.explorer.zksync.io/tx/0x6cef3d7a40f451bc82efcad357d1579ce21904153278def433d931809959d82a) | 118,036 | success, block 7,842,668 |

RPC bytecode checks returned non-empty code for all three addresses.
`GET /v1/blockchain/status` returned `connected=true`, `chainId=300`, a live
block number, `anchorMode=evm`, and `deployed=true` for every contract.

Explorer source-code verification was attempted best-effort but skipped by the
local zkSync compiler plugin with `No chunk id map found`. This does not change
the successful receipts or bytecode evidence; explorer source verification is
still pending.

### Register, revoke and audit transactions

| Action | Tx | Gas used | Fee (test ETH) | Postcondition |
| --- | --- | ---: | ---: | --- |
| Audit event anchor | [`0xe00e…6b8d`](https://sepolia.explorer.zksync.io/tx/0xe00eac947381232b744de442918519666b57996b0b7502f6f1556a2d10786b8d) | 149,678 | 0.00000374195 | DB `anchored`; contract `verifyEvent=true` |
| Commitment register | [`0xd16e…67ab`](https://sepolia.explorer.zksync.io/tx/0xd16e41dcb1b7b9d18f0e26d3cdca486535bc63005a42c84b46416baa608567ab) | 160,129 | 0.000004003225 | commitment active |
| Commitment revoke | [`0xc8ff…870c`](https://sepolia.explorer.zksync.io/tx/0xc8ff87d0e903c6020f36d214f9f2db845c523d68518552590c96c0e069fe870c) | 86,227 | 0.000002155675 | commitment inactive; DB factor revoked |
| zkAuth root set | [`0x0131…ebdf`](https://sepolia.explorer.zksync.io/tx/0x0131e3412366dc97feb8048e3fd8ea581b1f1e352d447ac81682688524cbebdf) | 143,117 | 0.000003577925 | root active on chain 300 |
| zkAuth root revoke | [`0x882a…8086`](https://sepolia.explorer.zksync.io/tx/0x882a7097ad13a3dc7d60e88a86a73975799892847d5aa1285bff7188cb1f8086) | 86,227 | 0.000002155675 | root inactive; DB factor revoked |

### Live reconciliation evidence

- Simulated “receipt timeout but mined” commitment register:
  [`0x7554…e598`](https://sepolia.explorer.zksync.io/tx/0x75544bb0444ba4dba2ff42d9b5241314309587652922c20be667e54e76fae598),
  gas 152,214. DB was deliberately left `chain_failed`; API retry observed the
  active commitment, changed DB to `active`, returned HTTP 201, and wallet nonce
  did not increase.
- Simulated mined revoke with stale DB:
  [`0x565c…27e7`](https://sepolia.explorer.zksync.io/tx/0x565cd96e5849dbe9e019adc515347a7e5d0c04fbdff1040fcc3b5667cc2427e7),
  gas 86,233. API retry observed the inactive commitment, changed DB to
  `revoked`, returned HTTP 200, and sent no duplicate transaction.
- Audit reconciliation retried one already-mined `failed` event and one new
  `queued` event. Summary: `retried=2`, `anchored=2`, `failed=0`; wallet nonce
  increased by exactly one. The new anchor is
  [`0x07cb…18a5`](https://sepolia.explorer.zksync.io/tx/0x07cbb70c8897dbbff21d1cb8cf0e2061d14c5d5162f1ef15cd1d853fb28d18a5),
  gas 133,829, block 7,842,699.

Remaining presentation evidence: capture explorer/browser screenshots without
secrets, recovery codes or passphrases.

## Known limitations

- zkAuth production chunk remains large at approximately 1.91 MB.
- Browser proving cost depends on CPU, cache state and artifact download time.
- The public deterministic ZKPass commitment permits offline passphrase
  guessing; production enrollment needs a high-entropy secret, a per-factor
  random salt and a memory-hard KDF, followed by re-enrollment of old factors.
- `npm install` reports existing dependency vulnerabilities; no automatic
  `npm audit fix` was applied because it could introduce unrelated breaking
  upgrades.
