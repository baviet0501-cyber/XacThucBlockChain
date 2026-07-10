# Manual QA Log — 2026-06-30

## Môi trường

- API local: `http://localhost:4000`
- Web local: `http://localhost:5173`
- DB: PostgreSQL local
- Blockchain mode: connected testnet config từ `apps/api/.env`

## Kết quả đã xác nhận bằng runtime thật

### Flow auth cơ bản

- `register` user mới: pass
- `login password-only` trước khi confirm TOTP: pass
- `confirm TOTP`: pass
- `login TOTP`: pass
- `refresh token`: pass
- `logout`: pass
- `GET /auth/me` sau logout trả `401 Token has been revoked`: pass

### Flow factor

- `enroll ZKPass`: pass
- `login ZKPass`: pass
- `revoke ZKPass`: pass
- `enroll zkAuth`: pass
- `confirm zkAuth`: pass
- `login zkAuth`: pass
- `revoke zkAuth`: pass
- `revoke TOTP`: pass
- `login password-only` sau revoke TOTP: pass

### Revoke chặn login

- Sau khi revoke ZKPass, gọi lại `/v1/zkpass/challenge` cho challenge mới trả `404 ZKPass factor not found`: pass

## Bug runtime đã gặp và đã fix

- `commitmentRegistry.register` fail với lỗi `nonce too low. allowed nonce range: 294 - 314, actual: 293`
- Root cause: local account trong [client.ts](/E:/DOANTN/apps/api/src/modules/chain/client.ts) chưa gắn `viem.nonceManager`, nên app dùng nonce cũ khi ví testnet đã có tx trước đó
- Fix: gắn `nonceManager` vào `privateKeyToAccount(...)`
- Regression test: [chain-client.test.ts](/E:/DOANTN/apps/api/src/chain-client.test.ts)

## Ghi chú

- Browser plugin localhost không ổn định trong session này, nên log manual QA lấy từ HTTP runtime thật thay vì click UI.

## Rehearsal strict + real proof sau cutover

### Môi trường

- deployer mới: `0x1308708f01066c1BEE82781298fEE777B51fa6db`
- contracts rehearsal mới:
  - `AuthAuditTrail`: `0x15aEe1672727eBeF127aa65fA0A8CFae57FB50d1`
  - `CommitmentRegistry`: `0x3383F2c35388715A2bDeDdDf8aB808802bF4e958`
  - `MerkleRootRegistry`: `0x570547600A4469Fc54653F757212e8E502cF3849`
- `BLOCKCHAIN_MODE=strict`
- `ZKPASS_PROOF_MODE=real`
- `VITE_ZKPASS_REAL_PROOFS=true`

### Kết quả smoke bằng runtime thật

- web serve `GET /zkp/passwordless.wasm`: `200`
- `release:preflight`: pass
- `build:contracts`: pass
- deploy rehearsal zkSync testnet: pass
- `register -> enroll ZKPass(real proof) -> login challenge -> verify -> revoke -> login password-only`: pass
- `register -> enroll TOTP -> confirm -> login TOTP -> revoke -> login password-only`: pass
- `register -> enroll zkAuth -> confirm -> login zkAuth -> revoke -> login password-only`: pass
- `GET /blockchain/status` với token admin rehearsal: `connected=true`, `anchorMode=evm`
- `POST /audit/reconcile`: pass
- `GET /audit/stats` sau smoke cuối:
  - `anchoredCount=109`
  - `failedCount=0`
  - `queuedCount=0`
  - `retryDueCount=0`

### Bug rehearsal mới đã fix

- audit event có thể `waitForTx -> failed` nhưng `verifyEvent(eventHash)` trên chain đã `true`
- root cause: worker chỉ nhìn receipt status, chưa đọc lại contract state sau failed receipt
- fix:
  - retry `already anchored` vẫn coi là `anchored`
  - thêm fallback `auditTrail.verifyEvent(eventHash)` sau failed receipt
- regression test: [audit-anchor.test.ts](/E:/DOANTN/apps/api/src/audit-anchor.test.ts)
