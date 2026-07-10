# Release Rehearsal Runbook

## Mục tiêu

- chạy thử deployment như production nhỏ;
- chứng minh auth, factor blockchain, audit anchor hoạt động end-to-end;
- thu bằng chứng trước release thật.

## Tiền điều kiện

- `npm install`
- Postgres local hoặc staging sẵn sàng
- key chain testnet mới, không dùng lại key dev từng lộ
- contract deployer key nằm ở `apps/contracts/.env`
- API env nằm ở `apps/api/.env`

## 1. Preflight

- `npm run release:preflight`
- `npm run lint`
- `npm run test`
- `npm run test:contracts`
- `npm run build`

Kỳ vọng:

- `release:preflight` pass
- tất cả pass
- không có TypeScript error

## 2. Rotate và điền secret mới

`apps/api/.env`

- `APP_ENCRYPTION_KEY`
- `JWT_SECRET`
- `REFRESH_JWT_SECRET`
- `PRIVATE_KEY`
- `ZKPASS_PROOF_MODE=real`

`apps/contracts/.env`

- `WALLET_PRIVATE_KEY`

`apps/web/.env`

- `VITE_ZKPASS_REAL_PROOFS=true`

Web asset bắt buộc khi `VITE_ZKPASS_REAL_PROOFS=true`:

- `apps/web/public/zkp/passwordless.wasm`
- `apps/web/public/zkp/passwordless_final.zkey`

Quy tắc:

- không reuse key đã từng commit/local leak
- mỗi secret dài, ngẫu nhiên, khác nhau
- không bật real proof nếu web còn derive commitment bằng SHA-256 stub

## 3. Deploy contract rehearsal

Chạy tại root:

```powershell
npm run build:contracts
npm run deploy:zksync -w apps/contracts
```

Lấy output:

- `AUDIT_CONTRACT_ADDRESS`
- `COMMITMENT_REGISTRY_ADDRESS`
- `MERKLE_ROOT_REGISTRY_ADDRESS`

Đối chiếu file:

- `apps/contracts/deployments/<network>.json`

## 4. Cập nhật API strict mode

`apps/api/.env`

- `BLOCKCHAIN_MODE=strict`
- `RPC_URL`
- `PRIVATE_KEY`
- `AUDIT_CONTRACT_ADDRESS`
- `COMMITMENT_REGISTRY_ADDRESS`
- `MERKLE_ROOT_REGISTRY_ADDRESS`
- `CHAIN_ID`

Khởi động:

```powershell
npm run dev:api
npm run dev:web
```

Kỳ vọng:

- API start không lỗi config
- health/blockchain status báo chain configured

Lưu ý:

- `release:preflight` sẽ fail nếu web chưa serve proving asset hoặc còn derive commitment SHA-256 stub
- chỉ rehearsal khi commitment lúc enroll và commitment public signal từ proof cùng một mode

## 5. Manual QA full flow

### Auth core

1. register user mới
2. login password-only trước khi có MFA
3. bật TOTP
4. logout
5. login lại với password + TOTP
6. nhấn `F5`, xác nhận session còn

### TOTP

1. enroll TOTP
2. confirm TOTP
3. revoke TOTP
4. login bằng factor đã revoke phải fail

### ZKPass

1. enroll ZKPass bằng passphrase mới
2. logout
3. login bằng ZKPass
4. revoke ZKPass
5. login bằng ZKPass đã revoke phải fail

Lưu ý:

- rehearsal production chỉ hợp lệ khi ZKPass proof path và commitment path cùng mode
- nếu factor cũ còn là SHA-256 stub commitment, phải re-enroll factor trước khi bật proof thật
- `npm run release:preflight` sẽ fail sớm nếu API/Web proof mode lệch nhau hoặc env còn placeholder

### zkAuth

1. enroll zkAuth
2. confirm zkAuth
3. login bằng zkAuth
4. rotate root
5. revoke zkAuth
6. login bằng zkAuth đã revoke phải fail

### Audit

1. tạo ít nhất 1 login success
2. tạo ít nhất 1 login failure
3. tạo 1 enroll/revoke factor event
4. mở Audit page
5. xác nhận event có `anchored` hoặc reconcile được anchor sau đó

## 6. Reconcile check

```powershell
curl -X POST http://localhost:4000/v1/audit/reconcile
```

Kỳ vọng:

- route trả summary
- event pending giảm dần
- event failed có log rõ

## 7. Exit criteria

- strict mode start được
- contract address đúng
- TOTP end-to-end pass
- ZKPass end-to-end pass với mode production mục tiêu
- zkAuth end-to-end pass
- revoke on-chain chặn login
- audit event anchor được

## 9. Evidence â€” chạy ngày 2026-06-30

- `npm run release:preflight`: pass
- `npm run build:contracts`: pass
- `npm run test:contracts`: pass
- deploy rehearsal:
  - `AuthAuditTrail=0x15aEe1672727eBeF127aa65fA0A8CFae57FB50d1`
  - `CommitmentRegistry=0x3383F2c35388715A2bDeDdDf8aB808802bF4e958`
  - `MerkleRootRegistry=0x570547600A4469Fc54653F757212e8E502cF3849`
- strict API/Web start được với proof mode real
- smoke pass:
  - TOTP end-to-end
  - ZKPass real-proof end-to-end
  - zkAuth end-to-end
  - revoke xong login trở lại password-only
  - audit reconcile sạch, `failedCount=0`

Ghi chú:

- verify explorer bị skip do lỗi DNS `ENOTFOUND` khi gọi service verify, nhưng deploy record và contract address mới đã ghi vào [zkSyncTestnet.json](/E:/DOANTN/apps/contracts/deployments/zkSyncTestnet.json)

## 8. Nếu fail

- fail ở secret/config:
  - dừng release, sửa env
- fail ở ZKPass:
  - xác nhận factor commitment đang là stub hay production
  - không trộn factor cũ với proof mode mới
- fail ở audit:
  - chạy reconcile
  - nếu còn fail, kiểm tra RPC, private key, contract address
