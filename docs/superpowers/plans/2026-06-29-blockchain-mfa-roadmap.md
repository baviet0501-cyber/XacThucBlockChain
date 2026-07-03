# Blockchain MFA Roadmap

## Mục tiêu

Chuyển dự án từ mô hình "DB quyết định, blockchain neo phụ" sang mô hình:

- secret và session vẫn giữ off-chain;
- trạng thái factor blockchain có kiểm chứng on-chain thật;
- production không dùng stub proof hoặc simulated fallback âm thầm;
- audit trail có thể đối soát với chain.

## Hiện trạng

### Đang off-chain

- `User`, `Credential`, `Factor`, `Session`, `MfaChallenge`, `RecoveryCode`, `AuthEvent`: [apps/api/prisma/schema.prisma](/E:/DOANTN/apps/api/prisma/schema.prisma)
- verify MFA chạy ở backend: [apps/api/src/modules/auth.ts](/E:/DOANTN/apps/api/src/modules/auth.ts)
- ZKPass có stub verify khi thiếu verification key: [apps/api/src/zkp/passwordless.ts](/E:/DOANTN/apps/api/src/zkp/passwordless.ts)
- zkAuth tree nằm ở browser `localStorage`: [apps/web/src/zkp/zkauth.ts](/E:/DOANTN/apps/web/src/zkp/zkauth.ts), [apps/web/src/pages/LoginPage.tsx](/E:/DOANTN/apps/web/src/pages/LoginPage.tsx)

### Đang on-chain nhưng chưa authoritative

- audit hash: [apps/contracts/contracts/AuthAuditTrail.sol](/E:/DOANTN/apps/contracts/contracts/AuthAuditTrail.sol)
- ZKPass commitment: [apps/contracts/contracts/CommitmentRegistry.sol](/E:/DOANTN/apps/contracts/contracts/CommitmentRegistry.sol)
- zkAuth root: [apps/contracts/contracts/MerkleRootRegistry.sol](/E:/DOANTN/apps/contracts/contracts/MerkleRootRegistry.sol)
- backend hiện ghi DB trước, gọi chain sau theo kiểu best-effort: [apps/api/src/modules/factor.ts](/E:/DOANTN/apps/api/src/modules/factor.ts), [apps/api/src/modules/auth.ts](/E:/DOANTN/apps/api/src/modules/auth.ts)

## Nguyên tắc thiết kế

1. Không đưa secret, refresh token, session, recovery code lên chain.
2. Chỉ đưa public commitment/state cần bất biến lên chain.
3. Backend vẫn giữ vai trò challenge, session, rate-limit, encryption và API gateway.
4. Production path không được phụ thuộc stub hoặc simulated fallback không kiểm soát.

## Phân loại dữ liệu đích

### Authoritative off-chain

- password hash
- TOTP / zkAuth secret đã mã hóa
- refresh token hash
- session
- MFA challenge
- recovery code hash
- IP / UA metadata

### Authoritative on-chain

- ZKPass commitment active/revoked
- zkAuth root active/revoked
- audit event hash
- verifier / version metadata cho factor blockchain

### Cache / index

- `Factor.status` cho factor blockchain
- `ContractState`
- `AuditAnchor`
- metadata đồng bộ chain

## Lộ trình thực hiện

### Phase 0. Guardrails cấu hình

Mục tiêu:

- phân biệt rõ `development` và `production`;
- chặn stub endpoint ngoài dev;
- chuẩn hóa blockchain mode thay vì fallback âm thầm.

Việc làm:

- thêm `BLOCKCHAIN_MODE=simulated|strict`
- strict mode yêu cầu cấu hình chain đầy đủ
- health/status phản ánh mode thật
- khóa `/v1/zkpass/stub-proof` ngoài development

Trạng thái:

- Bắt đầu trong vòng làm việc hiện tại.

### Phase 1. Transaction-aware factor lifecycle

Mục tiêu:

- không còn `best-effort; DB authoritative` cho enroll/revoke factor blockchain.

Việc làm:

- thêm trạng thái `pending_chain_confirm`, `pending_revoke`, `chain_failed`
- enroll gửi tx trước, chỉ `active` sau receipt success
- revoke chỉ `revoked` sau receipt success
- UI polling trạng thái factor

### Phase 2. Chain-state verification trong login

Mục tiêu:

- backend không cấp token cho factor đã bị revoke on-chain.

Việc làm:

- ZKPass verify phải check `CommitmentRegistry.verify`
- zkAuth verify phải check root còn active
- strict mode fail closed khi chain unavailable

### Phase 3. Bỏ stub khỏi production path

Mục tiêu:

- ZKPass production chỉ dùng proof thật.

Việc làm:

- nếu thiếu verification key thì từ chối verify / enroll production
- bỏ phụ thuộc `stubVerify` trong production path
- ràng buộc proof với commitment, nonce, uid và circuit version

Rủi ro đã xác nhận:

- factor ZKPass local/dev hiện lưu commitment kiểu SHA-256 stub;
- `passwordless.circom` trả public output kiểu Poseidon field;
- không thể bật proof thật từng phần, vì factor cũ và proof mới không cùng hệ commitment.

Điều kiện chốt phase:

- có cờ rollout rõ giữa `stub/dev` và `real/prod`
- factor cũ được migrate hoặc re-enroll
- manual QA xác nhận enroll + login + revoke trên proof thật

### Phase 4. Audit outbox và reconcile

Mục tiêu:

- audit anchoring có retry, batch, và đối soát.

Việc làm:

- outbox/job cho anchor audit
- retry + backoff
- reconcile DB với event trên chain
- telemetry cho tx pending/failed

### Phase 5. zkAuth lifecycle bền hơn

Mục tiêu:

- giảm lệ thuộc `localStorage` và re-enroll tay.

Việc làm:

- rolling root
- rotation trước khi root cũ hết hạn
- lưu tree client-side an toàn hơn
- cân nhắc proof mạnh hơn Merkle membership nếu dự án đi tiếp

## Ưu tiên sprint

### Sprint 1

- Phase 0 guardrails
- dựng transaction lifecycle model cho factor blockchain

### Sprint 2

- chain-state verification trong login
- khóa simulated/stub trong production

### Sprint 3

- audit outbox + reconcile

### Sprint 4

- proof production thật cho ZKPass
- nâng cấp zkAuth lifecycle

## Quy ước triển khai

- thay đổi nhỏ, có test đi kèm
- tránh đổi API công khai nếu chưa cần
- không đụng migration lớn cùng lúc với thay đổi auth flow lớn
- mỗi phase xong phải re-audit auth, factor, blockchain status và test regression

## Việc đang làm ngay

1. Lưu tài liệu roadmap này vào repo.
2. Thêm `BLOCKCHAIN_MODE` vào API config.
3. Khóa `zkpass/stub-proof` ngoài development.
4. Cập nhật health/status để không báo simulated mơ hồ.
