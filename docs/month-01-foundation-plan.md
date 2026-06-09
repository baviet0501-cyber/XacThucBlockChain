# Tháng 1: Trạng Thái Nền Tảng Đã Triển Khai

## Summary

- Month 1 đã hoàn thành vai trò nền tảng: MVP không còn là JSON-store demo mà đã có backend/web chạy với PostgreSQL/Prisma, JWT session, TOTP, encrypted secret storage, audit schema và blockchain anchor service.
- Hạ tầng đã đổi sang hướng không Docker: PostgreSQL native hoặc managed, Redis optional, Hardhat chạy trực tiếp bằng npm.
- Code hiện tại vẫn là TOTP truyền thống tương thích Google Authenticator. Chưa có `zk_passwordless`, `zk_totp`, circuit, proving key hoặc verifier contract trong runtime.
- Trọng tâm sau Month 1 là sửa code để mở rộng factor model, challenge engine, contract layer và frontend cho hai nhánh zk-SNARK: ZKPass và zkAuth.

## Đã Triển Khai Trong Code

- Data layer: Prisma schema cho `User`, `Credential`, `Factor`, `RecoveryCode`, `RefreshToken`, `MfaChallenge`, `AuthEvent`, `AuditAnchor`; PostgreSQL là source of truth.
- Runtime store: Redis là tùy chọn qua `RedisRateStore`; local dev có `MemoryRateStore` fallback.
- Auth/session: API v1 gồm `register`, `mfa/enroll/confirm`, `login`, `mfa/verify`, `refresh`, `logout`, `me`; token dùng JWT RS256 + refresh token.
- Security foundation: password hash bằng bcrypt, TOTP secret mã hóa AES-256-GCM, recovery code lưu HMAC/hash, OTP lockout sau nhiều lần sai.
- Audit foundation: mỗi event quan trọng có `eventHash`, commitments, request id, IP/user-agent hash, anchor status, tx hash/block number.
- Blockchain: `BlockchainAuditService` ghi audit event vào `AuthAuditTrail` nếu có RPC/private key/contract address; thiếu cấu hình thì chạy simulated mode.
- Web foundation: React dashboard có `enroll`, `login`, `security`, `audits`; lưu session và gọi API v1.
- Dev docs/scripts: README, native PostgreSQL setup, native infra check, no-Docker workflow.

## Chưa Triển Khai Sau Month 1

- Factor enum mới cho `zk_passwordless` và `zk_totp`.
- Bảng/schema lưu circuit version, verifying key hash, verifier contract, Merkle root, public key/identity commitment và proof metadata.
- Circom/snarkjs pipeline: compile circuit, trusted setup, export verifier contract, generate witness/proof, verify proof.
- ZKPass passwordless flow: UID/identity commitment, server nonce, client proof, backend verifier và replay protection.
- zkAuth ZK TOTP flow: client-side secret generation, Merkle tree, proof public signals, on-chain/off-chain verifier.
- Mobile authenticator app, local vault, offline TOTP, ZK proof generation trên thiết bị.
- Third-party MFA provider, organization/application/API key model và SDK.

## PostgreSQL Sau Khi Thêm ZK

PostgreSQL vẫn phù hợp và nên giữ, nhưng vai trò cần được hiểu đúng:

- PostgreSQL lưu dữ liệu vận hành: user, app, role, factor metadata, challenge, session, audit index và proof verification history.
- PostgreSQL không phải trust anchor mật mã: tính đúng/sai của proof do verifier/circuit/contract quyết định.
- Không lưu private witness, OTP thô, TOTP secret plain text, recovery phrase thô hoặc proving secret.
- Với `zk_totp`, PostgreSQL chỉ lưu `merkleRoot`, `treeStorageUri`, `verifierContract`, `circuitVersion`, proof hash và public signals cần audit.
- Với `zk_passwordless`, PostgreSQL chỉ lưu `uidCommitment`, `identityCommitment`, `publicKey` hoặc verifier metadata, không lưu secret của người dùng.

Kết luận: **PostgreSQL là operational state; blockchain + zk-SNARK là verification state.** Đây là thiết kế phù hợp cho đồ án vì vừa truy vấn nhanh, vừa có lớp kiểm chứng chống giả mạo.

## Điều Chỉnh Cho Các Tháng Còn Lại

- Tháng 2: refactor schema/API để hỗ trợ nhiều loại factor và proof metadata; thêm ZKPass passwordless PoC bằng zk-SNARK thật.
- Tháng 3: triển khai zkAuth/ZK TOTP PoC, Merkle root/proof và verifier contract.
- Tháng 4: đưa ZK flows vào web/mobile enrollment, challenge verify và recovery UX.
- Tháng 5: mở third-party MFA provider dùng chung challenge engine, cho phép bên thứ ba yêu cầu `totp`, `zk_totp` hoặc `zk_passwordless`.
- Tháng 6: hardening, audit proof, benchmark proving/verification, staging deploy và tài liệu đồ án.

## Acceptance Của Month 1

- Luồng `register -> confirm TOTP -> login -> verify -> audit` chạy qua API v1 và PostgreSQL.
- Redis không bắt buộc cho dev; API vẫn chạy bằng in-memory fallback.
- Blockchain audit có simulated mode để demo không phụ thuộc RPC.
- Web có Security Overview và Audit Trail cơ bản.
- Tài liệu chuyển sang hướng không Docker.

## Nợ Kỹ Thuật Trước Khi Làm ZK

- Bổ sung integration tests cho `AuthService`, `createApp`, audit route và lockout flow.
- Chuẩn hóa `Factor` schema thành dạng mở rộng thay vì chỉ `totp` với các cột `secretCiphertext/secretIv/secretTag` bắt buộc.
- Tách challenge engine chung để first-party login, ZK proof verify và third-party MFA dùng cùng một flow.
- Thêm versioning cho audit event schema để Month 5 có thể batch/Merkle hóa mà không phá dữ liệu Month 1.
