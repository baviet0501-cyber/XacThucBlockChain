# Kiến Trúc Hệ Thống

## Mục Tiêu

Hệ thống chứng minh một nền tảng xác thực đa nhân tố có thể mở rộng từ TOTP truyền thống sang blockchain-backed audit và zk-SNARK verification. Sau Month 1, code đã có web/API foundation. Từ Month 2 trở đi, kiến trúc sẽ bổ sung hai nhánh ZK chính:

- **ZKPass passwordless**: người dùng chứng minh biết secret/identity key bằng zk-SNARK proof gắn với nonce, không gửi secret cho server.
- **zkAuth ZK TOTP**: người dùng giữ TOTP secret ở client/mobile, tạo Merkle/proof để chứng minh OTP hợp lệ mà backend không cần biết secret.

Mục tiêu không phải đưa toàn bộ hệ thống lên blockchain. Blockchain chỉ lưu dữ liệu kiểm chứng: audit hash, commitment, Merkle root, verifier contract và tx proof.

## Thành Phần Hiện Có

- `apps/web`: React dashboard cho đăng ký TOTP, đăng nhập, Security Overview và audit trail.
- `apps/api`: Express API quản lý user, credential, factor, challenge, JWT session, audit event và blockchain anchoring.
- `apps/api/prisma`: PostgreSQL schema qua Prisma.
- `contracts`: `AuthAuditTrail` ghi hash sự kiện xác thực.
- `scripts`: native PostgreSQL setup và infrastructure check.
- `docs`: roadmap, nghiên cứu và kế hoạch triển khai.

## Thành Phần Sẽ Bổ Sung

- `apps/mobile`: Expo React Native authenticator app, sinh TOTP offline và tạo ZK proof cục bộ nếu khả thi.
- `apps/api/src/modules/zk`: service cho circuit metadata, proof verification, public signal validation và replay protection.
- `apps/api/src/modules/factors`: factor enrollment/rotation/revoke cho `totp`, `zk_totp`, `zk_passwordless`.
- `circuits` hoặc workspace tương đương: Circom circuits, witness generation, proving keys, verification keys và test vectors.
- `contracts` mở rộng: ZKPass registry, ZK TOTP registry, verifier contracts và audit batch contract.
- `packages/sdk`: SDK cho third-party MFA provider.

## Vai Trò Của PostgreSQL

PostgreSQL vẫn phù hợp vì hệ thống cần truy vấn, quản trị và audit operational state. Tuy nhiên, PostgreSQL không phải nguồn tin mật mã cuối cùng.

PostgreSQL lưu:

- users, roles, organizations, applications, API key hash.
- credentials/factors ở dạng metadata và commitment.
- challenge/session/refresh token state.
- circuit version, verifier address, verifying key hash, public signal schema.
- proof verification history, audit event index, tx hash/block number.

PostgreSQL không lưu:

- TOTP secret plain text.
- OTP code.
- ZK witness/private input.
- recovery phrase thô.
- private key hoặc proving secret.

Kết luận kiến trúc: **PostgreSQL phục vụ vận hành; zk-SNARK phục vụ chứng minh; blockchain phục vụ kiểm chứng chống sửa đổi.**

## Luồng TOTP Hiện Tại

1. Web gửi email, họ tên và mật khẩu đến `POST /v1/auth/register`.
2. API hash mật khẩu, sinh TOTP secret, mã hóa secret bằng AES-256-GCM và tạo URI `otpauth://totp/...`.
3. Web hiển thị QR để người dùng thêm vào Google Authenticator.
4. Người dùng nhập mã 6 số, web gọi `POST /v1/auth/mfa/enroll/confirm`.
5. API xác minh TOTP, kích hoạt factor, sinh recovery codes và ghi audit event.
6. Khi login, `POST /v1/auth/login` tạo challenge; `POST /v1/auth/mfa/verify` xác minh TOTP và phát JWT/refresh token.

Luồng này được giữ để demo baseline và so sánh với ZK TOTP.

## Luồng ZKPass Passwordless Mục Tiêu

1. Client tạo identity secret hoặc lấy từ recovery phrase do người dùng giữ.
2. Client tạo `identityCommitment`/`uidCommitment` và gửi public commitment lên API.
3. API lưu commitment trong PostgreSQL và có thể ghi registry commitment lên contract.
4. Khi login, API tạo `challengeId` + nonce + audience + expiry.
5. Client tạo zk-SNARK proof chứng minh biết identity secret tương ứng với commitment và nonce.
6. API verify proof off-chain hoặc gọi verifier contract.
7. Nếu hợp lệ, API phát JWT/refresh token và ghi audit event `auth.zkpass.verify`.
8. Proof hoặc nonce cũ bị từ chối để chống replay.

## Luồng zkAuth ZK TOTP Mục Tiêu

1. Client/mobile sinh TOTP secret cục bộ và hiển thị QR `otpauth://` cho người dùng.
2. Client tạo OTP theo nhiều time-step, hash bằng Poseidon/Merkle tree và lấy `merkleRoot`.
3. API lưu `merkleRoot`, `circuitVersion`, `verifierContractAddress`, `treeStorageUri` hoặc encrypted tree pointer.
4. Khi verify, người dùng nhập OTP trên client/mobile.
5. Client tạo witness/proof: private inputs gồm secret/OTP/path; public signals gồm root, time-step/challenge binding, factor commitment.
6. API hoặc contract verify proof; backend không cần biết TOTP secret.
7. API cập nhật challenge, phát token và ghi audit event `auth.zktotp.verify`.
8. `lastVerifiedStep` hoặc nonce binding ngăn replay proof.

## Dữ Liệu Ghi Lên Blockchain

Month 1 contract hiện ghi từng audit event:

- `eventHash`
- `userCommitment`
- `factorCommitment`
- `requestCommitment`
- `outcome`

Các tháng sau bổ sung:

- batch Merkle root cho audit events.
- identity/factor commitments cho ZKPass/zkAuth.
- verifier contract address/version.
- proof verification root hoặc event proof hash khi cần.

Không ghi email, IP, user-agent thô, OTP, secret hoặc witness lên chain.

## Hạ Tầng Không Docker

- PostgreSQL bắt buộc: native hoặc managed PostgreSQL qua `DATABASE_URL`.
- Redis tùy chọn: nếu `REDIS_URL` trống, API dùng in-memory dev store; production nên dùng Redis hoặc managed Redis.
- Hardhat chạy bằng `npm run chain`, không qua container.
- Circuit tooling chạy bằng npm scripts trong workspace, không phụ thuộc Docker.

## Giới Hạn Hiện Tại

- Prisma `FactorType` hiện chỉ có `totp`; cần mở rộng trước khi thêm ZK factors.
- `Factor` hiện bắt buộc cột secret TOTP; cần tách secret storage hoặc chuyển sang metadata linh hoạt.
- `AuditDraft.factor` hiện là union hẹp; cần mở rộng cho `zk_passwordless` và `zk_totp`.
- Chưa có circuit workspace, verifier contracts, proof service hoặc mobile app.
- Chưa có third-party organization/application/API key model.

## Nguyên Tắc Khi Sửa Code Tiếp Theo

- Không phá luồng TOTP hiện tại; giữ làm baseline và fallback.
- Mọi ZK proof phải ràng buộc với nonce/challenge/time-step để chống replay.
- Mọi verifier/circuit phải có version và verifying key hash.
- Proof verification success/failure đều phải tạo audit event.
- Không copy nguyên repo ZKPass/zkAuth; tích hợp lại theo module hiện có của dự án.
