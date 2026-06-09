# Blockchain MFA Authentication

Ứng dụng mẫu cho đề tài **"Xây dựng ứng dụng hỗ trợ xác thực đa nhân tố sử dụng blockchain"**. Trạng thái hiện tại sau Month 1 là nền tảng web/API đã chạy theo hướng không Docker: Express API, React dashboard, PostgreSQL/Prisma, JWT session, TOTP tương thích Google Authenticator, audit hash và smart contract `AuthAuditTrail`.

Hướng phát triển mới từ Month 2 trở đi là tích hợp cả hai nhánh nghiên cứu:

- **ZKPass**: passwordless authentication bằng UID/commitment và zk-SNARK proof.
- **zkAuth**: ZK TOTP/zero-trust MFA bằng Merkle root, witness/proof và verifier contract.

Blockchain không thay thế toàn bộ backend. Blockchain dùng để ghi bằng chứng audit, registry commitment, Merkle root và verifier state; backend vẫn điều phối challenge, session, policy và dữ liệu vận hành.

## Thành Phần

- `apps/api`: Express API, Prisma/PostgreSQL, JWT RS256, TOTP truyền thống, encrypted secret storage, optional Redis/in-memory dev store, audit anchoring và các điểm mở rộng cho ZK factors.
- `apps/web`: React dashboard cho đăng ký MFA, đăng nhập, Security Overview và audit trail; các tháng sau sẽ thêm ZK enrollment/proof demo.
- `contracts`: Solidity contract `AuthAuditTrail`; các tháng sau thêm verifier/registry contract cho ZKPass và zkAuth.
- `docs`: kiến trúc, nghiên cứu, roadmap 6 tháng và trạng thái Month 1.
- `scripts`: script kiểm tra hạ tầng native và tạo PostgreSQL local.

## Trạng Thái Hiện Tại

Đã triển khai nền Month 1:

- API v1: `register`, `confirm TOTP`, `login`, `verify MFA`, `refresh`, `logout`, `me`, `audit events`.
- PostgreSQL + Prisma là source of truth cho users, credentials, factors, challenges, refresh tokens và audit events.
- Redis là tùy chọn; nếu không có `REDIS_URL`, API dùng in-memory dev store cho rate-limit/session denylist.
- TOTP secret hiện được mã hóa bằng AES-256-GCM trước khi lưu DB.
- Audit event không lưu IP/user-agent thô; chỉ lưu hash/commitment và anchor status.
- Blockchain hiện ghi từng audit event qua `AuthAuditTrail`; nếu thiếu RPC/private key/contract address thì chạy `simulated` mode.

Chưa triển khai trong code:

- `zk_passwordless` factor theo ZKPass.
- `zk_totp` factor theo zkAuth.
- Circom/snarkjs proof generation/verification.
- Verifier contracts cho Groth16 hoặc verifier tương đương.
- Mobile authenticator app và third-party MFA provider SDK.

## PostgreSQL Có Còn Phù Hợp Không?

**Có. PostgreSQL vẫn phù hợp và nên giữ.** Khi đi theo zk-SNARK, PostgreSQL không còn là nơi tạo niềm tin mật mã, nhưng vẫn là nơi lưu state vận hành mà blockchain không nên hoặc không cần lưu.

PostgreSQL nên lưu:

- user, organization, application, API key hash, role và policy.
- challenge/session/refresh token, trạng thái revoke và TTL.
- factor metadata: `type`, `status`, `label`, `circuitVersion`, `verifierContract`, `commitment`, `merkleRoot`, `publicKey`, `treeStorageUri`.
- proof verification log: public signals, proof hash, verifier result, tx hash, block number.
- audit event index để truy vấn nhanh trên web/admin.

PostgreSQL không nên lưu:

- TOTP secret plain text.
- OTP code.
- ZK witness/private input.
- proving key private material hoặc recovery phrase thô.

Nói ngắn gọn: **PostgreSQL là operational database; blockchain + zk-SNARK là verification/trust layer.** Hai phần bổ sung nhau, không loại trừ nhau.

## Hạ Tầng Không Docker

PostgreSQL là bắt buộc vì đây là source of truth vận hành. Có 2 lựa chọn:

- Cài PostgreSQL native trên Windows/macOS/Linux.
- Dùng managed PostgreSQL như Neon, Supabase, Railway hoặc Render và đặt `DATABASE_URL` tương ứng.

Redis là tùy chọn. Nếu `REDIS_URL` để trống, API tự dùng in-memory store cho rate limit và session denylist trong môi trường dev. Khi triển khai thật, nên dùng Redis native hoặc managed Redis/Upstash.

## Chạy Nhanh Cho Phát Triển

Yêu cầu: Node.js 24+, npm 11+, PostgreSQL local hoặc managed.

```powershell
npm.cmd install
Copy-Item apps/api/.env.example apps/api/.env
npm.cmd run db:setup:native
npm.cmd run dev:infra:native
npm.cmd run db:migrate
npm.cmd run db:seed
npm.cmd run test:native
npm.cmd run dev
```

Nếu dùng managed PostgreSQL, sửa `DATABASE_URL` trong `apps/api/.env`, bỏ qua `npm.cmd run db:setup:native`, rồi chạy:

```powershell
npm.cmd run dev:infra:native
npm.cmd run db:migrate
npm.cmd run db:seed
npm.cmd run test:native
npm.cmd run dev
```

Mặc định:

- API: `http://localhost:4000`
- Web: `http://localhost:5173`
- PostgreSQL local: `localhost:5432`, database `blockchain_mfa`
- Redis local tùy chọn: `localhost:6379`

## Blockchain Local Không Docker

Terminal 1:

```powershell
npm.cmd run chain
```

Terminal 2:

```powershell
npm.cmd run deploy:local
```

Điền vào `apps/api/.env`:

```env
RPC_URL=http://127.0.0.1:8545
PRIVATE_KEY=<hardhat_private_key>
AUDIT_CONTRACT_ADDRESS=<deployed_contract_address>
```

Nếu chưa cấu hình contract, API tự dùng simulated anchor để demo audit trail.

## Luồng Hiện Tại

1. Người dùng đăng ký email/mật khẩu qua `POST /v1/auth/register`.
2. API hash mật khẩu, sinh TOTP secret, mã hóa secret bằng AES-256-GCM và trả QR `otpauth://`.
3. Người dùng nhập mã 6 số qua `POST /v1/auth/mfa/enroll/confirm` để kích hoạt factor.
4. Đăng nhập mật khẩu tạo MFA challenge qua `POST /v1/auth/login`.
5. Mã TOTP hoàn tất challenge qua `POST /v1/auth/mfa/verify`, API trả access token JWT + refresh token.
6. Mỗi success/failure quan trọng tạo `AuthEvent`; event hash được ghi vào blockchain hoặc simulated anchor.

## Luồng Mục Tiêu ZK

- `zk_passwordless`: client chứng minh biết secret/identity key bằng zk-SNARK proof gắn với server nonce; backend verify proof và phát session.
- `zk_totp`: client/mobile giữ TOTP secret, tạo Merkle tree/proof hoặc SNARK proof; server/contract verify public signals mà không cần biết secret hoặc OTP thô.
- Cả hai luồng vẫn ghi audit event vào PostgreSQL và anchor commitment/root/proof hash lên blockchain.

## Kiểm Thử

```powershell
npm.cmd run db:generate
npm.cmd run build
npm.cmd run test
npm.cmd run test:native
npm.cmd audit --omit=dev
```

Prisma schema validate với dev URL:

```powershell
$env:DATABASE_URL='postgresql://mfa:mfa_dev_password@localhost:5432/blockchain_mfa?schema=public'
npx prisma validate --schema apps/api/prisma/schema.prisma
```

## Tài Liệu

- [Kiến trúc hệ thống](docs/architecture.md)
- [Ghi chú nghiên cứu](docs/research-notes.md)
- [Trạng thái Month 1](docs/month-01-foundation-plan.md)
- [Roadmap 6 tháng](docs/six-month-roadmap.md)
