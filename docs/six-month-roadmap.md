# Roadmap 6 Tháng: MFA Blockchain Với ZKPass Và zkAuth

## Summary

- Mục tiêu cuối kỳ: xây dựng hệ thống MFA gồm web dashboard, mobile authenticator app và MFA provider cho bên thứ ba, có blockchain audit và hai nhánh zk-SNARK thật.
- Baseline sau Month 1: Express API, React web, PostgreSQL/Prisma, JWT session, TOTP truyền thống, encrypted TOTP secret, audit event, `AuthAuditTrail`, no-Docker dev workflow.
- Hướng mới: triển khai song song **ZKPass passwordless** và **zkAuth ZK TOTP** bằng zk-SNARK, không chỉ làm phụ lục nghiên cứu.
- PostgreSQL vẫn giữ vai trò operational database; blockchain và verifier contracts là lớp kiểm chứng mật mã.
- Không lưu secret, OTP thô, private witness hoặc recovery phrase thô trong PostgreSQL hay on-chain.

## Tháng 1: Foundation Đã Hoàn Thành

Trạng thái code hiện tại:

- PostgreSQL + Prisma đã thay JSON store demo.
- Redis optional/in-memory fallback đã có.
- API v1 auth/session đã có: register, confirm TOTP, login, verify MFA, refresh, logout, me, audit events.
- JWT RS256 + refresh token đã có.
- TOTP secret được mã hóa AES-256-GCM.
- Audit event có commitment/hash và anchor status.
- `BlockchainAuditService` có EVM mode và simulated mode.
- Web có enroll/login/security/audits.
- Tài liệu và scripts đã chuyển sang hướng không Docker.

Chi tiết: [month-01-foundation-plan.md](month-01-foundation-plan.md)

## Tháng 2: ZK Data Model Và ZKPass Passwordless

- Refactor Prisma schema để factor/credential hỗ trợ nhiều loại: `password`, `totp`, `zk_passwordless`, `zk_totp`.
- Thêm bảng/metadata cho circuit: `Circuit`, `Verifier`, `ProofVerification`, `IdentityCommitment`, `FactorPublicState` hoặc cấu trúc tương đương.
- Thêm endpoint enrollment cho ZKPass: tạo UID/identity commitment, đăng ký verifier metadata và public commitment.
- Thêm challenge nonce cho ZKPass login để chống replay: proof phải ràng buộc với `challengeId`, `nonce`, `audience`, `expiresAt`.
- Tích hợp pipeline zk-SNARK thật: Circom/snarkjs hoặc package bạn đã từng triển khai, gồm witness generation, proof generation, proof verification và exported Solidity verifier.
- Backend verify proof off-chain trước; audit mọi success/failure bằng event type `auth.zkpass.verify`.
- Contract thêm registry tối thiểu cho UID/identity commitment và verifier version, không lưu dữ liệu định danh thô.
- Web thêm màn ZKPass enrollment/login demo cho first-party account.

Acceptance:

- Tạo được ZKPass factor cho user hiện có.
- Login bằng proof hợp lệ trả JWT/refresh token.
- Proof replay với nonce cũ bị từ chối.
- Invalid proof tạo audit failure.
- PostgreSQL chỉ lưu commitment/public metadata, không lưu secret/witness.

## Tháng 3: zkAuth ZK TOTP Và Verifier Contract

- Thêm factor `zk_totp` theo hướng zkAuth: secret sinh ở client/mobile, backend không biết secret.
- Client tạo `otpauth://` QR, Merkle tree từ các time-step TOTP tương lai, public `merkleRoot` và proof metadata.
- Lưu off-chain metadata: `merkleRoot`, `treeStorageUri` hoặc encrypted tree location, `circuitVersion`, `verifierContractAddress`, `lastVerifiedStep`.
- Tích hợp circuit ZK TOTP: private inputs gồm secret/OTP/path; public signals gồm Merkle root, time-step/challenge binding và factor commitment.
- Thêm verifier contract cho proof hoặc adapter contract gọi verifier đã sinh từ snarkjs.
- Backend hỗ trợ hai mode verify: off-chain verify cho dev/test và on-chain verify cho demo blockchain.
- Audit event mới: `auth.zktotp.enroll`, `auth.zktotp.verify`, `auth.zktotp.rotate`.
- Web demo enroll/verify ZK TOTP; vẫn giữ TOTP truyền thống để so sánh.

Acceptance:

- Enroll `zk_totp` mà server không lưu TOTP secret.
- Verify OTP/proof hợp lệ qua backend hoặc contract.
- Replay cùng time-step/proof bị chặn.
- Audit log hiển thị proof hash, root, verifier version và tx hash nếu có on-chain verify.

## Tháng 4: Mobile Authenticator App Và UX ZK

- Tạo `apps/mobile` bằng Expo React Native.
- Chức năng giống Google Authenticator: scan `otpauth://`, thêm account thủ công, sinh TOTP offline, search/sort, copy code, countdown.
- Thêm vault local: secret và encrypted Merkle tree lưu bằng Secure Store/Keychain/Keystore + SQLite hoặc storage tương đương.
- Mobile tạo ZKPass/ZK TOTP proof cục bộ hoặc gọi local proof worker tùy hiệu năng thiết bị.
- Web/mobile hỗ trợ flow recovery/rotate factor: recovery codes hiện tại, ZKPass recovery phrase, zkAuth tree rotation.
- Security Center hiển thị factor truyền thống và ZK factors, trạng thái verifier, last proof, last login, active sessions.
- Viết benchmark proving time trên desktop và mobile để đưa vào báo cáo.

Acceptance:

- Mobile quét QR của dịch vụ ngoài như Google Authenticator.
- Mobile enroll và verify được `zk_totp` cho hệ thống của mình.
- Người dùng có thể đăng nhập first-party bằng password + `zk_totp` hoặc `zk_passwordless`.
- Dữ liệu local được khóa bằng biometric/PIN.

## Tháng 5: MFA Provider Cho Bên Thứ Ba Và Blockchain Proof

- Thêm Organization/Application/API key/allowed origins/callback URL.
- Thêm hosted challenge page cho third-party apps.
- Thiết kế challenge engine chung: first-party login và third-party MFA dùng cùng `MfaChallenge` abstraction.
- SDK `@blockchain-mfa/sdk` hỗ trợ `createChallenge`, `openHostedChallenge`, `pollChallenge`, `verifyAssertion`.
- Cho phép bên thứ ba yêu cầu policy: `totp`, `zk_totp`, `zk_passwordless` hoặc nhiều factor.
- Trả signed assertion JWT/JWS cho bên thứ ba, public key công bố qua JWKS.
- Contract v2 ghi batch audit/Merkle root cho nhiều event, đồng thời ghi proof verification root khi cần.
- API cung cấp audit proof: event hash, Merkle path, tx hash, block number, contract address, verifier version.
- Web admin có nút verify audit/proof từ PostgreSQL tới on-chain root.

Acceptance:

- Demo third-party app tích hợp được hosted MFA.
- Challenge yêu cầu `zk_totp` hoặc `zk_passwordless` chạy end-to-end.
- Assertion JWT verify được bằng JWKS.
- Audit proof kiểm chứng được từ DB tới blockchain.

## Tháng 6: Hardening, QA, Deploy Và Báo Cáo Đồ Án

- Security hardening: CORS theo application, API key hashing, replay protection, nonce uniqueness, proof TTL, factor revoke, device trust và rate-limit production.
- ZK hardening: circuit versioning, verifying key hash, trusted setup notes, public signal schema, malformed proof handling, invalid root handling.
- E2E hoàn chỉnh: web enrollment, mobile authenticator, ZKPass login, ZK TOTP verify, third-party provider, blockchain audit proof.
- Benchmark: proof generation time, verification time, gas cost, DB query latency, audit batch cost.
- Deploy staging không Docker: managed PostgreSQL, managed Redis, Node process/platform service, HTTPS reverse proxy, EVM testnet hoặc Hardhat local demo.
- Tài liệu đồ án: kiến trúc, threat model, sequence diagrams, API docs, smart contract docs, circuit docs, user manual, demo script.
- So sánh với Google Authenticator, ZKPass, zkAuth và mô hình TOTP server-side truyền thống.

Acceptance:

- Demo được 3 luồng: TOTP truyền thống, ZKPass passwordless, zkAuth ZK TOTP.
- Không có secret/witness thô trong PostgreSQL, log hoặc blockchain.
- Có test và tài liệu cho replay attack, invalid proof, expired challenge, duplicate root/event.
- Báo cáo giải thích rõ PostgreSQL, blockchain và zk-SNARK mỗi phần chịu trách nhiệm gì.

## Public APIs Và Types Dự Kiến

- Existing API giữ ổn định: `/v1/auth/register`, `/v1/auth/login`, `/v1/auth/mfa/verify`, `/v1/auth/refresh`, `/v1/auth/logout`, `/v1/auth/me`, `/v1/audit/events`.
- New factor APIs:
  - `POST /v1/factors/totp/enroll`
  - `POST /v1/factors/totp/confirm`
  - `POST /v1/factors/zkpass/enroll`
  - `POST /v1/factors/zkpass/verify`
  - `POST /v1/factors/zktotp/enroll`
  - `POST /v1/factors/zktotp/verify`
  - `DELETE /v1/factors/:factorId`
- ZK challenge APIs:
  - `POST /v1/zk/challenges`
  - `POST /v1/zk/proofs/verify`
  - `GET /v1/zk/verifiers`
- Provider APIs:
  - `POST /v1/orgs`
  - `POST /v1/apps`
  - `POST /v1/mfa/challenges`
  - `GET /v1/mfa/challenges/:id`
  - `POST /v1/mfa/challenges/:id/verify`
  - `GET /.well-known/jwks.json`
- Audit APIs:
  - `GET /v1/audit/events/:id/proof`
  - `POST /v1/audit/proofs/verify`

## Smart Contracts Dự Kiến

- `AuthAuditTrail`: giữ contract hiện tại cho single event audit trong Month 1.
- `AuthAuditTrailV2`: batch Merkle root và schema version cho audit events.
- `ZKPassRegistry`: lưu UID/identity commitment, verifier version và revoked state.
- `ZkTotpRegistry`: lưu factor commitment, Merkle root, verifier address, last verified time-step/root version.
- `Groth16Verifier` hoặc verifier contract sinh từ snarkjs cho từng circuit.

## Test Plan Tổng

- Unit: TOTP parser/generator, encryption, JWT, audit hash, Merkle tree/path, public signal canonicalization.
- ZK: witness generation, valid proof, invalid witness, invalid public signal, replay nonce/time-step, verifier key mismatch.
- API integration: register, login, TOTP, ZKPass enroll/verify, ZK TOTP enroll/verify, refresh/logout, lockout.
- Contract: verifier accepts valid proof, rejects invalid proof, duplicate root/event rejection, audit batch event emission.
- Web/mobile E2E: enroll factors, login, revoke, proof failure UI, audit proof verification.
- Provider E2E: third-party challenge, hosted page, signed assertion, callback/JWKS verify.

## Assumptions

- Bạn đã có kinh nghiệm triển khai zk-SNARK trước đó, nên roadmap ưu tiên tích hợp thật thay vì chỉ mô phỏng.
- Không dùng Docker làm hướng chính.
- PostgreSQL + Prisma tiếp tục là source of truth vận hành.
- Redis vẫn optional cho dev nhưng nên dùng production.
- MetaMask không bắt buộc cho người dùng phổ thông; có thể dùng cho demo web3/admin hoặc on-chain test.
- ZKPass và zkAuth được dùng như hướng kiến trúc/circuit flow; code sẽ được tích hợp lại theo cấu trúc repo hiện tại thay vì copy nguyên dự án ngoài.
