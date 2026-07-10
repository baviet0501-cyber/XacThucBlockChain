# Thiết kế định hướng đồ án: Ứng dụng xác thực đa nhân tố sử dụng blockchain

## 1. Mục tiêu cố định

Đồ án hoàn thành ở mức prototype nghiên cứu có thể demo end-to-end trên testnet, có fallback simulated cho CI/unit test, có ZKP thật cho luồng xác thực chính, có phân tích bảo mật và giới hạn rõ.

Tên hệ thống:

> Nguyên mẫu ứng dụng xác thực đa nhân tố sử dụng blockchain, kết hợp TOTP tương thích Google Authenticator, cam kết ZKPass và bằng chứng không tiết lộ tri thức cho zkAuth; blockchain dùng để ghi nhận trạng thái yếu tố xác thực và neo nhật ký kiểm toán.

Không claim production-ready, không claim hệ thống không thể bị tấn công, không claim tất cả thành phần đều phi tập trung hoàn toàn. Claim đúng phạm vi: prototype học thuật, testnet demo chính, simulated mode cho test/dev.

## 2. Nguồn tham khảo và cách sử dụng

### Google Authenticator

Dùng làm chuẩn UX và tương thích TOTP:

- TOTP theo RFC 6238.
- QR `otpauth://` để user scan bằng Google Authenticator.
- Mã 6 chữ số, chu kỳ 30 giây.
- Chấp nhận lệch thời gian nhỏ ở API để tránh lỗi biên timestep.

### ZKPass Passwordless Authentication

Dùng làm hướng ZKPass:

- User có UID/passphrase hoặc secret client-side.
- Client sinh private witness và Groth16 proof.
- API verify proof bằng verification key.
- Blockchain lưu commitment/UID hash, không lưu secret.
- Login bằng proof thay vì gửi secret.

### zkAuth

Dùng làm hướng zkAuth:

- TOTP secret sinh phía client, user scan QR.
- Merkle tree/root đại diện tập mã TOTP hợp lệ trong một khoảng thời gian.
- Root được đăng ký on-chain.
- Khi xác thực, client tạo proof chứng minh mã TOTP thuộc root hợp lệ mà không gửi secret.
- Social recovery, ERC4337/paymaster và full wallet integration để ngoài phạm vi chính.

## 3. Phạm vi trong đồ án

### 3.1. Core auth và MFA

- Đăng ký tài khoản.
- Đăng nhập bằng mật khẩu.
- Tạo và xác minh MFA challenge.
- Enroll/confirm/login TOTP tương thích Google Authenticator.
- Quản lý factor: list, enroll, confirm, revoke.
- Refresh token qua HttpOnly cookie.
- Access token giữ memory-only ở frontend.
- Logout và session revocation rõ ràng.
- Audit event cho các hành vi auth/factor quan trọng.

### 3.2. Blockchain là luồng demo chính

- Deploy contract lên testnet.
- API strict/testnet mode dùng contract thật.
- Simulated mode chỉ dùng cho unit test, CI và local fallback.
- Hợp đồng chính:
  - `AuthAuditTrail`: neo hash của event xác thực.
  - `CommitmentRegistry`: register/revoke ZKPass commitment.
  - `MerkleRootRegistry`: set/revoke zkAuth Merkle root.
- Demo chính thể hiện tx/testnet explorer hoặc contract state đã ghi nhận.

### 3.3. ZKPass real end-to-end

- Browser tạo proof Groth16 từ input riêng.
- API verify Groth16 proof bằng verification key.
- Commitment format chuẩn hóa trước khi ghi chain.
- Enroll ZKPass đăng ký commitment on-chain.
- Login ZKPass xác minh proof thật.
- Stub mode chỉ còn cho dev/test và phải fail closed khi bật strict mode.

### 3.4. zkAuth real zkSNARK cho luồng xác thực chính

- User scan QR bằng Google Authenticator.
- Client tạo TOTP/Merkle tree/root.
- Root được ghi on-chain.
- Client tạo proof khi login.
- API verify proof và kiểm tra root active.
- Hỗ trợ lệch timestep nhỏ, ví dụ current, previous, next.
- Không lưu hoặc gửi plaintext TOTP secret trong `treeJson` hoặc API response.

### 3.5. Security checklist bắt buộc

- Không lưu access token trong `sessionStorage`/`localStorage`.
- Không lưu/gửi plaintext zkAuth secret trong Merkle tree cache.
- Shared API types khớp backend validation.
- Chain config fail-closed trong strict/testnet mode.
- Session revoke không chỉ revoke refresh token nếu mục tiêu là all-devices logout.
- Admin guard cho endpoint xem contract state.
- ZKP proof mode mismatch phải fail closed.
- Input validation bằng Zod ở API boundary.
- CORS/Helmet/body limit/rate limit giữ nguyên.

### 3.6. Tài liệu bảo vệ

- Kiến trúc tổng thể.
- Data flow cho register/login/MFA/ZKP/blockchain audit.
- Threat model và ranh giới tin cậy.
- So sánh Google Authenticator, ZKPass reference, zkAuth reference.
- Mode table: simulated/dev vs strict/testnet.
- Test results.
- Hạn chế và hướng phát triển.

## 4. Ngoài phạm vi chính

- Production deploy.
- Mobile app riêng.
- ERC4337/paymaster.
- Full monitoring/observability.
- Full dependency cleanup bắt buộc.
- Social recovery hoàn chỉnh.
- On-chain Groth16 verifier bắt buộc cho mọi proof.

Nếu còn thời gian sau khi luồng chính ổn, có thể làm stretch goal:

1. Dependency audit cơ bản, không dùng `npm audit fix --force` nếu gây breaking change.
2. Social recovery zkAuth đơn giản, không ERC4337/paymaster.

## 5. Kiến trúc mục tiêu

```text
React/Vite Web
  ├─ Password register/login UI
  ├─ TOTP enroll/login UI, QR compatible Google Authenticator
  ├─ ZKPass browser prover worker
  ├─ zkAuth browser prover worker
  └─ API client, access token memory-only

Express API
  ├─ auth routes: register/login/challenge/refresh/logout/me
  ├─ factor routes: totp/zkpass/zkauth/revoke
  ├─ audit routes: events/stats/reconcile
  ├─ blockchain routes: status/contracts
  ├─ Groth16 verification: ZKPass + zkAuth
  └─ chain client: viem + testnet contracts

PostgreSQL/Prisma
  ├─ User/Credential/Session
  ├─ Factor
  ├─ MfaChallenge
  ├─ AuthEvent/AuditAnchor
  └─ ContractState/Merkle metadata

Contracts on testnet
  ├─ AuthAuditTrail
  ├─ CommitmentRegistry
  └─ MerkleRootRegistry

ZKP tooling
  ├─ circuits/*.circom
  ├─ wasm/zkey/vkey
  ├─ trusted setup scripts
  └─ browser/server proof adapters
```

## 6. Data flow mục tiêu

### 6.1. Register + TOTP baseline

1. User đăng ký email/password/display name.
2. API hash password bằng bcrypt.
3. API tạo user/session hoặc yêu cầu login tùy flow hiện tại.
4. User enroll TOTP.
5. API tạo secret, encrypt bằng AES-GCM, trả QR/secret một lần.
6. User scan bằng Google Authenticator.
7. User confirm token.
8. Factor chuyển `active`.

### 6.2. Password login + MFA challenge

1. User nhập email/password.
2. API verify password.
3. Nếu user có active factor, API tạo `MfaChallenge`.
4. Frontend hiển thị lựa chọn factor.
5. User nhập token/proof theo factor.
6. API verify factor, consume challenge, issue access token + refresh cookie.
7. API tạo auth event và anchor audit nếu bật blockchain.

### 6.3. ZKPass enroll/login

1. User nhập UID/passphrase hoặc dữ liệu cần thiết phía client.
2. Browser derive witness, commitment và proof.
3. API verify proof theo verification key.
4. API ghi commitment lên `CommitmentRegistry` trong strict/testnet mode.
5. Khi login, browser tạo proof mới.
6. API verify proof + commitment active.
7. Challenge được xác minh nếu proof hợp lệ.

### 6.4. zkAuth enroll/login

1. Browser sinh TOTP secret, QR và Merkle root.
2. User scan QR bằng Google Authenticator.
3. Browser tạo dữ liệu cần thiết để proof, không upload plaintext secret.
4. API verify enrollment input và ghi root lên `MerkleRootRegistry`.
5. Khi login, user nhập TOTP code.
6. Browser tạo proof chứng minh code thuộc root hợp lệ/timestep hợp lệ.
7. API verify Groth16 proof và root active.
8. Challenge được xác minh nếu proof hợp lệ.

### 6.5. Audit anchoring

1. API tạo `AuthEvent` cho login/failure/factor changes.
2. API hash event payload.
3. In simulated mode, ghi anchor simulated.
4. In strict/testnet mode, ghi hash lên `AuthAuditTrail`.
5. API lưu tx hash/status.
6. Reconcile worker retry event queued/failed theo giới hạn.

## 7. Error handling và mode policy

- Dev/test dùng simulated mode để test nhanh, không phụ thuộc mạng.
- Strict/testnet mode thiếu RPC/private key/contract address thì fail closed ở startup hoặc trước route blockchain-sensitive.
- Nếu tx gửi thành công nhưng API timeout, hệ thống phải reconcile bằng read-chain trước khi đánh dấu failed vĩnh viễn.
- Stub proof không được hoạt động trong strict/testnet demo chính.
- UI phải hiển thị mode rõ: simulated/testnet, stub/real proof.

## 8. Kiểm thử cần có

- API auth tests: register/login/MFA/refresh/logout/session revoke.
- Factor tests: TOTP, ZKPass, zkAuth enroll/confirm/revoke.
- ZKP tests: proof valid/invalid cho ZKPass và zkAuth.
- Contract tests: audit anchor, commitment register/revoke, root set/revoke.
- Build/lint/test commands:
  - `npm run lint`
  - `npm run test`
  - `npm run test:contracts`
  - `npm run build`

## 9. Milestones 1-2 tháng

### Phase 0. Baseline và security blockers

- Ghi trạng thái test/build hiện tại.
- Chốt scope.
- Sửa lỗi high/medium đang chắn hướng:
  - access token storage,
  - zkAuth secret leak,
  - chain config gating,
  - shared type drift,
  - admin guard,
  - proof mode mismatch.

### Phase 1. Blockchain testnet làm demo chính

- Deploy contracts lên testnet.
- Lưu deployment metadata.
- API strict mode dùng deployment thật.
- Demo được register commitment, set root, anchor event.
- Simulated mode giữ cho tests.

### Phase 2. ZKPass real browser-to-API

- Chuẩn hóa circuit inputs/outputs.
- Browser generate witness/proof.
- API verify Groth16.
- Enroll/login dùng proof thật.
- Tests positive/negative.

### Phase 3. zkAuth real circuit

- Thiết kế circuit nhỏ nhất phục vụ login chính.
- Public inputs gồm root và dữ liệu thời gian cần thiết.
- Private inputs gồm witness cần thiết để chứng minh code hợp lệ/root membership.
- Browser generate proof.
- API verify proof + root active.
- Xử lý timestep window.

### Phase 4. Web demo polish

Demo script chính:

1. Register.
2. Enroll TOTP, scan Google Authenticator.
3. Login bằng password + TOTP.
4. Enroll ZKPass, thấy tx/commitment on testnet.
5. Login bằng ZKPass proof.
6. Enroll zkAuth, thấy root on testnet.
7. Login bằng zkAuth proof.
8. Xem audit event anchored.

### Phase 5. Tests và báo cáo

- Chạy lint/test/contracts/build.
- Lưu output vào báo cáo.
- Viết security assessment.
- Viết limitations/future work.
- Chuẩn bị demo fallback simulated nếu testnet lỗi ngày bảo vệ.

## 10. Tiêu chí hoàn thành

Project đủ nộp khi:

1. Demo chính chạy trên testnet cho blockchain-sensitive flows.
2. Simulated mode vẫn chạy tests/local ổn định.
3. TOTP tương thích Google Authenticator.
4. ZKPass có real Groth16 end-to-end web/API.
5. zkAuth có real Groth16 proof cho luồng xác thực chính; nếu có thành phần Merkle/on-chain verification bổ trợ thì tài liệu nêu rõ ranh giới.
6. Không còn secret leak nghiêm trọng trong token/zkAuth storage.
7. Contract tests, API tests, lint và build có kết quả ghi nhận.
8. Báo cáo nêu đúng ranh giới, không overclaim production readiness.

## 11. Rủi ro và phương án giảm

| Rủi ro | Tác động | Giảm thiểu |
| --- | --- | --- |
| Browser prover chậm hoặc lỗi WASM/zkey | Vỡ demo ZKP | Có script/API verification path, cache assets đúng, test trước ngày bảo vệ |
| Testnet RPC/tx chậm | Vỡ demo live | Chuẩn bị simulated fallback và ảnh/tx hash explorer đã ghi trước |
| zkAuth circuit quá khó | Trễ milestone | Làm circuit nhỏ nhất cho login chính, social recovery để stretch goal |
| Secret leak trong tree/proof material | Mất ý nghĩa bảo mật | Không upload plaintext secret, encrypt local material nếu cần lưu |
| Dependency audit nhiều lỗi transitive | Mất thời gian | Chỉ xử lý nhóm ít phá vỡ, còn lại ghi risk accepted nếu dev toolchain |

## 12. Quy tắc claim trong báo cáo

Claim được:

- Prototype blockchain MFA chạy testnet.
- TOTP tương thích Google Authenticator.
- ZKPass proof generated client-side và verified server-side.
- Blockchain dùng để ghi trạng thái commitment/root/audit hash.
- Có simulated mode để test và strict/testnet mode để demo.

Không claim:

- Production-ready.
- Không thể bị tấn công.
- Phi tập trung hoàn toàn.
- On-chain verification cho mọi proof nếu chưa làm verifier contract thật.
- Thay thế hoàn toàn Google Authenticator hoặc chuẩn MFA thương mại.
