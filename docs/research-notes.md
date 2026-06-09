# Ghi Chú Nghiên Cứu

## TOTP Và Google Authenticator

RFC 6238 định nghĩa TOTP là biến thể time-based của HOTP: mã OTP được tính từ secret dùng chung và time step. Time step phổ biến là 30 giây, mã thường có 6 chữ số, và hệ thống chỉ nên chấp nhận độ lệch nhỏ để cân bằng bảo mật và khả dụng.

Google Authenticator dùng URI `otpauth://totp/...` để nạp tài khoản qua QR. Vì vậy Month 1 đã chọn TOTP truyền thống trước để có baseline dễ demo trên điện thoại thật.

Nguồn:

- RFC 6238: https://www.rfc-editor.org/rfc/rfc6238
- Google Authenticator Key URI Format: https://github.com/google/google-authenticator/wiki/Key-Uri-Format

## ZKPass

Repo tham khảo: https://github.com/SanjayUG/ZKPass-Passwordless-Authentication-with-Zero-Knowledge-Proofs

Ý tưởng phù hợp với đề tài:

- Passwordless authentication bằng UID/identity commitment.
- Người dùng chứng minh biết secret/private identity key mà không gửi secret lên server.
- Blockchain có thể lưu registry/commitment để tăng khả năng kiểm chứng.
- Có thể đóng vai trò một factor hoặc một credential thay thế password.

Cách dùng trong dự án:

- Không copy nguyên code demo; tích hợp thành factor/credential `zk_passwordless` trong API hiện tại.
- Proof phải là zk-SNARK thật, ràng buộc với `challengeId`, nonce, audience và expiry.
- Backend verify proof off-chain trước để dễ test; sau đó có thể thêm verifier contract.
- PostgreSQL lưu commitment, circuit version, verifying key hash và proof verification log; không lưu identity secret.

Luồng mục tiêu:

1. Enroll: client tạo identity secret và public commitment.
2. API lưu commitment và ghi audit enrollment.
3. Login: API tạo nonce/challenge.
4. Client tạo proof chứng minh biết secret tương ứng commitment và nonce.
5. API/contract verify proof.
6. Success trả JWT/refresh token, failure ghi audit.

## zkAuth

Repo tham khảo: https://github.com/3lLobo/zkAuth

Ý tưởng phù hợp với đề tài:

- Vẫn giữ trải nghiệm TOTP quen thuộc như Google Authenticator.
- Loại bỏ trusted validator đang giữ secret: secret sinh ở client và không lưu trên server.
- Dùng Merkle root/proof và zk-SNARK để chứng minh OTP hợp lệ.
- Có thể verify off-chain hoặc on-chain qua verifier contract.

Cách dùng trong dự án:

- Thêm factor `zk_totp` bên cạnh `totp` truyền thống.
- Client/mobile sinh secret, Merkle tree và proof; API chỉ lưu root/public metadata.
- Proof ràng buộc với challenge hoặc time-step mới nhất để chống replay.
- Contract lưu root/verifier version hoặc gọi verifier contract khi demo on-chain.

Luồng mục tiêu:

1. Enroll: client sinh TOTP secret và Merkle root.
2. API lưu `merkleRoot`, `circuitVersion`, `verifierContractAddress`.
3. Verify: client nhập OTP, tạo witness/proof.
4. API/contract verify public signals.
5. API cập nhật challenge/session và ghi audit.

## Blockchain Trong Đề Tài

Blockchain không xử lý toàn bộ login. Backend vẫn điều phối request, challenge, session, rate-limit và policy. Blockchain dùng để:

- lưu audit event hash hoặc batch Merkle root.
- lưu identity/factor commitment.
- lưu verifier version/contract address.
- cung cấp tx hash/block number để kiểm chứng lịch sử.

Không đưa lên blockchain:

- email, IP, user-agent thô.
- TOTP secret hoặc OTP code.
- ZK witness/private input.
- recovery phrase hoặc private key.

## Vai Trò PostgreSQL

PostgreSQL vẫn phù hợp vì ZK không thay thế nhu cầu lưu state vận hành. Khi có ZK, database càng cần thiết để quản lý:

- lifecycle của user/factor/challenge/session.
- mapping giữa user nội bộ và commitment.
- circuit/verifier version.
- proof verification history.
- audit event index để web truy vấn nhanh.

Điều cần tránh là nhầm PostgreSQL thành nơi tạo niềm tin mật mã. Nếu database bị sửa, blockchain audit/proof root/verifier state phải giúp phát hiện bất thường.

## Quyết Định Thiết Kế Sau Month 1

- Giữ TOTP truyền thống làm baseline và fallback.
- Đưa ZKPass và zkAuth vào roadmap chính từ Month 2.
- Ưu tiên zk-SNARK thật vì người phát triển đã có kinh nghiệm triển khai trước đó.
- Không bắt buộc MetaMask cho người dùng phổ thông; mobile/web app có thể giữ secret/proof local bằng Secure Store/WebCrypto.
- Mọi flow ZK phải có audit success/failure và có cơ chế chống replay.
