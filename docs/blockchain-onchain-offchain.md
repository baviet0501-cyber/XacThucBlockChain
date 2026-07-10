# On-chain và Off-chain trong project

Tài liệu này ghi rõ phần nào của hệ thống MFA đang chạy `on-chain`, phần nào vẫn là `off-chain`, và mức độ blockchain hóa hiện tại của từng factor.

## 1. Kết luận ngắn

Project đã đạt mức:

- `blockchain-backed MFA`
- `blockchain-anchored audit`
- `on-chain factor state / revoke / verify`

Project chưa đạt mức:

- `fully on-chain authentication`
- `trustless login entirely on smart contract`
- `all ZK proof verification on-chain`

Nói ngắn:

- Blockchain đang giữ vai trò `nguồn trạng thái và bằng chứng khó sửa` cho factor và audit.
- Backend/API vẫn giữ vai trò `điều phối xác thực, cấp session, cấp JWT, refresh token`.

## 2. Phần đang on-chain

### 2.1. ZKPass factor state

Đã đưa lên blockchain:

- đăng ký `commitment` của factor ZKPass
- kiểm tra `commitment` còn active hay đã revoke
- revoke `commitment`

Ý nghĩa:

- factor ZKPass có trạng thái sống/chết trên chain
- backend không được coi factor còn hợp lệ nếu on-chain báo đã revoke

### 2.2. zkAuth factor state

Đã đưa lên blockchain:

- đăng ký `merkleRoot`
- kiểm tra `merkleRoot` còn active hay không
- rotate / revoke root theo vòng đời factor

Ý nghĩa:

- root đại diện cho tập OTP proof window được neo lên chain
- backend phải tôn trọng trạng thái root trên chain trước khi chấp nhận factor

### 2.3. Audit trail

Đã đưa lên blockchain:

- `eventHash` của sự kiện auth / MFA
- retry reconcile khi anchor lỗi
- xác nhận lại event đã tồn tại on-chain nếu receipt trả về không rõ

Ý nghĩa:

- log quan trọng có bằng chứng khó sửa
- phù hợp cho audit, demo, đồ án, release rehearsal

## 3. Phần vẫn off-chain

### 3.1. Session và token

Vẫn off-chain:

- access token / JWT
- refresh token
- session store
- logout / refresh flow

Lý do:

- đây là runtime auth của web/app
- đưa phần này full on-chain sẽ chậm, đắt, UX kém

### 3.2. Challenge và login flow

Vẫn off-chain:

- tạo challenge MFA
- verify challenge
- quyết định cấp token sau khi verify thành công
- kiểm tra quyền user / role / route guard

Lý do:

- đây là logic ứng dụng
- blockchain không thay API session layer

### 3.3. Secret nhạy cảm

Vẫn off-chain:

- password hash
- refresh token hash
- TOTP secret của `zkAuth` và `TOTP`
- recovery codes
- mã hóa bí mật ứng dụng

Lý do:

- không được đưa secret thật lên chain
- chain chỉ nên giữ commitment, root, hash bằng chứng, trạng thái

### 3.4. ZK proof generation

Vẫn off-chain:

- browser sinh proof cho `zkPass`
- browser giữ passphrase / private key dẫn xuất
- browser giữ cache Merkle tree cho `zkAuth`

Lý do:

- proof sinh phía client để không lộ bí mật
- đây là thiết kế đúng cho privacy

## 4. Mức blockchain hóa của từng factor

### 4.1. ZKPass

Hiện tại:

- `commitment` được đăng ký on-chain
- login chỉ chấp nhận factor nếu commitment còn active on-chain
- proof Groth16 được verify ở backend

Đánh giá:

- đạt chuẩn `blockchain-backed ZK factor`
- chưa phải `on-chain ZK verifier end-to-end`

Chưa nằm on-chain:

- verify Groth16 proof bằng smart contract
- cấp session/token từ kết quả verify on-chain

### 4.2. zkAuth

Hiện tại:

- `merkleRoot` được đăng ký on-chain
- login chỉ chấp nhận factor nếu root còn active on-chain
- OTP secret, tree cache, login runtime vẫn ở app/backend

Đánh giá:

- đạt chuẩn `blockchain-rooted MFA factor`
- chưa phải `trustless zkAuth on-chain verifier`

Chưa nằm on-chain:

- verify proof hoàn toàn bằng smart contract
- session issuance dựa trực tiếp vào verifier contract

## 5. Vì sao không đưa toàn bộ auth lên chain

Vì không nên.

Lý do kỹ thuật:

- login web cần phản hồi nhanh
- gas fee không phù hợp cho mỗi lần đăng nhập
- secret và session không nên public
- blockchain hợp hơn cho `state integrity`, `revocation`, `auditability`

Đây là ranh giới hợp lý cho sản phẩm thật:

- `on-chain`: trạng thái factor, revoke, root, commitment, audit anchor
- `off-chain`: app auth runtime, session, token, rate limit, UX

## 6. Đề bài đã đủ blockchain chưa

Nếu đề bài yêu cầu:

- có dùng blockchain thật
- có trạng thái factor nằm trên chain
- có kiểm tra factor theo chain state
- có audit anchor trên chain
- có kết hợp ZKP / MFA / blockchain

Thì: `đủ`.

Nếu đề bài yêu cầu:

- mọi bước xác thực chạy trực tiếp trên smart contract
- proof ZK verify hoàn toàn on-chain
- không cần tin backend khi đăng nhập

Thì: `chưa đủ`.

## 7. Nâng cấp nếu muốn full blockchain hơn

Các bước tiếp theo nếu muốn đẩy sâu hơn:

1. thêm verifier contract cho `zkPass`
2. nối verifier contract vào luồng enroll / verify
3. thêm verifier path cho `zkAuth`
4. giảm trust vào backend ở bước verify proof
5. giữ session layer off-chain, chỉ dùng chain làm root of trust

## 8. Chốt trạng thái hiện tại

Trạng thái được tái xác minh trên zkSync Sepolia ngày 2026-07-10:

- đủ cho đồ án
- đủ cho demo
- đủ cho rehearsal testnet trên nhánh hiện tại
- đủ để gọi là ứng dụng MFA có tích hợp blockchain thật

Nhưng:

- receipt, bytecode, register/revoke, audit anchoring và reconciliation đã được kiểm tra trên chain ID 300; explorer source verification còn pending
- chưa phải hệ xác thực full on-chain
- chưa phải trustless auth hoàn toàn
