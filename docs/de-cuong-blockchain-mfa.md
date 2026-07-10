# Đề cương: Blockchain MFA với Wallet-bound ZKPass + zkAuth

## 1. Mục tiêu và phạm vi

Xây dựng nguyên mẫu xác thực đa bước dành cho MetaMask desktop trên zkSync Era Sepolia (`chainId=300`). Quyền sở hữu ví được xác minh bằng SIWE, sau đó người dùng phải hoàn thành tuần tự Groth16 ZKPass và Groth16 zkAuth trước khi nhận session ứng dụng.

Mục tiêu cụ thể:

- Browser sinh ZK secret 256-bit ngẫu nhiên; không yêu cầu người dùng tự đặt ZKPass passphrase và không dùng PBKDF2.
- MetaMask mã hóa/giải mã credential bundle; API chỉ lưu ciphertext và public values.
- TOTP generator secret không rời browser trong enrollment, không nằm trong bundle/API/database.
- Hai registry on-chain scope trạng thái theo wallet; frontend wallet tự trả gas register/revoke.
- Challenge/proof chống replay, bind user/wallet/purpose/chain/request context và áp dụng state machine đúng thứ tự.
- Recovery code one-time chỉ tạo session giới hạn để revoke/rebind, không mở quyền truy cập ứng dụng.
- Có kiểm thử tự động, manual MetaMask/testnet, reconciliation và tài liệu threat model trung thực.

Phạm vi v1 không gồm WalletConnect, hardware wallet, MetaMask Snap, social recovery hoặc Groth16 verifier on-chain.

## 2. Cơ sở lý thuyết

### Chương 1. Xác thực, ví và zero-knowledge proof

1. Xác thực đa nhân tố và ranh giới độc lập factor.
2. TOTP RFC 6238, timestep 30 giây và không gian mã sáu chữ số.
3. EIP-1193 provider và SIWE/EIP-4361.
4. Mã hóa khóa công khai `x25519-xsalsa20-poly1305` và giới hạn API MetaMask legacy/deprecated.
5. Commitment, Merkle tree, nullifier và Groth16.
6. Blockchain registry, transaction receipt, finality và reconciliation.

## 3. Phân tích và thiết kế

### Chương 2. Kiến trúc hệ thống

#### 2.1. Luồng enrollment

```text
Connect/switch MetaMask chain 300
→ SIWE bind
→ random ZK secret + commitment
→ TOTP QR + tree 256 bước
→ TOTP confirmation
→ hai enrollment proofs
→ encrypt bundle
→ MetaMask register commitment/root
→ API receipt/state reconcile
→ active đồng thời
```

#### 2.2. Luồng authentication

Cả wallet-direct và email/password-started đều thực hiện:

```text
wallet ownership → decrypt bundle → ZKPass proof
→ TOTP input/zkAuth proof → application session
```

Email/password không thay thế hai proof. API không chấp nhận zkAuth trước ZKPass và refresh timestep sau ZKPass để xử lý biên 30 giây.

#### 2.3. Credential bundle

Bundle version 1 chứa wallet address, ZK secret field element, zkAuth tree/root/base timestep. Bundle không chứa TOTP generator secret. Ciphertext/scheme/version lưu trong `WalletCredentialBundle`; plaintext và witness chỉ tồn tại trong browser memory trong lúc proving.

Không còn passphrase input, PBKDF2, stub-proof switch hoặc plaintext/secret tree trong `localStorage`.

#### 2.4. Dữ liệu và state machine

- `WalletBinding`: một wallet duy nhất cho user, address duy nhất hệ thống, trạng thái pending/active/recovery/revoked.
- `WalletCredentialBundle`: ciphertext và crypto metadata.
- `Factor`: binding, chain tx/retry state, public commitment/root.
- Challenge/token: nonce one-time, TTL năm phút, attempt/rate limit, purpose/IP/User-Agent/chain binding.
- Recovery code hash: tám mã, hiển thị một lần, tiêu thụ nguyên tử.

#### 2.5. Blockchain

- `CommitmentRegistry`: state `(wallet, commitment)`, wallet tự register/revoke, owner emergency revoke.
- `MerkleRootRegistry`: state `(wallet, root)` với cùng ownership model.
- `AuthAuditTrail`: service wallet neo event hash, không có email plaintext.
- API không gửi transaction factor thông thường; chỉ đọc receipt/state và reconcile.

ABI wallet-scoped yêu cầu deploy contract mới. Deployment/tx pre-wallet không chứng minh kiến trúc này.

#### 2.6. Recovery

Email/password + recovery code one-time cấp token scope `wallet:rebind`/setup. Token không gọi được API ứng dụng. Rebind phải revoke/reconcile factor cũ, xóa bundle cũ và enrollment lại. Mất cả ví và recovery material vẫn cần emergency operator; social recovery ngoài phạm vi.

## 4. Triển khai

### Chương 3. Hiện thực và đánh giá

1. TypeScript npm workspace: React/Vite, Express/Prisma, Hardhat/Solidity, circom/snarkjs.
2. MetaMask adapter: account/network events, SIWE signing, encrypt/decrypt và abort lifecycle.
3. Browser proof: random field secret, commitment, tree 256 bước và hai Groth16 proof.
4. API modules: wallet challenges, atomic enrollment, ordered auth, scoped recovery và reconcile.
5. Prisma migrations: wallet binding, bundle, factor chain state và recovery retry state.
6. Contract deployment: wallet-scoped registry ABI và audit trail.
7. Security controls: validation/body limits, rate limit, one-time token, fail-closed strict mode, sanitized logging.
8. Verification: lint, API/browser/contract/circuit tests, build và release preflight.

## 5. Kế hoạch kiểm thử và nghiệm thu

### 5.1. Tự động

- SIWE đúng/sai domain, URI, wallet, chain, expiry, purpose và replay.
- Bundle schema/size/ciphertext validation; API không trả ciphertext trước wallet proof.
- Hai enrollment proof bind đúng nonce/commitment/root/timestep.
- Ordered auth; wrong secret/TOTP/tree/wallet/reused proof đều fail.
- Recovery code one-time; recovery token không có quyền app.
- Account/network change và unmount hủy thao tác browser.
- Wallet self-register/revoke; wallet khác không revoke; owner emergency revoke.
- Timeout nhưng mined và retry không tạo factor/registration trùng.

Số test cuối chỉ ghi sau khi chạy toàn bộ command từ final HEAD; không tái sử dụng các snapshot 108/109/123/147.

### 5.2. Manual MetaMask/browser

Các mục sau hiện `PENDING MANUAL` cho ABI wallet-scoped:

- QR scan Google Authenticator và TOTP đúng/sai.
- Hai proof không crash browser; thời gian proving và chi phí CPU/RAM.
- Network không có ZK secret, TOTP secret/code, tree plaintext hoặc private key.
- Decrypt denial, wrong account/network và proof replay/order failure.
- Password-started và direct wallet login đều cần hai proof.
- Recovery/rebind và mất ví.

### 5.3. Manual testnet strict

Các mục sau hiện `PENDING MANUAL`: contract address mới, register/revoke/audit tx hash, explorer screenshot, receipt/block/gas, owner đúng wallet, `/blockchain/status` chain 300/block thật và timeout/retry reconciliation.

## 6. Migration/deployment runbook

1. Revoke factor legacy và xác nhận inactive on-chain.
2. Backup database; chạy `npm run db:generate` và `npm run db:migrate`.
3. Chuẩn bị ví testnet/faucet; giữ private key trong `.env` git-ignore.
4. Chạy `npm run deploy:zksync -w apps/contracts`.
5. Copy public env từ deployment record mới, xác minh ABI/address, bật strict chain 300 và real proofs.
6. Chạy full automated suite, enrollment/login/recovery/reconcile thật và lưu evidence mới.

## 7. Hạn chế và threat model

- Một MetaMask key mở khóa cả ZK secret và tree; sau client compromise, attacker có thể brute-force mã TOTP sáu chữ số. Không mô tả đây là hai factor hoàn toàn độc lập trong tình huống đó.
- Tree 256 × 30 giây dùng khoảng 128 phút; hết epoch phải revoke/enroll lại vì API không lưu TOTP generator secret.
- API encryption của MetaMask là legacy/deprecated và chỉ phù hợp prototype desktop đã chốt.
- Groth16 verifier nằm ở API; contract chỉ quản lý ownership/public state và audit hash.
- WASM/zkey và browser proving có kích thước/chi phí đáng kể; cần benchmark thật trước production.
- Testnet/RPC/faucet/explorer không có SLA production. Strict mode phải fail closed; simulated mode phải được ghi nhãn rõ.

## 8. Tài liệu tham khảo

1. NIST SP 800-63B-4, Digital Identity Guidelines.
2. RFC 6238, Time-Based One-Time Password Algorithm.
3. EIP-1193, Ethereum Provider JavaScript API.
4. EIP-4361, Sign-In with Ethereum.
5. circom và snarkjs documentation.
6. Solidity security considerations.
7. MetaMask wallet API documentation (encryption methods và deprecation status).
