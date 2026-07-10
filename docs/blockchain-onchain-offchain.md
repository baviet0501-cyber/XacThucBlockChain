# Ranh giới on-chain/off-chain của Wallet-bound MFA

## Luồng tin cậy

```text
MetaMask/SIWE ownership
  → decrypt bundle trong browser
  → ZKPass Groth16 proof
  → zkAuth Groth16 proof + TOTP hiện tại
  → API session

MetaMask transactions
  → wallet-scoped commitment/root registries
API/service wallet
  → receipt/state verification + audit anchor/emergency recovery
```

## Dữ liệu on-chain

### CommitmentRegistry

- Lưu trạng thái commitment ZKPass theo `(wallet, commitment)`.
- Wallet tự register/revoke dữ liệu của chính mình; wallet khác không được revoke.
- Contract owner chỉ dùng emergency revoke sau recovery đã xác minh.
- Event chứa wallet, commitment/uid hash công khai và trạng thái; không chứa email plaintext hoặc ZK secret.

### MerkleRootRegistry

- Lưu trạng thái zkAuth root theo `(wallet, root)`.
- Wallet tự set/revoke root; wallet khác không được revoke.
- Owner có emergency revoke với cùng ranh giới recovery.
- Không lưu TOTP generator secret, mã TOTP, leaf, tree hoặc proof witness.

### AuthAuditTrail

- Neo event hash/public metadata phục vụ kiểm toán.
- Service wallet có thể gửi audit transaction; API reconcile `queued/failed` bằng RPC.
- Không coi audit anchor là nơi verify toàn bộ Groth16 proof.

ABI registry wallet-scoped khác ABI pre-wallet. Các tracked testnet address cũ không phải bằng chứng tương thích; phải deploy lại và ghi địa chỉ/tx mới.

## Dữ liệu API/database

- `WalletBinding`: user ↔ wallet duy nhất, address duy nhất toàn hệ thống, trạng thái vòng đời.
- `WalletCredentialBundle`: ciphertext, scheme/version và binding. API không có khóa giải mã.
- `Factor`: public commitment/root, `walletBindingId`, chain lifecycle và tx hash/reconcile metadata.
- Challenge/flow: nonce một lần, TTL, attempt/rate limit, user/wallet/purpose/chain/IP/User-Agent binding.
- Session, recovery-code hash, audit event và receipt metadata.
- Verification keys/public circuit data cần để API verify Groth16.

API không nhận plaintext ZK secret, TOTP generator secret, mã TOTP, plaintext tree, proof witness hay private key ví. Ciphertext đầy đủ/signature/proof witness không được log.

## Dữ liệu chỉ ở browser/MetaMask

- MetaMask account và private key (private key không rời extension).
- ZK secret 256-bit ngẫu nhiên, ánh xạ vào field của circuit.
- TOTP generator secret trong thời gian dựng QR/tree; không đưa vào bundle.
- Plaintext credential bundle và zkAuth tree trong memory lúc enroll/login/proving.
- Sáu chữ số TOTP người dùng nhập.
- Groth16 witness và intermediate proving data.

Bundle v1 chứa wallet address, ZK secret, zkAuth tree/root/base timestep; được mã hóa bằng MetaMask `x25519-xsalsa20-poly1305`. Không có passphrase, PBKDF2 hoặc plaintext tree/secret trong `localStorage`.

## Enrollment atomic và reconciliation

1. SIWE `bind` chứng minh wallet ownership trên chain 300.
2. Browser tạo secret/tree, hai proof và ciphertext.
3. API verify proof rồi tạo binding/factors `pending`; chưa cấp trạng thái active.
4. MetaMask ký register commitment và set root.
5. API tự đọc receipt/state RPC, kiểm tra receipt thành công, target contract và owner trùng binding.
6. Chỉ khi cả hai chain state đúng, hai factor mới active đồng thời.

Nếu request timeout nhưng transaction đã mined, complete/reconcile phải nhận ra state hiện hữu và activate idempotently. Nếu receipt thiếu/thất bại hoặc owner/state sai, factor vẫn pending/retryable; retry không tạo factor hay registration thứ hai.

## Authentication và recovery

Cả wallet-direct và email/password-started login đều theo state machine:

```text
awaiting_zkpass → awaiting_zkauth → authenticated
```

Nonce/nullifier/timestep bind riêng với flow. API refresh timestep sau ZKPass để tránh lỗi qua biên 30 giây; zkAuth proof vẫn phải khớp leaf trong tree 256 bước.

Email/password + recovery code one-time chỉ cấp scope `wallet:rebind`/setup. Token recovery không phải access token ứng dụng. Rebind revoke/reconcile factor/bundle cũ rồi bắt buộc enrollment lại với ví mới. Prototype vẫn phụ thuộc emergency operator/service-wallet khi người dùng mất ví; social recovery và hardware wallet ngoài phạm vi.

## Hạn chế bảo mật

- MetaMask encryption RPC đang là API legacy/deprecated, giới hạn ở MetaMask desktop v1.
- Một ví mở khóa cả ZK secret và tree. Sau client compromise/decrypt, attacker có thể brute-force không gian TOTP sáu chữ số; không tuyên bố hai factor độc lập hoàn toàn trong mô hình này.
- Tree 256 bước × 30 giây chỉ dùng khoảng 128 phút; hết epoch phải revoke/enroll lại vì server không giữ TOTP secret để rotate.
- Groth16 verify ở API, không phải trustless on-chain verifier. Registry chỉ quản lý public commitment/root và ownership.
- Browser proving cần tải WASM/zkey lớn và tốn CPU/RAM; phải benchmark kích thước bundle, wall time và thiết bị thật.

## Deployment strict

1. Revoke/xác nhận inactive mọi factor legacy.
2. Áp dụng Prisma migrations wallet binding/recovery.
3. Deploy ABI mới bằng `npm run deploy:zksync -w apps/contracts` trên chain 300.
4. Copy public env từ deployment record mới; không commit private key/`.env`.
5. Bật `BLOCKCHAIN_MODE=strict` và real proofs.
6. Xác minh receipt/explorer cho register, revoke, audit; kiểm tra `/blockchain/status` trả RPC chain/block thật.
7. Manual test timeout/retry và DB/on-chain reconciliation trước khi release.

Mọi contract address, tx hash, explorer screenshot và gas cho ABI mới hiện là `PENDING MANUAL` cho tới khi chạy quy trình trên.
