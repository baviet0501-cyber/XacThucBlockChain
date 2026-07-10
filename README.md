# Blockchain MFA

Nguyên mẫu MFA kết hợp MetaMask, Groth16 và zkSync Era Sepolia. Phiên bản hiện tại dùng một **credential bundle gắn với ví** để thực hiện tuần tự hai bằng chứng ZKPass và zkAuth trước khi cấp session ứng dụng.

## Kiến trúc hiện tại

```text
MetaMask ownership (SIWE, nonce một lần)
→ MetaMask giải mã credential bundle
→ Groth16 ZKPass proof
→ nhập Google Authenticator TOTP
→ Groth16 zkAuth proof
→ access/refresh session
```

- Phạm vi v1: MetaMask extension desktop trên zkSync Era Sepolia, `chainId=300`.
- Browser sinh ngẫu nhiên ZK secret 256-bit rồi ánh xạ hợp lệ vào field của circuit. Không còn ZKPass passphrase, PBKDF2 hay stub-proof switch trong luồng web.
- Bundle v1 chứa địa chỉ ví, ZK secret, zkAuth tree/root/base timestep. Bundle được MetaMask mã hóa bằng `x25519-xsalsa20-poly1305`; API chỉ lưu ciphertext và metadata phiên bản.
- TOTP generator secret chỉ dùng trong memory để dựng QR và cây 256 bước. Nó không nằm trong bundle, database hay request API.
- Plaintext bundle chỉ tồn tại trong memory khi enroll/prove. Không lưu ZK secret hoặc zkAuth tree vào `localStorage`.
- Login trực tiếp bằng MetaMask và login bắt đầu bằng email/password đều phải hoàn thành đúng thứ tự ZKPass → zkAuth. Proof/challenge bind user, wallet, purpose, chain, IP/User-Agent, nonce và TTL; không thể đảo thứ tự hoặc replay.
- Email/password cộng recovery code chỉ cấp token giới hạn cho `wallet:rebind`; token này không phải session ứng dụng.

> MetaMask đã đánh dấu `eth_getEncryptionPublicKey` và `eth_decrypt` là API encryption legacy/deprecated. Thiết kế này phù hợp phạm vi prototype desktop đã chốt, nhưng production cần lộ trình thay thế (ví dụ MetaMask Snap hoặc cơ chế key-wrapping được audit).

## Ranh giới bảo mật

API không được nhận private key ví, ZK secret, TOTP secret, TOTP code, plaintext tree hoặc proof witness. API nhận ciphertext bundle, public values, proof và tx hash; ciphertext chỉ được trả sau khi wallet proof hợp lệ.

Bundle được một ví mở khóa cho cả ZKPass secret và zkAuth tree. Vì vậy đây không phải hai factor hoàn toàn độc lập sau khi client/ví đã bị chiếm. Nếu attacker giải mã được tree, không gian TOTP sáu chữ số có thể bị brute-force offline. Circuit zkAuth chứng minh leaf thuộc cây đã chuẩn bị; circuit không tự tính HMAC-SHA1/TOTP từ generator secret.

Cây có 256 timestep, mỗi bước 30 giây, tương đương khoảng 2 giờ 8 phút. Hết epoch phải revoke và enroll lại vì server không lưu TOTP secret để tự rotate.

## Cấu trúc workspace

- `apps/api`: Express, Prisma, SIWE/wallet challenges, enrollment/login/recovery state machine và Groth16 verification.
- `apps/web`: React/Vite, MetaMask adapter, bundle crypto, wizard `/enroll/wallet-mfa` và ordered login.
- `apps/contracts`: Hardhat/Solidity registries wallet-scoped và audit trail.
- `packages/shared`: request/response contracts dùng chung.
- `zkp`: circuit, WASM, proving key và verification key.

## Cài đặt phát triển

Yêu cầu Node.js 20+, PostgreSQL 14+, MetaMask desktop và (để strict test) ví có native token trên zkSync Era Sepolia.

```bash
npm install
cp apps/api/.env.example apps/api/.env
npm run db:generate
npm run db:migrate
npm run dev
```

Không commit `.env`, private key, mnemonic, recovery code hoặc plaintext credential bundle.

## API wallet-bound chính

| Endpoint | Vai trò |
| --- | --- |
| `POST /v1/wallet/challenges` | Tạo SIWE challenge `bind`, `login` hoặc `rebind` cho chain 300 |
| `POST /v1/wallet/challenges/verify` | Verify domain, URI, address, chain, nonce, expiry và signature; cấp wallet-proof token ngắn hạn |
| `POST /v1/factors/wallet-mfa/enroll/challenge` | Cấp hai enrollment nonce |
| `POST /v1/factors/wallet-mfa/enroll/prepare` | Verify hai proof, lưu ciphertext và tạo binding/factors pending |
| `POST /v1/factors/wallet-mfa/enroll/complete` | Đọc receipt/state và chỉ active khi cả hai đăng ký thuộc đúng wallet |
| `POST /v1/auth/wallet/start` | Mở ordered flow và trả ciphertext sau wallet proof |
| `POST /v1/auth/wallet/verify-zkpass` | Chuyển `awaiting_zkpass` → `awaiting_zkauth` |
| `POST /v1/auth/wallet/verify-zkauth` | Verify proof cuối rồi mới cấp session |
| `POST /v1/auth/recovery/start` | Email/password + recovery code dùng một lần; cấp recovery token giới hạn |
| `POST /v1/auth/recovery/rebind` | Thu hồi binding/factors cũ và mở enrollment ví mới |

Các route enroll web cũ redirect về `/enroll/wallet-mfa`. Legacy single-factor API không được dùng để bypass ordered wallet authentication.

## Smart contracts

- `CommitmentRegistry`: wallet tự register/revoke commitment; trạng thái được scope theo `(wallet, commitment)`.
- `MerkleRootRegistry`: wallet tự set/revoke root; trạng thái được scope theo `(wallet, root)`.
- `AuthAuditTrail`: service wallet neo hash audit; không ghi email plaintext.

ABI wallet-scoped đã thay đổi và **bắt buộc deploy contract mới**. Các address trong deployment record cũ có thể thuộc ABI pre-wallet; không được dùng làm bằng chứng cho phiên bản này cho tới khi redeploy và xác minh explorer.

## Migration và strict testnet runbook

1. Thu hồi các factor legacy và xác nhận trạng thái on-chain cũ đã inactive.
2. Backup database, chạy `npm run db:generate` và `npm run db:migrate` để áp dụng các migration wallet binding/recovery.
3. Chuẩn bị ví deploy riêng, faucet native token, `RPC_URL` và `PRIVATE_KEY` trong file `.env` bị git-ignore.
4. Chạy `npm run deploy:zksync -w apps/contracts`.
5. Kiểm tra deployment record mới thực sự dùng ABI wallet-scoped; copy các biến công khai từ `apps/contracts/deployments/<network>.api.env` vào API/Web. Không copy private key.
6. Bật `BLOCKCHAIN_MODE=strict`, `CHAIN_ID=300`, real-proof mode và khởi động lại API/Web.
7. Enroll bằng MetaMask, ký hai transaction register, kiểm tra receipt `success`, owner đúng wallet và explorer chain 300.
8. Test timeout/retry/reconciliation, revoke/rebind và `/v1/blockchain/status` trước khi coi deployment hoàn tất.

## Kiểm thử

```bash
npm run lint
npm run test
npm run test:browser
npm run test:contracts
npm run zk:test:zkauth
npm run build
npm run release:preflight
```

Số liệu và trạng thái manual nằm trong `docs/test-results-2026-07-05.md`. Không suy diễn test tự động thành bằng chứng MetaMask/testnet thật.

Browser Groth16 tải WASM/zkey lớn và proving tốn CPU/RAM; bundle/chunk ZK vẫn là giới hạn cần benchmark trên máy demo và thiết bị mục tiêu. Thời gian proving, gas, tx hash và explorer screenshot phải lấy từ lần chạy manual mới với ABI wallet-scoped.
