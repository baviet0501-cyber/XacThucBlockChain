# Đề cương: Blockchain MFA với ZKPass và zkAuth độc lập

## 1. Mục tiêu và phạm vi

Xây dựng nguyên mẫu xác thực cho tài khoản email/password với các factor ZK tùy chọn. Đăng ký không yêu cầu MetaMask hay ZK factor. MetaMask chỉ tạo một ràng buộc wallet cho việc enroll và revoke ZKPass hoặc zkAuth trên registry on-chain.

Mục tiêu cụ thể:

- Tài khoản không có ZK factor active đăng nhập bằng password và nhận session `1/1`.
- Tài khoản có factor active chọn đúng một protocol khi đăng nhập: ZKPass hoặc zkAuth; không có thứ tự hay chuỗi hai proof.
- Factor đầu tiên tạo `WalletBinding`; factor thứ hai và mọi revoke phải chứng minh cùng địa chỉ MetaMask đã bind.
- ZKPass dùng UID opaque do API sinh và secret ngẫu nhiên do browser sinh. ZKPass payload và zkAuth tree được mã hóa riêng bằng MetaMask; API chỉ lưu ciphertext.
- Strict mode dùng metadata enroll công khai đã xác thực, một giao dịch registry theo factor, và receipt trước khi API xác nhận state.
- Password reset dùng OTP một lần; không còn wallet recovery, recovery code, hay rebind route.
- Có kiểm thử tự động, manual MetaMask/testnet, reconciliation, và tài liệu threat model trung thực.

Phạm vi v1 không gồm WalletConnect, hardware wallet, MetaMask Snap, social recovery, hoặc Groth16 verifier on-chain.

## 2. Cơ sở lý thuyết

1. Xác thực password, session assurance, và factor độc lập.
2. TOTP RFC 6238, timestep 30 giây, Merkle tree, và Groth16.
3. EIP-1193 provider và SIWE/EIP-4361 cho wallet proof một lần.
4. Commitment, Merkle root, transaction receipt, finality, và reconciliation.
5. Ranh giới client/API/on-chain cho secret, public input, và quyền quản trị contract.

## 3. Phân tích và thiết kế

### 3.1. Luồng đăng ký và đăng nhập

```text
email/password registration
  -> password login
     -> không có factor active: application session (1/1)
     -> có ZK factor active: chọn ZKPass OR zkAuth
        -> một proof theo factor đã chọn
        -> application session
```

Password đúng không bypass factor active, nhưng cũng không yêu cầu cả ZKPass và zkAuth. Challenge login chỉ được hoàn thành với factor đã chọn.

### 3.2. Enroll và revoke factor

```text
authenticated user
  -> authenticated enrollment metadata
  -> MetaMask SIWE proof (enroll, revoke hoặc login)
  -> MetaMask eth_decrypt cho factor được chọn
  -> ZKPass: register commitment OR zkAuth: set Merkle root
  -> transaction receipt + API validation
  -> factor-specific active/revoked state
```

- `WalletBinding` là policy của API: factor đầu tiên tạo binding, factor sau phải dùng cùng address, và revoke phải dùng fresh proof của address đó.
- Trong strict mode, browser lấy `GET /v1/factors/enrollment/metadata`, ký một giao dịch registry cho factor đang enroll, chờ receipt, rồi gửi transaction hash đến API.
- ZKPass dùng `CommitmentRegistry.register`; zkAuth dùng `MerkleRootRegistry.setRoot` và một proof xác nhận riêng sau enroll.
- Revoke một factor không revoke factor còn lại.

### 3.3. Ranh giới API và contract

- API/database giữ password hash, session, `WalletBinding`, public commitment/root, factor lifecycle, receipt metadata, reset-OTP hash, và audit event.
- Browser/MetaMask giữ private key, plaintext ZKPass UID/secret, zkAuth tree/TOTP material, witness, và dữ liệu proving tạm thời; API chỉ giữ ciphertext.
- Registry chỉ key dữ liệu theo wallet caller (`msg.sender`) và không biết `WalletBinding`. API mới enforce SIWE proof và binding cho action của người dùng.
- `CommitmentRegistry.revoke` và `MerkleRootRegistry.revokeRoot` cho phép wallet của record hoặc contract owner revoke một record của bất kỳ wallet nào. Owner authority là quyền quản trị on-chain, không phải recovery/rebind.
- `AuthAuditTrail` neo public audit hash; không thay thế Groth16 verification ở API.

### 3.4. Password reset

`POST /v1/auth/password-reset/request` không tiết lộ email có tồn tại hay không. Với account tồn tại, API tạo OTP hash một lần có hạn; confirm hợp lệ đổi password và revoke session đang active nhưng không thay đổi factor hoặc wallet binding.

Response luôn là `{ status: "accepted" }` và UI không hiển thị OTP. Với account tồn tại, API terminal chỉ log development OTP kèm email đã mask khi API chạy qua `npm run dev`; `npm start`, npm lifecycle không đặt hoặc không phải development, account không tồn tại, và production đều không log. Sau này Supabase hoặc email provider sẽ phụ trách delivery và provider-side delivery/storage boundary. `POST /v1/auth/recovery/start` và `POST /v1/auth/recovery/rebind` bị loại bỏ và trả `404`.

## 4. Triển khai

1. TypeScript npm workspace: React/Vite, Express/Prisma, Hardhat/Solidity, circom/snarkjs.
2. Browser: password login/factor picker, SIWE + MetaMask decrypt, ZKPass generated-secret proof, zkAuth encrypted tree/QR/proof, và password-reset UI.
3. API: password auth, OTP reset, wallet challenge, independent factor enroll/revoke, receipt validation, và ZK verification.
4. Contracts: wallet-scoped commitment/root registries và audit trail.
5. Security controls: schema validation, body limits, rate limit, one-time token, fail-closed strict mode, và sanitized logging.

## 5. Kế hoạch kiểm thử và nghiệm thu

### 5.1. Tự động

- Password-only registration và login tạo session `1/1`.
- Login có factor active trả factor picker; mỗi lần verify chỉ chấp nhận một factor đã chọn.
- SIWE đúng/sai domain, URI, wallet, chain, expiry, purpose, request context, và replay.
- Factor đầu tiên bind wallet; factor sau hoặc revoke với wallet khác bị từ chối.
- Decrypted ZKPass secret và zkAuth tree không xuất hiện trong request API; ciphertext envelope được phép xuất hiện.
- ZKPass/zkAuth strict enrollment kiểm tra registry transaction và receipt riêng theo factor.
- Revoke độc lập từng factor; owner authority của registry được kiểm thử ở contract layer.
- Password reset OTP một lần, giới hạn attempt, không enumeration, revoke session, và recovery/rebind routes trả `404`.

### 5.2. Manual MetaMask/browser

Các mục `PENDING MANUAL` gồm: password-only login, factor picker, ZKPass-only login, zkAuth-only login, SIWE/decrypt prompts, QR scan, wrong wallet/TOTP/tree, account/network change, từng registry transaction/receipt, revoke độc lập, và password-reset OTP delivery.

### 5.3. Manual testnet strict

Ghi contract address, transaction hash, explorer screenshot, receipt/block/gas, public commitment/root, `revokedBy` khi revoke, và database/on-chain state. Không dùng transaction, recovery flow, hoặc ordered-two-proof evidence cũ để chứng minh thiết kế này.

## 6. Migration và deployment runbook

1. Chạy `npm run db:generate` và `npm run db:migrate` với backup database phù hợp.
2. Deploy registry và audit contract hiện tại; giữ private key trong `.env` git-ignore.
3. Copy public RPC/contract environment, bật strict mode và real proofs.
4. Tạo account chỉ bằng password, sau đó enroll từng factor tùy chọn với wallet đã bind.
5. Chạy lint, API/browser/contract/circuit tests, build, và manual strict evidence trước release.

## 7. Hạn chế và threat model

- Mất wallet đã bind không có rebind path trong prototype hiện tại.
- Ciphertext ZKPass và zkAuth được lưu trên API nhưng chỉ đúng MetaMask mới giải mã được; mất bound wallet không có rebind path trong phạm vi hiện tại.
- Tree zkAuth có 256 bước 30 giây; hết epoch thì xoay bằng continuity proof (không gas, không re-enroll), nhưng cần MetaMask có mặt để giải mã envelope.
- Groth16 verifier nằm ở API; registry on-chain chỉ quản lý public state và ownership.
- Browser WASM/zkey proving có chi phí bandwidth, CPU, và RAM đáng kể; cần benchmark thật trước production.
- Testnet/RPC/faucet/explorer không có SLA production. Strict mode phải fail closed; simulated mode phải được ghi nhãn rõ.

## 8. Tài liệu tham khảo

1. NIST SP 800-63B-4, Digital Identity Guidelines.
2. RFC 6238, Time-Based One-Time Password Algorithm.
3. EIP-1193, Ethereum Provider JavaScript API.
4. EIP-4361, Sign-In with Ethereum.
5. circom và snarkjs documentation.
6. Solidity security considerations.
