# Ranh giới on-chain / off-chain của các ZK factor độc lập

Tài liệu này mô tả ranh giới hiện tại của hệ thống. Tài khoản bắt đầu bằng email/password; MetaMask chỉ được dùng để ràng buộc các ZK factor tùy chọn với registry on-chain.

## Luồng xác thực

```text
email/password registration
  -> password login
     -> không có ZK factor active: application session (1/1)
     -> có ZK factor active: chọn ZKPass HOẶC zkAuth
        -> login SIWE + MetaMask eth_decrypt
        -> một Groth16 proof theo factor đã chọn
        -> application session
```

Đăng ký không yêu cầu MetaMask, ví, hay ZK factor. Nếu tài khoản có factor ZK đang active, password đúng tạo ra màn hình chọn factor và challenge ngắn hạn. Người dùng chọn đúng một factor ZKPass hoặc zkAuth; không có luồng ZKPass rồi mới tới zkAuth, và không yêu cầu hoàn thành đồng thời cả hai proof.

## Ràng buộc MetaMask

Enroll, revoke, xoay epoch (khi cần) và mỗi lần dùng ZK factor đều có SIWE wallet proof một lần, được ràng buộc với user, địa chỉ ví, IP/User-Agent, mục đích (`enroll`, `revoke`, `rotate`, hoặc `login`), MFA challenge và TTL.

- Factor đầu tiên tạo `WalletBinding` cho một địa chỉ MetaMask duy nhất của tài khoản.
- Factor thứ hai phải dùng cùng địa chỉ đã bind; địa chỉ khác bị từ chối.
- Revoke kiểm tra lại cùng binding và chỉ thu hồi factor được chọn. Revoke ZKPass và revoke zkAuth là độc lập.
- Không hỗ trợ luồng rebind ví trực tiếp giữ nguyên factor cũ (`POST /v1/auth/recovery/start` và `/rebind` trả `404`). Khi mất ví đã bind, người dùng dùng recovery code một lần qua `POST /v1/auth/recovery/reset-factors` để thu hồi toàn bộ ZK factor và `WalletBinding` mà không cấp session, sau đó đăng nhập lại bằng password và enroll ví mới.

## Dữ liệu on-chain

### CommitmentRegistry (ZKPass)

- Lưu commitment theo `(wallet, commitment)`.
- `register` lưu bản ghi dưới `msg.sender`; contract không biết đến `WalletBinding` của API và không tự kiểm tra binding đó.
- API chỉ chấp nhận enroll/revoke sau khi kiểm tra SIWE wallet proof khớp `WalletBinding`; đây là policy ở tầng ứng dụng, không phải quyền hạn do contract enforce.
- `revoke` cho phép ví của bản ghi hoặc contract owner thu hồi commitment của bất kỳ ví nào. Owner là quyền quản trị on-chain (đồng thời được API dùng best-effort khi reset factor bằng recovery code), không phải luồng rebind ví.
- Event chỉ chứa địa chỉ ví và public commitment/UID hash; không chứa email plaintext, passphrase, hay ZK secret.

### MerkleRootRegistry (zkAuth)

- Lưu root theo `(wallet, root)`.
- Registry giữ **root neo của factor** — root epoch 0, ghi đúng một lần bằng `setRoot` lúc enroll (`zkAuthAnchorRoot`). Xoay epoch không ghi thêm lên chain; root của các epoch sau chỉ tồn tại trong database của API và được bảo đảm bằng continuity proof.
- `setRoot` lưu root dưới `msg.sender`; tương tự `CommitmentRegistry`, registry không có thông tin `WalletBinding` của API.
- API enforce SIWE proof và `WalletBinding` cho enroll/revoke, còn `revokeRoot` trên contract cho phép ví của bản ghi hoặc contract owner thu hồi root của bất kỳ ví nào.
- Không lưu TOTP secret, mã TOTP, leaf, tree, hay proof witness.

### AuthAuditTrail

- Neo event hash và metadata công khai cho kiểm toán (audit).
- Không phải nơi verify toàn bộ Groth16 proof và không thay thế factor registry.
- Ba đường cùng gọi anchor: gửi fire-and-forget lúc tạo event, interval worker, và route reconcile của admin. API lease row trước khi gửi transaction bằng một CAS `updateMany` đẩy `nextAnchorAttemptAt` lên 5 phút, nên reconcile không nhặt lại row đang chờ receipt. Lease nằm ở database (không ở process), nên chặn được cả trường hợp nhiều instance. Revert `"already anchored"` của contract còn lại là lớp bảo vệ cuối cùng.

## Dữ liệu API và trình duyệt

| Nơi lưu trữ | Dữ liệu và trách nhiệm |
| --- | --- |
| API / Database | Password hash, session, `WalletBinding`, public commitment/root, root epoch hiện tại + cửa sổ grace của root cũ (zkAuth), factor lifecycle, ciphertext envelope riêng của từng factor, receipt/transaction metadata, reset-OTP hash, recovery-code hash, và audit event. |
| On-chain | Wallet-scoped ZKPass commitment hoặc zkAuth anchor root (root lúc enroll), và audit anchor công khai. |
| Browser / MetaMask | MetaMask private key, ZKPass UID/secret đã giải mã, zkAuth tree/TOTP material đã giải mã, plaintext witness, và dữ liệu proving tạm thời. |

ZKPass UID do API sinh ngẫu nhiên, còn ZK secret do browser sinh bằng CSPRNG. ZKPass payload và zkAuth tree payload được mã hóa riêng cho public encryption key của MetaMask (`x25519-xsalsa20-poly1305`); API chỉ lưu ciphertext. Khi đăng nhập, SIWE xác nhận đúng wallet binding, sau đó `eth_decrypt` mở đúng payload trong bộ nhớ để tạo proof. Không có passphrase fallback và không lưu plaintext tree trong `localStorage`.

## Enroll và revoke factor

`GET /v1/factors/enrollment/metadata` là endpoint đã xác thực và chỉ trả public enrollment metadata: `chainId`, có cần client transaction hay không, và trong strict mode là địa chỉ registry tương ứng.

Trong strict mode, browser thực hiện đúng một luồng theo factor:

1. Lấy authenticated public enrollment metadata.
2. Lấy MetaMask enrollment proof cho địa chỉ đã bind (hoặc tạo binding ở factor đầu tiên).
3. Gửi một giao dịch registry cho factor được chọn: `register` commitment cho ZKPass hoặc `setRoot` cho zkAuth.
4. Chờ receipt thành công trong browser, gửi transaction hash cùng request enroll; API kiểm tra receipt, sender, registry đích, calldata và trạng thái on-chain trước khi kích hoạt factor. zkAuth sau đó cần proof xác nhận riêng.

Browser không gọi endpoint `blockchain/status` để quyết định enrollment. Metadata công khai đã xác thực và receipt của giao dịch registry tương ứng là đầu vào chính thức của luồng này.

## Password reset và Recovery code

- **Password reset:** Request reset không tiết lộ email có tồn tại hay không. Với tài khoản tồn tại, API lưu hash của OTP một lần có hạn; confirm hợp lệ sẽ đổi password và thu hồi mọi session đang active, nhưng không thay đổi hay bypass ZK factor. Response luôn là `{ status: "accepted" }` và UI không hiển thị OTP. API terminal chỉ log development OTP kèm email đã che khi chạy qua `npm run dev`; `npm start` và production không log.
- **Recovery code (cứu tài khoản khóa MFA / mất ví):** Khi enroll ZKPass hoặc zkAuth, hệ thống cấp 8 recovery code một lần (có thể tạo lại khi đã đăng nhập qua `POST /v1/factors/recovery-codes/regenerate`). Khi mất ví hoặc không giải mã được envelope, người dùng dùng 1 recovery code cùng MFA challenge đang chờ qua `POST /v1/auth/recovery/reset-factors` để thu hồi toàn bộ ZK factor, xóa envelope, gỡ `WalletBinding`, thu hồi session và best-effort revoke state on-chain. Endpoint cố tình **không cấp session** nên không phải đường tắt vượt qua MFA.

## Giới hạn bảo mật

- MetaMask và browser là ranh giới cho private key và plaintext ZK payload. API nhận ciphertext nhưng không nhận secret/tree đã giải mã.
- `eth_getEncryptionPublicKey` và `eth_decrypt` là RPC MetaMask đã deprecated; prototype fail closed nếu ví không hỗ trợ.
- Groth16 được verify ở API; registry on-chain quản lý quyền sở hữu commitment/root công khai, không phải verifier trustless của toàn bộ proof.
- Browser proving tải WASM/zkey lớn và tốn CPU/RAM; cần benchmark trên thiết bị mục tiêu.
- Mất ví đã bind không thể giải mã envelope cũ. Đường ra duy nhất là `POST /v1/auth/recovery/reset-factors`: recovery code thu hồi mọi ZK factor và `WalletBinding`, sau đó user đăng nhập lại bằng password và enroll ví mới.
- Challenge và wallet proof được bind vào cặp `(IP, User-Agent)` qua SHA-256. Cả hai giá trị đều do client gửi và có thể bị giả mạo nếu attacker ở cùng vị trí mạng, nên ràng buộc này chỉ chặn replay từ một client **khác**. Mọi module dùng chung một helper (`apps/api/src/request-context.ts`) với placeholder `"unknown"`.
- API không gọi `app.set("trust proxy")`. Đặt sau reverse proxy thì `req.ip` là địa chỉ của proxy, nên rate-limit bucket và context hash gom về một giá trị cho mỗi proxy. **Cố ý không sửa mặc định:** bật trust proxy sai số hop khiến client tự giả mạo `X-Forwarded-For` để vừa né rate limit vừa đầu độc context binding; giá trị đúng phụ thuộc từng cấu hình triển khai cụ thể.
- `NODE_ENV=production` mà thiếu `REDIS_URL` vẫn chạy tiếp bằng store in-memory thay vì fail closed. **Cố ý giữ cho bản demo đơn instance:** rate limit, wallet challenge và state single-use của proof/nonce khi đó chỉ tồn tại trong từng process — nhiều instance sẽ không chia sẻ và restart sẽ mất.
- Access token và refresh token đã tách key: khi không đặt `REFRESH_JWT_SECRET`, API tự derive `sha256(JWT_SECRET + ":refresh")` thay vì dùng lại `JWT_SECRET`.

## Checklist triển khai strict mode

1. Deploy `CommitmentRegistry`, `MerkleRootRegistry`, và `AuthAuditTrail` trên mạng cấu hình (zkSync Era Sepolia, chainId `300`).
2. Đặt địa chỉ contract công khai, `RPC_URL`, `PRIVATE_KEY`, `BLOCKCHAIN_MODE=strict`, `ZKPASS_PROOF_MODE=real` trong `apps/api/.env` (được git-ignore); không commit private key.
3. Tạo và đăng nhập tài khoản chỉ bằng password.
4. Enroll từng ZK factor tùy chọn với địa chỉ MetaMask đã bind, xác nhận đúng registry transaction và receipt của factor đó, đồng thời lưu lại 8 recovery code.
5. Kiểm thử password-only login, factor picker, one-factor ZKPass login, one-factor zkAuth login, revoke độc lập từng factor, và luồng `POST /v1/auth/recovery/reset-factors`.
