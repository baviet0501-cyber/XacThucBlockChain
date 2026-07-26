# Kiến trúc zkAuth: ZK-TOTP, Merkle tree và xoay root theo epoch

Tài liệu này mô tả cách zkAuth hoạt động trong dự án, ranh giới tin cậy giữa browser/MetaMask, API và blockchain, cùng cơ chế xoay Merkle root theo epoch để sử dụng lâu dài mà không phải quét lại QR.

> **Trạng thái:** Luồng đăng ký, tạo proof, payload v2 mã hóa bằng khóa MetaMask, xoay root chủ động, xoay root khi đăng nhập sau khi tree hết hạn, và grace period cấp database cho root cũ đã được triển khai. Blockchain neo **danh tính factor** (root lúc enroll — `zkAuthAnchorRoot`); xoay epoch là thao tác thuần API + ZK, không ghi chain, không tốn gas. Factor payload v1 cũ vẫn bắt buộc MFA nhưng cần revoke/re-enroll một lần để có khả năng rotation.

## 1. Mục tiêu bảo mật

zkAuth cho phép người dùng chứng minh rằng mã TOTP hiện tại thuộc tập mã đã cam kết bởi một Merkle root mà không gửi mã TOTP, TOTP secret hoặc Merkle path ở dạng plaintext cho API hay blockchain.

Các nguyên tắc chính:

- TOTP secret và witness tạo proof chỉ tồn tại ở phía người dùng.
- API chỉ lưu credential envelope đã mã hóa và không có khóa giải mã.
- Blockchain lưu **root neo của factor** (root epoch 0 lúc enroll), không lưu root của từng epoch sau đó.
- Groth16 proof được tạo trong browser và được API kiểm tra.
- Root neo của factor phải còn active trên registry on-chain; root epoch hiện tại là dữ liệu database và được bảo đảm bằng chuỗi ZK proof (continuity proof, mục 6.4).
- Mỗi proof phải gắn với challenge nonce và timestep cụ thể để không thể dùng lại cho challenge khác.

Blockchain không thay thế Authenticator và không sinh mã TOTP. Vai trò của blockchain là giữ **danh tính factor và thẩm quyền thu hồi** — hai thứ nhà vận hành không được phép tự quyết — dưới dạng cặp `(wallet, anchorRoot)` với trạng thái active/revoked có thể kiểm chứng.

## 2. QR và TOTP secret không tự hết hạn

QR chứa một URI dạng `otpauth://` trong đó có TOTP secret. Sau khi quét, ứng dụng Authenticator giữ secret đó và có thể sinh mã RFC 6238 mới sau mỗi 30 giây trong thời gian không giới hạn.

Vì vậy:

- QR không hết hạn sau 128 phút.
- TOTP secret không hết hạn sau 128 phút.
- Phần hết khả năng sử dụng là **Merkle tree hữu hạn đã tạo trước**.

Bản hiện tại tạo cây có độ sâu 8, tương ứng `2^8 = 256` mã TOTP liên tiếp:

```text
256 mã × 30 giây = 7.680 giây = 128 phút
```

Sau khoảng thời gian này, Authenticator vẫn sinh đúng mã từ cùng secret, nhưng mã mới không thuộc cây cũ nên browser không tìm được leaf và không thể tạo proof cho root cũ.

## 3. Thành phần và ranh giới dữ liệu

| Thành phần | Biết hoặc lưu | Không được biết hoặc lưu plaintext |
| --- | --- | --- |
| Authenticator | TOTP secret đã quét và mã TOTP hiện tại | Merkle tree, private key của ví |
| Browser | Secret trong lúc đăng ký; tree đã giải mã; mã người dùng nhập; witness và proof tạm thời | Không ghi secret/tree plaintext vào `localStorage` hoặc log |
| MetaMask | Private key của ví; khóa dùng để giải mã credential envelope | Không đưa private key cho ứng dụng |
| API/database | Public root, `baseStep`, trạng thái factor, ciphertext, receipt và challenge metadata | TOTP secret, mã TOTP, tree và witness đã giải mã |
| Blockchain | Wallet, root neo lúc enroll, trạng thái active/revoked và event công khai (không biết root của các epoch sau) | Secret, QR, mã TOTP, leaf list, tree, Merkle path hoặc Groth16 witness |

Credential envelope hiện dùng `x25519-xsalsa20-poly1305` và được mã hóa bằng public encryption key của tài khoản MetaMask đã bind. API lưu ciphertext nhưng không có khóa để giải mã nó.

## 4. Luồng hiện tại đã triển khai

### 4.1 Đăng ký zkAuth

```text
Browser                         MetaMask                API                 Blockchain
   |                               |                     |                       |
   |-- tạo TOTP secret ------------|                     |                       |
   |-- tạo QR cho Authenticator    |                     |                       |
   |-- sinh 256 mã tương lai       |                     |                       |
   |-- Poseidon(code, timestep)    |                     |                       |
   |-- xây Merkle tree/root        |                     |                       |
   |-- lấy encryption public key ->|                     |                       |
   |<- public key -----------------|                     |                       |
   |-- mã hóa tree thành envelope  |                     |                       |
   |-- ký/ủy quyền ví ------------>|                     |                       |
   |-- setRoot(root) ----------------------------------------------------------->|
   |<- receipt -----------------------------------------------------------------|
   |-- root + ciphertext + tx hash --------------------->|                       |
   |                               |                     |-- kiểm tra receipt --->|
   |-- nhập mã TOTP                |                     |                       |
   |-- tạo Groth16 proof           |                     |                       |
   |-- proof xác nhận factor --------------------------->|                       |
```

Chi tiết quan trọng:

1. Browser tạo secret bằng CSPRNG và tạo URI để người dùng quét một lần.
2. Browser sinh 256 mã cho các timestep liên tiếp bắt đầu từ `baseStep`.
3. Mỗi leaf là Poseidon hash của `(code, timestep)`; tree và root cũng được tính ở phía client.
4. Browser mã hóa `treeJson`, root và metadata cho public encryption key của MetaMask.
5. Ví đăng ký root bằng `MerkleRootRegistry.setRoot`.
6. API kiểm tra giao dịch, sender, contract đích, calldata và trạng thái root trước khi kích hoạt factor.
7. Một proof riêng xác nhận rằng Authenticator vừa quét có thể tạo mã thuộc tree.

Với enrollment mới, credential envelope payload v2 giữ `totpSecret`, tree và metadata epoch dưới dạng ciphertext mã hóa cho khóa MetaMask đã bind. Secret chỉ được giải mã trong browser khi tạo proof hoặc xoay epoch; API không thể giải mã. Factor payload v1 cũ vẫn dùng được để hoàn tất MFA trong phạm vi tree hiện có, nhưng phải revoke/re-enroll một lần trước khi có thể rotation.

### 4.2 Đăng nhập bằng zkAuth

```text
Password đúng
  -> API tạo MFA challenge ngắn hạn
  -> người dùng chọn zkAuth
  -> MetaMask ký SIWE cho challenge đăng nhập
  -> API trả credential envelope đã mã hóa
  -> MetaMask eth_decrypt trong browser
  -> người dùng nhập mã TOTP hiện tại
  -> browser tìm leaf Poseidon(code, timestep) trong tree
  -> browser tạo Merkle path và Groth16 proof
  -> API kiểm tra root, timestep, nonce và Groth16 proof
  -> API kiểm tra root NEO (zkAuthAnchorRoot) còn active on-chain, fail-closed
  -> challenge được hoàn thành và session được cấp
```

Private witness gồm mã TOTP và Merkle path. Public signals của circuit gồm:

- `proofBinding` — `Poseidon(root, timestep, nonce)`; trong mạch, signal này vẫn mang tên lịch sử `nullifier` (đổi tên signal sẽ phải sinh lại artifact), nhưng nó chỉ dẫn xuất từ **public input**, không chứa gì bí mật, nên **không phải nullifier** theo nghĩa thông thường và không dùng để chống chi tiêu hai lần.
- `root`
- `timestep`
- `nonce`

API đối chiếu `root`, `timestep` và `nonce` trong public signals với challenge được cấp; cả bốn signal phải là field element chuẩn tắc (thập phân, không số 0 dẫn đầu, < p) — snarkjs reduce mod p nên các biến thể alias phải bị chặn trước khi so sánh chuỗi. Chống dùng lại: nonce là ngẫu nhiên, ngắn hạn, chỉ dùng một lần; và sau mỗi lần verify thành công, bộ ba `(factor, root, timestep)` bị khóa trong store 10 phút — cùng một mã 6 số không thể tạo phiên thứ hai kể cả dưới một challenge mới. (Store không có thao tác set-if-absent nguyên tử; hai request trùng nhau tuyệt đối vẫn có thể cùng qua — hạn chế đã biết của prototype.)

### 4.3 Phần nào thực sự on-chain?

`MerkleRootRegistry` hiện lưu nhiều root theo cặp `(wallet, root)`. Contract có thể:

- thêm root mới bằng `setRoot(root)`;
- kiểm tra một root đang active;
- thu hồi root bằng `revokeRoot(wallet, root)`;
- phát event để audit.

Contract hiện tại **không có một root `immutable` duy nhất**, nhưng ứng dụng chỉ dùng nó cho **một root mỗi factor**: root epoch 0 được ghi đúng một lần bằng `setRoot` lúc enroll (root neo, cột `zkAuthAnchorRoot`) và thu hồi đúng một lần bằng `revokeRoot` khi revoke. Các epoch sau đó do API quản lý trong database, và mỗi bước chuyển epoch được continuity proof (mục 6.4) chứng minh — không ghi chain, không gas, không popup MetaMask trên đường đăng nhập. Không cần thay đổi contract: chỉ *ý nghĩa* của giá trị được ghi thay đổi, từ "root hiện tại" thành "danh tính factor".

Lý do tách vai trò như vậy: ghi mỗi epoch lên chain vừa tốn gas trên đúng đường đăng nhập, vừa sinh ra một lớp lỗi root mồ côi (root cũ còn active vô hạn khi cleanup thất bại) mà không cơ chế nào dọn được triệt để. Sau khi tách, **blockchain giữ danh tính factor và thẩm quyền thu hồi**, còn **tính tươi mới của từng epoch do chuỗi ZK proof bảo đảm**. Mỗi lần xoay vẫn phải có chữ ký SIWE từ đúng ví đã bind, và mỗi lần đăng nhập vẫn đọc lại trạng thái on-chain của root neo rồi fail-closed. Về mặt an ninh, việc mất attestation per-epoch gần như không mất gì: chính API là bên kiểm tra trạng thái chain, nên dưới mô hình "API bị chiếm quyền" thì cả hai thiết kế đều thất thủ; dưới mô hình API trung thực thì root neo là đủ.

Groth16 proof hiện được kiểm tra ở API. Registry on-chain là nơi quản lý ownership/trạng thái của root, không phải verifier trustless cho toàn bộ Groth16 proof.

## 5. Vì sao không lưu secret bằng khóa của backend?

Có thể mã hóa secret bằng AES/KMS của backend và vẫn đăng root on-chain, nhưng khi đó backend có khả năng giải mã secret, sinh mọi TOTP tương lai và tạo các tree tiếp theo. Nếu backend hoặc khóa mã hóa bị xâm nhập, attacker có được năng lực tương đương sở hữu Authenticator.

Cách này không làm blockchain ngừng hoạt động, nhưng làm yếu mục tiêu privacy và trust minimization của zkAuth. Vì vậy thiết kế được chọn là:

- API có thể lưu ciphertext;
- khóa giải mã phải thuộc phía người dùng/MetaMask;
- backend không được có khả năng lấy TOTP secret plaintext;
- blockchain không bao giờ nhận secret hoặc hash có thể dùng thay secret.

## 6. Xoay root theo epoch đã triển khai, không quét lại QR

### 6.1 Credential envelope phiên bản mới

Để tạo tree tiếp theo bằng cùng cấu hình Authenticator, secret phải được giữ trong envelope mã hóa bằng khóa của ví:

```ts
{
  version: 2,
  factorType: "zk_totp",
  walletAddress,
  totpSecret,
  merkleRoot,
  baseStep,
  epoch
}
```

Envelope mới **không chứa `treeJson`**: cây là hàm tất định của `(totpSecret, baseStep)` nên browser dựng lại trong ~40 ms khi giải mã, và envelope teo từ ~60 KB xuống ~200 byte — MetaMask giải mã nhanh hơn hẳn. Envelope v2 cũ (có kèm `treeJson`) vẫn được chấp nhận và tự chuyển sang dạng gọn ở lần xoay kế tiếp. API chỉ nhìn thấy ciphertext. `totpSecret` chỉ xuất hiện sau khi MetaMask giải mã envelope trong browser.

Envelope phải ràng buộc tối thiểu `factorType`, `walletAddress`, `merkleRoot`, `baseStep`, `epoch` và version để client có thể từ chối bundle sai ví, sai factor hoặc bị rollback.

### 6.2 Luồng rotation

Khi epoch hiện tại gần hết:

1. Người dùng đăng nhập và chứng minh quyền kiểm soát ví đã bind.
2. API trả credential envelope hiện tại **kèm một lá của epoch hiện tại mà nó chỉ định** (`continuityStep`/`continuityMode`).
3. MetaMask giải mã envelope ở phía client.
4. Browser **chứng minh membership của lá được chỉ định trên root hiện tại** (continuity proof) — xem 6.4.
5. Browser lấy cùng `totpSecret` và tạo tree cho dải timestep kế tiếp.
6. Browser mã hóa bundle mới bằng public encryption key của cùng ví.
7. API kiểm tra **continuity proof trước tiên**, rồi proof của epoch mới. Không có giao dịch chain nào trong bước này.
8. API cập nhật epoch/root/ciphertext hiện tại một cách nguyên tử ở database; root neo giữ nguyên.
9. Root cũ được chấp nhận thêm một grace period ngắn ở cấp database để các challenge đã phát không bị gián đoạn, rồi tự hết hiệu lực.

```text
Authenticator dùng cùng secret
             |
             | mã hiện tại
             v
Browser -- MetaMask decrypt --> secret + current tree
   |
   | continuity proof trên current root (lá do server chỉ định)
   | tạo next tree / next root
   | mã hóa next bundle bằng khóa ví
   v
API kiểm tra continuity proof -> proof epoch mới -> chuyển current epoch trong DB
(root neo trên MerkleRootRegistry không thay đổi)
```

Người dùng **không quét QR lại** vì Authenticator và browser tiếp tục dùng cùng secret. Tuy nhiên, rotation không thể chạy hoàn toàn khi người dùng offline: MetaMask phải có mặt để giải mã secret và ký SIWE proof cho thao tác rotation — nhưng không còn giao dịch nào phải ký và không tốn gas. Đây là đánh đổi có chủ ý để backend không biết secret.

### 6.3 Trạng thái chuyển tiếp

Trong lúc rotation, hệ thống phân biệt:

- `anchorRoot`: root neo trên chain, không đổi trong suốt vòng đời factor;
- `currentRoot`: root đang dùng cho challenge mới (dữ liệu database);
- `previousRoot`: root cũ còn được chấp nhận trong grace period cấp database;
- root mới trong rotation challenge: root được browser chuẩn bị và chỉ trở thành `currentRoot` sau khi API xác minh continuity proof và proof của epoch mới.

API chỉ phát challenge cho root hợp lệ của factor và gắn rotation challenge với đúng `factorId`, wallet đã bind, root hiện tại, epoch, timestep và nonce. Grace period là một cửa sổ thời gian trong database (`zkAuthPreviousValidUntil`); nó tự hết hạn, không cần người dùng dọn dẹp và không liên quan tới trạng thái chain.

### 6.4 Continuity proof: rotation phải chứng minh sở hữu epoch đang bị thay

`newRoot` là giá trị do client tự chọn. Nếu API chỉ xác minh proof **trên chính `newRoot` đó**, thì phép chứng minh không nói gì về factor đã đăng ký: bất kỳ ai tạo được một cây Merkle của riêng mình cũng vượt qua. Vì vậy mỗi submission rotation phải kèm **một proof thứ hai trên `currentRoot`** — root mà server đã tin — tại **một lá do server chỉ định**:

- `continuityMode: "live"` — epoch còn đang chạy, nên mã người dùng đang gõ chính là một lá; chấp nhận lệch ±1 bước cho sai số đồng hồ.
- `continuityMode: "sampled"` — epoch đã hết hạn nên không mã hiện tại nào còn nằm trong cây; server bốc **ngẫu nhiên** một lá trong `[baseStep, baseStep + 256)` và chỉ chấp nhận đúng lá đó. Browser suy ra mã của lá ấy từ `totpSecret` đã giải mã.

Cả hai proof đều bị ràng buộc vào cùng một `nonce` dùng một lần của rotation challenge, nên không thể phát lại. Tính tươi mới đến từ `nonce` chứ không phải từ `timestep` — đó là lý do một proof trên cây đã hết hạn từ nhiều giờ trước vẫn an toàn.

Cổng này chạy **trước** proof của epoch mới, và vì rotation không còn thao tác chain nào, nó là **chốt an toàn duy nhất** trên mỗi bước chuyển epoch: một submission giả mạo không bao giờ ghi đè `Factor.merkleRoot`.

**Phạm vi bảo vệ — phát biểu trung thực.** Continuity proof chứng minh **sở hữu epoch đã đăng ký**, tức khả năng `eth_decrypt` envelope bằng ví đã bind — **không phải** sở hữu TOTP secret. Vì lá cây là `Poseidon(code, timestep)` với `code` chỉ 6 chữ số, ai nắm được `treeJson` đã giải mã là nắm toàn bộ 256 mã của epoch đó.

Ranh giới mô hình đe dọa: kẻ tấn công có **khóa riêng của ví** thì đã sở hữu factor dưới mọi thiết kế trong repo này, vì envelope được mã hóa bằng chính khóa đó. Thứ mà cổng này chặn được — và trước đây không chặn — là: **mật khẩu cộng một chữ ký SIWE bị phishing, không có `eth_decrypt` và không có khóa ví.** Ràng buộc rotation vào chính TOTP secret đòi thêm public signal `secretCommitment` trong mạch, tức phải setup lại ceremony và bắt mọi người dùng đăng ký lại; xem chương hướng phát triển.

### 6.5 Đồng hồ và cửa sổ chấp nhận

Ba đồng hồ tham gia một lần xác thực zkAuth: điện thoại chạy Authenticator, browser, và API. Chỉ đồng hồ API là chuẩn:

- API công bố `serverTime` trong response của `GET /factors`, `POST /zkauth/challenge` và `rotation/prepare`. Browser giữ một độ lệch (`serverSkewMs`) và **mọi timestep phía client đều dẫn xuất từ giờ server** — kể cả `baseStep` lúc enroll và timestep lúc confirm. Đồng hồ máy lệch không còn biến mã đúng thành "mã không hợp lệ".
- Cửa sổ chấp nhận timestep của login verify và rotation submit được **neo theo giờ server tại thời điểm submit**, rộng `±ZK_TOTP_SKEW_STEPS` (= 2 bước ≈ ±60 giây) — không còn đóng băng tại thời điểm phát challenge, nên ký SIWE hay giải mã envelope chậm 1–2 phút không làm hỏng flow. Điều này an toàn vì **tính tươi mới do nonce dùng-một-lần của challenge bảo đảm, không phải do timestep**; timestep chỉ phải hấp thụ lệch đồng hồ và thời gian MetaMask mở prompt.
- Cửa sổ **continuity proof không thuộc phạm vi hằng số skew này**: chế độ live chấp nhận đúng `continuityStep ± 1`, chế độ sampled chấp nhận đúng một lá server chỉ định. Đây là cổng chứng minh sở hữu, cố ý hẹp.

## 7. Trạng thái triển khai

| Khả năng | Trạng thái hiện tại |
| --- | --- |
| Quét QR | Một lần khi enroll |
| Số mã trong một tree | 256 theo circuit hiện tại |
| Thời lượng một tree | Khoảng 128 phút |
| Tổng thời gian dùng factor payload v2 | Không giới hạn về mặt kiến trúc nhờ rotation theo epoch |
| TOTP secret trong envelope | Có trong payload v2, chỉ dưới dạng mã hóa bằng khóa ví |
| Backend giải mã secret | Không |
| Root on-chain | Chỉ root neo (epoch 0), ghi một lần lúc enroll bằng `setRoot`, thu hồi một lần bằng `revokeRoot` |
| Root epoch mới | Chỉ trong database, được continuity proof bảo đảm; không có giao dịch nào khi xoay |
| Root cũ | Grace period cấp database tự hết hạn; không cần revoke hay cleanup |
| Yêu cầu người dùng online khi rotate | Có: MetaMask giải mã envelope và ký SIWE, nhưng không ký transaction và không tốn gas |
| Factor payload v1 cũ | Vẫn bắt buộc MFA; cần revoke/re-enroll một lần để hỗ trợ rotation |

Tăng số leaf lên 512, 1.024 hoặc lớn hơn chỉ kéo dài một epoch. Nó làm tăng thời gian tạo tree, kích thước ciphertext, chi phí browser và độ sâu proof/circuit; không tự giải quyết kiến trúc hữu hạn. Epoch rotation mới là giải pháp dài hạn.

## 8. Điều kiện chấp nhận của root rotation

Cơ chế rotation được triển khai theo các điều kiện chấp nhận sau:

1. Người dùng quét QR đúng một lần khi enroll.
2. Sau khi tree đầu tiên hết dải timestep, cùng Authenticator vẫn tạo mã dùng được với root mới.
3. TOTP secret không xuất hiện trong request plaintext, log, database plaintext hoặc blockchain.
4. API không có khóa hoặc API nào cho phép giải mã credential envelope.
5. Root mới chỉ được chấp nhận sau khi **continuity proof trên root hiện tại hợp lệ** (mục 6.4) và proof của epoch mới hợp lệ. Không có receipt on-chain nào trong rotation: continuity proof là toàn bộ điều kiện sở hữu, vì nếu thiếu nó thì `newRoot` vẫn là giá trị client tự chọn.
6. Root, epoch, ciphertext và trạng thái factor được cập nhật nhất quán khi có lỗi.
7. Challenge cũ, nonce đã dùng và proof của epoch/root khác bị từ chối.
8. Root cũ hết grace period cấp database sẽ tự hết hiệu lực và không thể dùng cho login mới; root neo on-chain không thay đổi trong suốt quá trình.
9. Test bao phủ enroll, login cuối epoch, rotation, login đầu epoch mới, rollback khi transaction thất bại và replay rejection.

## 9. Giới hạn và đánh đổi còn lại

- `eth_getEncryptionPublicKey` và `eth_decrypt` đã bị MetaMask đánh dấu deprecated; prototype hiện fail closed với wallet không hỗ trợ. Thiết kế production cần một cơ chế mã hóa phía client được duy trì lâu dài.
- Nếu mất ví đã bind, người dùng không thể giải mã envelope để lấy lại secret hoặc xoay root; dự án hiện không có wallet rebind/recovery.
- Nếu chỉ lưu secret trên một browser mà không có encrypted backup, xóa browser data sẽ làm mất khả năng rotation. Lưu ciphertext ở API giải quyết tính sẵn sàng mà không trao secret cho API.
- Blockchain công khai wallet, root, timestamp và event. Nó không che giấu metadata on-chain.
- Việc root ở on-chain không tự làm Groth16 verification trustless; proof hiện vẫn được verify ở API.
- Với grace period, API phải ngăn downgrade/rollback về epoch cũ và chỉ phát challenge theo policy root hiện hành.

## 10. Mã nguồn liên quan

- Tạo secret, QR, Poseidon tree và browser proof: `apps/web/src/zkp/zkauth.ts`
- Mã hóa credential envelope khi enroll: `apps/web/src/pages/EnrollZkAuthPage.tsx`
- Kiểu request/response và envelope: `packages/shared/src/index.ts`
- Chuẩn hóa public signals và verify Groth16: `apps/api/src/zkp/zkauth-proof.ts`
- Registry root on-chain: `apps/contracts/contracts/MerkleRootRegistry.sol`
- Ranh giới tổng thể on-chain/off-chain: `docs/blockchain-onchain-offchain.md`
