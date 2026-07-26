# Kế hoạch khắc phục sau review toàn bộ mã nguồn — 2026-07-26

Bối cảnh: đồ án tốt nghiệp "Xây dựng ứng dụng xác thực đa nhân tố có sử dụng blockchain".
Nhánh: `feat/zkauth-epoch-rotation` (~1000 dòng chưa commit).
Đầu vào: 22 lỗi đã kiểm chứng đối kháng, 5 lỗi medium chưa kiểm chứng, 26 lỗi nhỏ.

Kế hoạch này đã lược bỏ các đề xuất không tương xứng với một đồ án (bảng ledger + worker nền,
lớp session thứ hai, redeploy contract, đổi mạch Circom) và giữ lại phần thực sự thay đổi
tính đúng đắn của hệ thống. Tổng khối lượng: **~14–19 ngày công**, chia 7 giai đoạn.

Nguyên tắc xuyên suốt:

- Không sửa mạch Circom, không setup lại ceremony, không deploy lại contract, không bắt
  người dùng đăng ký lại. Mọi thứ trong kế hoạch này land được trên nhánh hiện tại.
- Mỗi giai đoạn kết thúc ở trạng thái chạy được và test được.
- Những gì không sửa thì **khai báo minh bạch** trong `docs/` và trong báo cáo, không giấu.

---

## Quyết định thiết kế: xử lý tuổi thọ zkAuth như thế nào

Câu hỏi gốc: cây Merkle 256 lá chỉ phủ ~2,1 giờ — nên **tăng tuổi thọ**, hay **giữ nguyên và
bắt gia hạn**?

### Số liệu đo thật (circomlibjs trong repo, Node trên máy dev; trình duyệt chậm hơn ~2–3×)

| Độ sâu | Số lá | Cây phủ | Số hash | Thời gian dựng | Cỡ JSON cây |
|---|---|---|---|---|---|
| **8 (hiện tại)** | 256 | **2,1 giờ** | 511 | 38 ms | 60 KB |
| 10 | 1 024 | 8,5 giờ | 2 047 | 141 ms | 238 KB |
| 12 | 4 096 | 1,4 ngày | 8 191 | 565 ms | 954 KB |
| 14 | 16 384 | 5,7 ngày | 32 767 | 2 388 ms | 3,8 MB |

### Ba kết luận

1. **Tăng độ sâu không rẻ.** Chi phí tính toán rẻ bất ngờ, nhưng độ sâu bị nướng cứng vào mạch
   (`component main = ZkAuth(8)`, `zkauth.circom:47`) → đổi mạch → setup lại ceremony → **mọi
   người dùng đăng ký lại**. Đúng bằng cái giá của `secretCommitment`. Ngoài ra ở depth 12,
   envelope chứa cây đã ~954 KB, mã hóa base64 thành ~1,3 MB, **vượt giới hạn body 1 MB**
   (`app.ts:50`).

2. **Vấn đề thật không phải "hết hạn" mà là "hết hạn đòi trả gas ngay trên đường đăng nhập".**
   Người dùng không quan tâm cây sống bao lâu; họ quan tâm việc gõ đúng mật khẩu và đúng mã 6 số
   rồi vẫn bị bắt ký ví và trả gas mới được vào. Tăng tuổi thọ chỉ *làm thưa* lần đau, bắt gia hạn
   thì *giữ nguyên* lần đau. Cả hai đều không trúng đích.

3. **Cây Merkle là cái giá của việc tương thích Google Authenticator.** RFC 6238 dùng HMAC-SHA1,
   circomlib không có gadget SHA-1, tự viết tốn ~60–90k ràng buộc, vượt trần `pot14` (16 384).
   Không chứng minh được phép dẫn xuất TOTP trong mạch nên buộc phải liệt kê trước các mã rồi
   cam kết bằng Merkle tree. Nếu đổi sang `code = Poseidon(secret, timestep) mod 10⁶` thì mạch
   chỉ còn một Poseidon, **không cây, không epoch, không hết hạn** — nhưng Google Authenticator
   không tính được Poseidon, phải tự viết app điện thoại, mà mất "thứ nằm trên điện thoại" là
   mất ý nghĩa yếu tố thứ hai. **Không làm — nêu ở chương hướng phát triển.**

### Quyết định: giữ nguyên depth 8, giải quyết bằng ba tầng

Khi gia hạn không tốn gì và không chặn ai, cây sống 2 giờ hay 34 giờ là như nhau — tuổi thọ
thôi là biến số quan trọng.

- **Tầng 1 — Gia hạn chủ động khi đang đăng nhập** (giai đoạn 4). Session còn sống và epoch còn
  dưới 15 phút thì xoay ngay lúc đó, không phải lúc login. Đường "hết hạn lúc login" thành ngoại lệ.
- **Tầng 2 — Tách vai trò blockchain** (giai đoạn 3). Chain neo *danh tính factor*, không neo
  từng epoch. Xoay epoch thành thao tác thuần API + ZK: không gas, không popup.
- **Tầng 3 — Continuity proof** (giai đoạn 1) làm chốt an toàn cho mọi bước chuyển epoch.
- **Bỏ `treeJson` khỏi envelope** ở mọi tầng: payload v2 đã có `totpSecret`, dựng lại cây chỉ mất
  38 ms. Envelope teo từ ~60 KB xuống ~200 byte, MetaMask giải mã nhanh hơn, và mở đường cho việc
  tăng độ sâu sau này nếu muốn.

**Đã cân nhắc và loại:** nâng depth 8→12 gộp cùng `secretCommitment` trong một ceremony duy nhất
(được cái demo không bao giờ chạm đường gia hạn, mất cái phải đăng ký lại + ~6–8 ngày sửa
fixture/nPublic/migration) — để lại cho chương hướng phát triển.

---

## Giai đoạn 0 — Gỡ tắc và cấp phát mã lỗi (nửa ngày)

Phải làm trước vì ba thiết kế khác nhau cùng đòi `FACTOR_009`, và vì cổng phát hành
đang crash nên không ai chạy kiểm tra được.

### 0.1 Cấp phát mã lỗi tập trung

`packages/shared/src/index.ts`, sau `FACTOR_008` (dòng ~67). `AppError.code` có kiểu
`keyof typeof ErrorCodes` nên thiếu mã là lỗi biên dịch:

```ts
FACTOR_009: "zkAuth epoch continuity proof failed",          // 401 — giai đoạn 1
FACTOR_010: "Legacy zkAuth factor requires re-enrollment",   // 409 — giai đoạn 2
RECOVERY_001: "Invalid or exhausted recovery code",          // 401 — giai đoạn 2
RECOVERY_002: "Recovery codes are not available",            // 409 — giai đoạn 2
```

Chạy `npm run build -w packages/shared` trước khi typecheck api/web.

### 0.2 Sửa `release:preflight` đang luôn crash

`scripts/release-preflight.mjs:120` liệt kê `apps/web/src/pages/EnrollWalletMfaPage.tsx`
đã bị xóa; vòng `readFileSync` ở dòng 127–132 không có `existsSync`/try-catch nên ném
ENOENT ngay vòng lặp đầu và không bao giờ in được báo cáo ở dòng 162–165.

- Bỏ file không tồn tại khỏi `activeWebFiles`.
- Bọc phần đọc file: file thiếu thì ghi nhận thành một `failure` có tên rõ ràng thay vì ném.

### 0.3 Sửa tài liệu bị đảo ngược về bảo mật

`AGENTS.md:40` đang khẳng định *"zkAuth TOTP secrets are encrypted server-side (the server
must decrypt to verify tokens)"* — **ngược hoàn toàn** với bất biến đang được thực thi.
Đây là file hướng dẫn duy nhất còn được git track, trong khi `CLAUDE.md` (chính xác) vừa bị
`.gitignore:59-61` loại ra.

- Viết lại mục đó theo đúng thực tế: API chỉ lưu ciphertext `x25519-xsalsa20-poly1305`,
  không bao giờ giải mã; ZKPass secret sinh ngẫu nhiên trong browser, không dẫn xuất từ passphrase.
- Bỏ `CLAUDE.md` khỏi `.gitignore` (hoặc gộp nội dung vào `AGENTS.md`).

### 0.4 Sửa lỗi font trong thông báo lỗi

`apps/api/src/modules/factor.ts:449` và `:570` chứa `â€”` (em dash bị mã hóa hai lần) và
chuỗi này trả thẳng về người dùng trong lỗi FACTOR_008.

### 0.5 Commit toàn bộ cây

Kể cả `apps/api/prisma/migrations/20260715000000_add_zkauth_epoch_rotation/`. Hiện tại một
lệnh `git clean` là mất trắng ~1000 dòng.

**Tiêu chí hoàn thành:** `npm run build -w packages/shared && npm run lint` sạch;
`npm run release:preflight` chạy đến cuối và in báo cáo (dù PASS hay FAIL);
`git status --short` không còn file chưa track dưới `apps/api/prisma/`.

---

## Giai đoạn 1 — Bịt lỗ hổng rotation (~3–4 ngày) ★ QUAN TRỌNG NHẤT

Đây là lỗi khiến yếu tố ZK không chứng minh được sở hữu gì. Nếu chỉ làm được một việc
trước khi bảo vệ, làm việc này.

### Ý tưởng

`applyZkAuthRotation` hiện verify proof với `newRoot` **do client tự chọn**
(`apps/api/src/modules/zkauth-rotation.ts:204-218`). Không có gì buộc `newRoot` liên quan
đến secret đã đăng ký.

Chìa khóa: **tính tươi mới của proof nằm ở `nonce` do server sinh, không nằm ở `timestep`**
(nonce rút ở dòng 131, tiêu thụ một lần bằng `take()` ở dòng 168, và là public input của
mạch). Vì vậy API hoàn toàn có thể **đòi thêm một proof thứ hai trên `challenge.currentRoot`**
— cây cũ mà server đã tin — tại **một lá do server chọn ngẫu nhiên**, kể cả khi cây đó đã
hết hạn nhiều giờ.

Kẻ tấn công chỉ có mật khẩu + một chữ ký SIWE không làm được: muốn mở lá của cây cũ phải
giải mã envelope, tức phải có `eth_decrypt` từ ví đã bind (một prompt MetaMask riêng biệt).

**Không cần sửa mạch, không cần migration, không ai phải đăng ký lại** — kể cả những factor
đã hết hạn sẵn tại thời điểm deploy, vì envelope v2 đã chứa sẵn `treeJson` và `totpSecret`.

### 1.1 `packages/shared/src/index.ts`

```ts
export type ZkAuthLeafProofMode = "live" | "sampled";

// ZkAuthRotateChallengeResponse — thêm sau nextEpoch:
  continuityStep: number;
  continuityMode: ZkAuthLeafProofMode;

// ZkAuthRotationSubmitRequest — thêm sau proof:
  continuityProof: ZkProofData;   // BẮT BUỘC
```

`ZkAuthLoginRotationRequest` kế thừa `ZkAuthRotationSubmitRequest` nên tự có cả hai.

### 1.2 `apps/api/src/modules/zkauth-rotation.ts`

Thêm helper chọn lá (đặt sau `isZkAuthRotationDue`, ~dòng 83):

```ts
function pickContinuityStep(baseStep: number, timestep: number): { step: number; mode: ZkAuthLeafProofMode } {
  if (timestep >= baseStep && timestep < baseStep + ZK_TOTP_TIMESTEPS) {
    return { step: timestep, mode: "live" };          // epoch còn sống: dùng mã hiện tại
  }
  const index = Number(BigInt(`0x${randomToken(8)}`) % BigInt(ZK_TOTP_TIMESTEPS));
  return { step: baseStep + index, mode: "sampled" }; // epoch hết hạn: server chọn lá ngẫu nhiên
}
```

Trong `createZkAuthRotationChallenge`, sau dòng 119, tính `continuity` và lưu vào challenge,
đồng thời trả `continuityStep`/`continuityMode` về client.

Trong `applyZkAuthRotation`, **chèn cổng liên tục vào đúng vị trí** — sau kiểm tra
epoch/timestep (dòng 200–202), **trước** proof epoch mới và **trước** `confirmWalletScopedTransaction`:

```ts
// 5. CỔNG LIÊN TỤC — đây là bản vá
const cs = normalizeZkAuthPublicSignals(input.submission.continuityProof.pub_signals);
const step = cs ? Number(cs.timestep) : NaN;
const accepted = challenge.continuityMode === "live"
  ? [challenge.continuityStep - 1, challenge.continuityStep, challenge.continuityStep + 1]
  : [challenge.continuityStep];
if (
  !cs || cs.root !== challenge.currentRoot || cs.nonce !== challenge.nonce ||
  !Number.isSafeInteger(step) || !accepted.includes(step) ||
  step < challenge.currentBaseStep || step >= challenge.currentBaseStep + ZK_TOTP_TIMESTEPS
) {
  throw new AppError("FACTOR_009", 401, "zkAuth continuity proof does not match the rotation challenge");
}
if (!await verifyZkAuthGroth16Proof(
      input.submission.continuityProof, challenge.currentRoot, step, challenge.nonce)) {
  throw new AppError("FACTOR_009", 401, "zkAuth rotation is not authorized by the enrolled epoch");
}
```

Thứ tự này quan trọng: kiểm tra rẻ trước → cổng liên tục (chặn tấn công) → proof epoch mới
→ RPC. Nhờ vậy `Factor.merkleRoot` **không bao giờ bị đụng tới** khi submission bị giả mạo,
tức đồng thời sửa luôn nửa "khóa người dùng thật ra ngoài" của lỗi này.

Thêm một điều kiện vào guard đồng thời (dòng 232–239):
`|| factor.zkAuthPreviousRoot === input.submission.newRoot` → `FACTOR_006 409`
(chặn xoay ngược lại đúng root đang trong thời gian ân hạn).

### 1.3 Zod schema hai đầu vào

- `apps/api/src/modules/zkauth.ts:44-55` (`rotateAndVerifySchema`)
- `apps/api/src/modules/factor.ts:191-201` (`zkauthRotationSubmitSchema`)

Cùng thêm `continuityProof: proofSchema`. Cả hai đều `.strict()` nên client cũ thiếu trường
sẽ nhận 400 sạch sẽ.

### 1.4 `apps/web/src/zkp/zkauth.ts`

Tách phần tìm lá thành hàm nhận danh sách bước, giữ `generateZkAuthProofFromTree` làm wrapper
để `LoginPage`/`EnrollZkAuthPage` không phải sửa:

```ts
export async function proveZkAuthLeaf(treeJson, code, { merkleRoot, nonce, steps }) { /* thân cũ, lặp steps */ }

/** Mở một lá do server chọn trên cây đã hết hạn, dùng secret đã lưu. */
export async function proveZkAuthSampledLeaf(treeJson, totpSecret, step, merkleRoot, nonce) {
  const code = await generateTotp(totpSecret, step);   // generateTotp đã được import sẵn
  return proveZkAuthLeaf(treeJson, code, { merkleRoot, nonce, steps: [step] });
}
```

### 1.5 `apps/web/src/zkp/zkauthRotation.ts`

Chèn sau kiểm tra payload khớp challenge (dòng 49) và **trước** `registerZkAuthOnChain`
(dòng 76) — để người dùng không tốn gas cho một lần xoay chắc chắn bị từ chối:

```ts
const c = input.challenge;
const continuity = c.continuityMode === "live"
  ? await proveZkAuthLeaf(payload.treeJson, input.token,
      { merkleRoot: c.currentRoot, nonce: c.nonce,
        steps: [c.continuityStep, c.continuityStep - 1, c.continuityStep + 1] })
  : await proveZkAuthSampledLeaf(payload.treeJson, payload.totpSecret, c.continuityStep, c.currentRoot, c.nonce);
if (!continuity) {
  throw new Error("Could not prove the currently enrolled zkAuth epoch. Unlock this factor with the bound MetaMask account, or revoke and re-enroll.");
}
```

và thêm `continuityProof: continuity.proof` vào object trả về.

### 1.6 Chống lạm dụng

Trong cùng file, đếm số lần từ chối theo factor bằng store (không cần migration):
`zkauth:rotation:denied:${factorId}`, TTL 15 phút, quá 5 lần thì
`createZkAuthRotationChallenge` trả `RATE_001 429`. Ghi `AuthEvent` cho mỗi lần từ chối —
**tuyệt đối không log `pub_signals`, ciphertext envelope hay `newRoot` do client gửi**.

### 1.7 Test — đây là phần chiếm nhiều thời gian nhất

Trước hết sửa stub `vi.mock("./zkp/zkauth-proof.js")` trong `apps/api/src/zk-routes.test.ts`
(dòng 26–38) để **có nhận biết root**:

```ts
verifyZkAuthGroth16Proof: vi.fn(async (p, root, step, nonce) =>
  p.pub_signals[1] === root && p.pub_signals[2] === String(step) && p.pub_signals[3] === nonce)
```

Các ca cần thêm:

| Ca test | Kỳ vọng |
|---|---|
| **Từ chối rotation có continuity proof trên root do kẻ tấn công chọn** ← ca hồi quy cho đúng lỗ hổng | 401 `FACTOR_009`; `merkleRoot` không đổi; `factor.updateMany` và `session.create` không được gọi |
| Thiếu hẳn `continuityProof` | 400 từ zod, root không đổi |
| Continuity proof ở bước server không chọn (chế độ sampled) | 401 `FACTOR_009` |
| Continuity proof mang nonce cũ | 401 `FACTOR_009` |
| Cây hết hạn → `continuityMode === "sampled"`, `continuityStep` nằm trong `[baseStep, baseStep+256)` | đúng |
| Epoch còn sống (baseStep = now−240) qua đường prepare → `continuityMode === "live"` | proof ở `timestep-1` vẫn qua |
| Continuity fail thì **không** chạm tới RPC và **không** verify proof epoch mới | assert `verifyZkAuthGroth16Proof` không hề được gọi với `"new-root"` |
| Ca ân hạn previous-root cũ (`:490-518`) | **giữ nguyên, phải vẫn xanh** |

`apps/api/src/factor.test.ts`: lặp lại ca từ chối continuity giả mạo cho
`POST /v1/factors/zkauth/rotation/submit` — để chứng minh **cả hai** đường vào đều được bịt.

`apps/web/tests/zkauth.browser.spec.ts`: ca mới mở một lá sampled trên cây hết hạn.

**Tiêu chí hoàn thành:** `npm test` xanh; `npm run test:browser` xanh; ca hồi quy tấn công
đỏ nếu ta cố tình gỡ cổng liên tục.

### 1.8 Cập nhật tài liệu (bắt buộc — đây là phần vào báo cáo)

`docs/zkauth-architecture.md` §6: phát biểu **trung thực** phạm vi bảo vệ:

> Xoay epoch nay đòi hỏi sở hữu **epoch đã đăng ký**, tức khả năng `eth_decrypt` envelope
> bằng ví đã bind — chứ không phải sở hữu TOTP secret. Vì lá cây là `Poseidon(code, timestep)`
> với `code` chỉ 6 chữ số, ai nắm được `treeJson` là nắm toàn bộ 256 mã của epoch đó.

Và ghi rõ ranh giới mô hình đe dọa: kẻ tấn công có **khóa riêng của ví** thì đã sở hữu factor
dưới mọi thiết kế trong repo này, vì envelope mã hóa bằng chính khóa đó. Ranh giới bảo vệ
được là: **mật khẩu + một chữ ký SIWE bị phishing, không có `eth_decrypt` và không có khóa ví.**

---

## Giai đoạn 2 — Mở đường thoát khỏi khóa tài khoản (~3–4 ngày)

Hai trạng thái khóa vĩnh viễn, cộng thêm một trạng thái mới do chính giai đoạn 1 tạo ra.

### Ba nhóm người dùng bị kẹt

1. **Factor payload v1 hết hạn** — `zkauth.ts:107` đẩy mọi factor hết hạn vào rotation,
   rotation ném 409 cho v1 (`zkauth-rotation.ts:107-110`), mà muốn đăng ký lại thì cần
   session — vòng lặp không lối ra. Migration đánh dấu **mọi factor cũ** là v1.
2. **Mất ví** — 8 mã khôi phục được sinh ở `factor.ts:870-884` nhưng **không endpoint nào
   nhận lại**; web còn vứt luôn (`EnrollZkAuthPage.tsx:173`).
3. **MỚI: factor v2 mà ví không `eth_decrypt` được** (đổi tài khoản, ví không hỗ trợ) —
   sau giai đoạn 1 họ không tạo được continuity proof nên không xoay được nên không đăng nhập
   được. Đường thoát phải phủ **cả nhóm này**, không chỉ v1.

### 2.1 Một endpoint duy nhất, không cấp token

Thay vì dựng lớp session thứ hai (`Session.scope`, guard riêng, migration, sửa mock ở 4 file test),
dùng đúng một route **không cần xác thực** tận dụng `MfaChallenge` đang chờ làm bằng chứng
đã qua mật khẩu:

```
POST /v1/auth/recovery/reset-factors  { challengeId, recoveryCode }
  → xác minh MfaChallenge còn hiệu lực, đúng context ip/UA
  → verifyRecoveryCode (đã có sẵn ở apps/api/src/security.ts:204)
  → đánh dấu mã đã dùng; đếm số lần thử; rate limit
  → transaction: revoke mọi Factor ZK của user, xóa envelope, gỡ WalletBinding
  → best-effort revoke root/commitment on-chain bằng khóa owner
  → ghi AuthEvent
  → trả { status: "factors_reset" }   ← KHÔNG cấp token nào cả
```

Sau đó người dùng đăng nhập lại bằng mật khẩu (giờ là 1-of-1) và đăng ký factor mới.
Không migration, không cột `scope`, không guard thứ hai, và **bề mặt tấn công bypass MFA
biến mất** vì không có session nào được tạo.

Áp dụng cho **mọi** factor ZK, không phân biệt v1/v2 — nhờ đó phủ luôn nhóm (3).

### 2.2 Mã khôi phục phải thực sự tồn tại và đến tay người dùng

- Sinh mã ở **cả** đường ZKPass enroll, không chỉ zkAuth confirm.
- Thêm route đã xác thực `POST /v1/factors/recovery-codes/regenerate` cho người đã đăng ký
  từ trước (hiện họ **không có mã nào**).
- `apps/web`: hiện 8 mã sau khi enroll, bắt tick "tôi đã lưu" mới cho qua; ô nhập mã khôi phục
  ở màn hình MFA của `LoginPage`.

### 2.3 Không đốt chữ ký SIWE cho những lần từ chối chắc chắn

`apps/api/src/modules/zkauth.ts:99-105` gọi `consumeLoginWalletProof` **trước** khi biết
factor có hợp lệ để xoay hay không. Tách thành `verifyLoginWalletProof` (chỉ đọc) chạy trước,
`consumeLoginWalletProof` (take) chỉ gọi khi đã chắc sẽ tiếp tục.

**Tiêu chí hoàn thành:** test mới `apps/api/src/recovery.test.ts` phủ: mã đúng → factor bị gỡ
và **không** có session nào được tạo; mã sai → 401 `RECOVERY_001` và đếm số lần; quá số lần → 429;
người dùng v1 hết hạn và người dùng v2 không giải mã được đều thoát ra được.

---

## Giai đoạn 3 — Tách vai trò blockchain: neo danh tính thay vì neo từng epoch (~3–4 ngày)

**Đây là tầng 2 của quyết định thiết kế ở đầu tài liệu, và là thay đổi có sức nặng nhất trong
kế hoạch sau giai đoạn 1.**

### Vì sao

Hiện mỗi lần xoay epoch phải gọi `setRoot` một lần, nên chain bị buộc chặt vào từng epoch.
Chính sự buộc chặt đó đẻ ra **năm** trong số các lỗi đã xác nhận:

| Lỗi | Nguồn gốc |
|---|---|
| Xoay lần hai vứt nợ dọn dẹp root cũ | `zkauth-rotation.ts:259-281` |
| Challenge bị tiêu thụ trước khi kiểm tra → root mồ côi | `zkauth-rotation.ts:185` |
| Revoke factor bỏ sót `zkAuthPreviousRoot` | `factor.ts:930-940` |
| Enroll kẹt vĩnh viễn sau khi `setRoot` đã mine | `EnrollZkAuthPage.tsx:155-170` |
| Cleanup revert `not active` mãi mãi | `SecurityPage.tsx:128` |

Vá từng cái là chữa triệu chứng. Bỏ sự buộc chặt thì **cả năm đều không còn tồn tại**, và
đường login hết sạch gas.

### Thiết kế

**Chain lưu neo danh tính factor, không lưu epoch hiện tại.**

- Root lúc **đăng ký** (epoch 0) trở thành neo: ghi lên chain một lần bằng `setRoot`, thu hồi
  một lần bằng `revokeRoot`. **Không cần contract mới** — vẫn dùng `MerkleRootRegistry` nguyên
  vẹn, chỉ đổi *ý nghĩa* của giá trị được ghi.
- Epoch hiện tại do API quản trong DB; mỗi bước chuyển epoch được continuity proof (giai đoạn 1)
  chứng minh.
- Thu hồi vẫn hiệu lực tức thì và vẫn fail-closed: revoke cái neo là toàn bộ epoch chết theo.

### Thay đổi cụ thể

**Prisma:** thêm cột `zkAuthAnchorRoot String?`, gán bằng `merkleRoot` tại thời điểm enroll và
**không bao giờ đổi** khi xoay. Một migration mới.

**`apps/api/src/modules/zkauth-rotation.ts`:** bỏ hẳn khối `confirmWalletScopedTransaction`
(dòng 241–255) khỏi đường xoay — xoay không còn ghi chain nên không còn receipt để kiểm.
`chainTxHash` biến khỏi `RotationSubmission`.

**`apps/api/src/modules/mfa-completion.ts`:** `assertFactorAvailableOnChain` kiểm
`verifyActiveRoot(factor.zkAuthAnchorRoot)` thay vì `factor.merkleRoot`.

**`apps/api/src/modules/factor.ts`:** enroll vẫn **giữ nguyên** yêu cầu receipt `setRoot` ở chế
độ strict — đây là chỗ blockchain vẫn là điều kiện tiên quyết để kích hoạt factor, và là điều
cần giữ cho luận điểm của đồ án. Revoke thì revoke neo. **Xóa** route
`POST /factors/zkauth/rotation/cleanup` cùng các cột `zkAuthPrevious*` phần liên quan on-chain.

**`apps/web`:** bỏ `registerZkAuthOnChain` khỏi `zkauthRotation.ts:76-82`; bỏ nút "Clean previous
root" và toàn bộ `handleCleanup` khỏi `SecurityPage.tsx`. Xoay epoch trở thành một lời gọi API
thuần túy sau khi đã ký SIWE.

**Vẫn giữ thời gian ân hạn previous-root ở mức DB** (`zkauth.ts:177-186`) cho các challenge đã
phát trước lúc xoay — nhưng nó không còn ràng buộc gì với chain nên đơn giản hơn hẳn.

### Rủi ro cần biết trước và cách trả lời

Chain không còn công khai "root hiện tại của ví này là gì" — bên thứ ba chỉ thấy "ví này có một
factor zkAuth đang hoạt động, neo tại X". Hội đồng có thể hỏi *"vậy tính năng xoay epoch của em
còn dính gì tới blockchain?"*. Câu trả lời:

> Ghi mỗi epoch lên chain vừa tốn gas trên đúng đường đăng nhập, vừa sinh ra một lớp lỗi root mồ
> côi mà không có cơ chế nào dọn được. Nên chúng tôi tách vai trò: **blockchain giữ danh tính
> factor và thẩm quyền thu hồi** — hai thứ mà nhà vận hành không được phép tự quyết — còn **tính
> tươi mới của từng epoch do chuỗi ZK proof bảo đảm**. Mỗi lần xoay vẫn phải có chữ ký SIWE từ
> đúng ví đã bind, và mỗi lần đăng nhập vẫn đọc lại trạng thái on-chain của neo rồi fail-closed.

Về mặt an ninh, việc mất attestation per-epoch gần như không mất gì: chính API là bên kiểm tra
trạng thái chain, nên dưới mô hình "API bị chiếm quyền" thì cả hai thiết kế đều thất thủ; còn
dưới mô hình API trung thực thì neo là đủ.

### Nếu muốn giữ nguyên hành vi cũ

Nếu bạn quyết định giữ `setRoot` mỗi epoch vì lý do trình bày, hãy thay giai đoạn này bằng bốn
bản vá rẻ sau (~2–3 ngày, chữa triệu chứng chứ không chữa gốc):
1. Khi xoay, best-effort `revokeRoot(oldPreviousRoot)` bằng khóa owner ngay trong transaction.
2. Cleanup ưu tiên trạng thái chain: `verifyActiveRoot === false` thì xóa DB và trả 200.
3. Revoke factor dọn cả `zkAuthPreviousRoot`; bỏ điều kiện `status === Active` ở cleanup.
4. Enroll lưu `chainTxHash` vào state ngay khi tx mine để lần thử lại dùng lại, không gửi
   `setRoot` trùng.

---

## Giai đoạn 4 — Đồng hồ và trải nghiệm xoay epoch (~2–3 ngày)

Ba đồng hồ (điện thoại, trình duyệt, API) lệch nhau đang tạo ra thông báo sai lệch
*"mã authenticator không hợp lệ"* trên những mã hoàn toàn đúng.

### 4.1 Công bố đồng hồ server — dạng **tùy chọn**, không bắt buộc

⚠️ Thiết kế gốc giả định có sẵn type `FactorListResponse` trong `packages/shared` — **không hề có**;
`apps/web/src/api.ts:175-176` khai báo inline. Nên để `serverTime?: string` là tùy chọn và
browser dùng nếu có, tránh vỡ biên dịch hàng loạt.

Thêm `serverTime` vào response của `GET /factors`, `/zkauth/challenge`, `rotation/prepare`.
Browser giữ một `serverSkewMs` và tính mọi timestep theo đó.

### 4.2 Nới cửa sổ chấp nhận và neo lại theo giờ server lúc submit

`zkauth-rotation.ts:200-202` hiện chốt `challenge.timestep ± 1` — đóng băng từ lúc tạo challenge,
trong khi UI lấy mã **trước** vòng ký SIWE. Ký chậm 45 giây là hỏng.

Nới thành hằng số dùng chung `ZK_TOTP_SKEW_STEPS = 2` và neo lại theo `currentZkAuthTimestep()`
tại thời điểm submit thay vì theo giá trị đóng băng. Cửa sổ ~±60–90 giây vẫn an toàn vì
freshness thật sự do `nonce` một lần bảo đảm, không phải do timestep.

> Ghi chú: mình **không** làm phương án tách `createZkAuthRotationSubmission` thành hai pha
> (nhập mã sau khi ký ví). Nó là thay đổi lớn (L) và xung đột trực tiếp với continuity proof
> chế độ "live" vốn cần mã ngay tại chỗ. Nới cửa sổ + đếm ngược rẻ hơn nhiều và đủ dùng.

### 4.3 `SecurityPage` phải tự cập nhật

`SecurityPage.tsx:122,172-176,446-449` gate bằng `Date.now()` đúng lúc render, không có timer —
nên nút "Extend zkAuth" và "Clean previous root" gần như **không bao giờ xuất hiện** nếu không
tự F5. Thêm một tick 1 giây (tận dụng vòng poll 4 giây sẵn có cho trạng thái chain-pending),
hiển thị đếm ngược thay vì ẩn nút.

### 4.4 Enrollment neo theo giờ server

`EnrollZkAuthPage.tsx:93` tính timestep xác nhận từ đồng hồ máy với dung sai ±1 → lệch >60 giây
là hỏng **sau khi đã trả gas**. Dùng `serverTime` và cùng hằng số skew.

### 4.5 Sửa lời thông báo lỗi

Các thông báo hiện tại đổ lỗi cho người dùng ("mã không hợp lệ") trong khi nguyên nhân thật là
lệch giờ, ví sai tài khoản, hoặc epoch đã đổi. Viết lại theo đúng nguyên nhân.

---

## Giai đoạn 5 — Hạ tầng xác thực, các mục rẻ (~1–2 ngày)

| Mục | File | Thay đổi |
|---|---|---|
| `trust proxy` | `apps/api/src/app.ts:52`, `middleware/rateLimit.ts:16` | Đặt `app.set("trust proxy", config.trustProxy)` từ env; đưa mọi chỗ đọc IP qua một helper |
| Refresh đọc lại DB | `modules/auth.ts:357-365` | Đọc `email`/`roles` từ bảng user thay vì tin payload token cũ (thu hồi quyền admin mới có hiệu lực) |
| Đồng nhất context hash | `modules/wallet-challenges.ts:65-66` | Đổi fallback `""` → `"unknown"` cho khớp `auth.ts:201`, `factor.ts:230`, `mfa-wallet.ts:22` |
| Cảnh báo store | `apps/api/src/store.ts:167`, `index.ts` | `NODE_ENV=production` mà thiếu `REDIS_URL` thì **fail at boot** (không im lặng rơi về MemoryStore) |
| Lease neo audit | `modules/audit-anchor.ts:94-110,204` | Đánh dấu hàng đang xử lý trước khi gửi tx để worker reconcile không neo trùng |
| Tách secret dev | `apps/api/src/config.ts:43` | Dẫn xuất `refreshJwtSecret = sha256(jwtSecret + "refresh")` thay vì dùng chung |

> Không làm `typ` claim trong JWT: nó **đăng xuất toàn bộ người dùng** khi deploy, để đóng một
> lỗ hổng mà chính thiết kế đó chứng minh là hiện không khai thác được (`auth.ts:330-337` đã
> đối chiếu `tokenHash` với hàng session sống). Chỉ lấy nửa cấu hình ở trên.

---

## Giai đoạn 6 — Chuẩn hóa dữ liệu và dọn code chết (~1–2 ngày)

### 6.1 Field element chuẩn tắc

Thêm vào `packages/shared`: `BN254_FIELD_PRIME`, `isCanonicalFieldElement`, `toCanonicalFieldElement`
(chỉ chấp nhận thập phân không số 0 dẫn đầu, `< p`). Áp vào zod ở
`zkauth.ts:48`, `factor.ts:170`, `factor.ts:194` và mọi so sánh root.

Lý do: hiện `newRoot` là `z.string()` tự do, `"0000<root>"` qua được mọi kiểm tra (snarkjs quy
cả hai về cùng BigInt) nhưng lưu vào DB thì browser không bao giờ tái tạo lại được → factor
lệch vĩnh viễn.

⚠️ Fixture test hiện dùng `merkleRoot: "root"`, `pub_signals: ["nullifier", "root", ...]` ở
rất nhiều nơi. Phải đổi fixture **trong cùng một lượt** với việc siết zod, kể cả các ca mới
thêm ở giai đoạn 1. Đây là phần tốn công nhất của giai đoạn này.

### 6.2 Thứ tự tìm verification key

`apps/api/src/zkp/zkauth-proof.ts:29-36` ưu tiên file đã commit, còn `passwordless.ts:39-46`
ưu tiên `zkp/build/` — **ngược nhau**. Gộp thành một resolver dùng chung, ưu tiên `build/` trước,
log rõ file nào được nạp kèm hash lúc khởi động.

### 6.3 Sync artifact: chỉ chặn khi thiếu một nửa

`scripts/sync-zkp-web-assets.mjs`: giữ nguyên hành vi exit 0 cho đường "retained", chỉ thêm
đúng một lỗi — khi một circuit có **một phần** output build (ví dụ `.wasm` mới ghép với
`.zkey` cũ) thì in file thiếu và `process.exit(1)`. Không làm manifest hash (sẽ chặn `npm run dev`
của cả nhóm vì `zkp/build/` bị gitignore).

### 6.4 Xóa code chết và đổi tên gây hiểu nhầm

- **Xóa** `apps/api/src/zkp/zkauth.ts:40-104` (bản Merkle SHA-256 không đường nào gọi tới,
  nhưng có 6 test → dễ khiến hội đồng tưởng đó là đường verify thật) và các test tương ứng.
- **Xóa** bản keccak sorted-pair off-chain nếu còn.
- **Đổi tên** `nullifier` → `proofBinding` trong `apps/api/src/zkp/zkauth-proof.ts:16-22` và
  sửa comment ở `zkp/circuits/zkauth.circom:6-7` (chỉ comment, **không** đổi ràng buộc, không
  cần setup lại). Lý do: `Poseidon(root, timestep, nonce)` là hàm của toàn public input,
  không phải nullifier theo nghĩa thông thường — tên hiện tại là overclaim.
- Thêm chốt chống dùng lại mã bằng store key `zkauth:used:${factorId}:${merkleRoot}:${timestep}`
  TTL 10 phút trong `zkauth.ts` sau khi verify thành công (dòng 188). Không ghi DB trên đường
  đăng nhập nóng. Đây là câu trả lời cho việc upstream ép monotonic on-chain còn ta thì không.

---

## Những gì **không** sửa — khai báo là hạn chế đã biết

Viết vào `docs/blockchain-onchain-offchain.md` và vào chương "Hạn chế" của báo cáo:

| Hạn chế | Vì sao không sửa |
|---|---|
| **Verify Groth16 chạy off-chain trong API** | Sửa = viết verifier Solidity + đổi toàn bộ luồng. Đây là điểm yếu lớn nhất so với upstream zkAuth và **phải tự nêu ra trước** khi hội đồng hỏi |
| **Ceremony phase-2 một người đóng góp** | Cần ceremony công khai nhiều bên; ngoài phạm vi đồ án. Script đã tự ghi chú điều này |
| **Contract không có chuyển quyền sở hữu; owner revoke có thể bị ví kích hoạt lại bằng `setRoot`** | Sửa = redeploy 3 contract + đổi địa chỉ trong `.env` + **mọi người dùng đăng ký lại** (storage mới rỗng nên `verifyActiveRoot` trả false cho tất cả). Cái giá quá lớn so với lợi ích cho một demo |
| **Test contract chỉ chạy trên EVM thường, không phải zkSync-VM** | Cần tải zksolc binary, đòi mạng khi build. Ghi chú là hạn chế, giữ `test:zk` làm script tùy chọn |
| **Mạch không ràng buộc TOTP secret (Phase 3 của thiết kế)** | Cần đổi mạch → setup lại → **mọi người dùng quét lại QR**. Sau giai đoạn 1, phần dư lại chỉ còn: ai lấy được `treeJson` đã giải mã thì xoay được. Nêu như hướng phát triển tiếp theo |
| **Rotation bắt buộc người dùng online với MetaMask** | Đúng theo thiết kế: tự động hóa = phải cho backend giải mã được envelope, phá vỡ bất biến cốt lõi |

---

## Tổng hợp thứ tự và khối lượng

Lịch bảo vệ còn hơn 1 tháng và đã chốt **không đổi mạch Circom**, nên làm được trọn 7 giai đoạn.

| Giai đoạn | Nội dung | Công | Bắt buộc trước bảo vệ? |
|---|---|---|---|
| 0 | Gỡ tắc, cấp mã lỗi, sửa docs, commit | 0.5 ngày | ✅ |
| 1 | **Continuity proof — bịt lỗ hổng rotation** (tầng 3) | 3–4 ngày | ✅ ★ |
| 2 | Đường thoát khóa tài khoản + mã khôi phục | 3–4 ngày | ✅ |
| 3 | **Tách vai trò blockchain: neo danh tính** (tầng 2) | 3–4 ngày | Nên — xóa gốc 5 lỗi |
| 4 | Gia hạn chủ động + đồng hồ server + UX (tầng 1) | 2–3 ngày | Nên (ảnh hưởng demo) |
| 5 | Hạ tầng auth | 1–2 ngày | Tùy |
| 6 | Chuẩn hóa dữ liệu + dọn code chết + bỏ `treeJson` | 2–3 ngày | Nên (mục xóa code chết) |

Thứ tự 1 → 3 → 4 là bắt buộc: continuity proof phải có trước khi bỏ ràng buộc on-chain per-epoch,
vì sau giai đoạn 3 nó là **chốt an toàn duy nhất** cho bước chuyển epoch.

**Đường găng:** `packages/shared/src/index.ts` bị cả 6 nhóm sửa và phải build trước api/web —
mỗi giai đoạn cần land phần shared trước tiên, không parallel hóa được.

**Kiểm tra cuối mỗi giai đoạn:**

```bash
npm run build -w packages/shared
npm run lint
npm test
npm run test:browser
npm run release:preflight        # từ giai đoạn 0 trở đi mới chạy được
```

Không chạy `npm run zk:test:zkauth` và `npm run test:contracts` trừ giai đoạn có động vào
mạch/contract — kế hoạch này không động vào cái nào.

**QA thủ công mà test không phủ được:** xoay epoch thật với MetaMask ở chế độ `strict`;
kịch bản lệch đồng hồ (chỉnh giờ máy lệch 90 giây); đổi tài khoản MetaMask giữa chừng khi xoay;
dùng mã khôi phục sau khi "mất" ví.
