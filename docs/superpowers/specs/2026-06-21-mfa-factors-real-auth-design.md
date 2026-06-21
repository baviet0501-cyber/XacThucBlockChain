# Hoàn thiện xác thực MFA: TOTP 1-mã + zkAuth thật + ZKPass passphrase

**Ngày:** 2026-06-21
**Trạng thái:** Chờ phê duyệt
**Phạm vi:** API (`apps/api`), Web (`apps/web`), Shared (`packages/shared`)

## Mục tiêu

Ba loại factor xác thực hiện tại chỉ "tự sinh mã", chưa bảo mật và chưa thật áp dụng vào app:

1. **TOTP (Google Authenticator):** Cho phép tạo mã mới bất chấp đã có mã active → vi phạm yêu cầu "mỗi tài khoản chỉ 1 mã, trừ khi xóa". Endpoint enroll còn rò rỉ `verificationCode` (mã TOTP hiện tại) về client.
2. **zkAuth (zk_totp):** Luồng confirm bị hỏng — `EnrollZkauthPage.handleConfirm` không gọi API nào → factor kẹt mãi ở `pending`. Leaves dùng TOTP giả (`sha256(secret+timestep).slice(0,6)`) ≠ RFC 6238 → Google Authenticator sinh sai mã.
3. **ZKPass (zk_passwordless):** `masterSecret = "zkpass-demo-secret"` hardcode + `deriveKey` dựa hash giả. Verify có fallback `pub_signals.length >= 2` → bypass được. `recoveryPhrase` deterministic, vô nghĩa.

Nền tảng lỗi: `apps/web/src/crypto.ts:sha256Hex` (sync) là hash giả `String.hashCode` lặp, mọi ZKP client-side phụ thuộc nó.

**Mục tiêu sau khi hoàn thành:** 3 factor chạy thật trong luồng login, không còn stub/demo-secret/fallback bypass, đúng model bảo mật (TOTP 1-mã, zkAuth = TOTP+Merkle proof, ZKPass = passphrase+client key).

## Nguyên tắc thiết kế

- **Cô lập theo phần:** 4 phần tuần tự (0 → 1 → 2 → 3), mỗi phần test độc lập. Phần 0 là nền cho Phần 2 và 3.
- **Giữ model zero-knowledge:** private key / secret nhạy cảm nằm ở client hoặc mã hóa server-side, server không thấy plaintext.
- **Không fallback không an toàn:** bỏ mọi bypass kiểu "pub_signals.length >= 2". Dev-mode stub phải check tối thiểu có ý nghĩa + ghi chú rõ.
- **Nhất quán 3 factor:** cùng rule "block enroll khi đã active" (FACTOR_008), cùng pattern confirm.

## Kiến trúc tổng thể

```
┌─────────────────────────────────────────────────────────────┐
│ Phần 0: NỀN TẢNG CRYPTO CLIENT                              │
│  crypto.ts → SHA-256 thật (async)                           │
│  crypto/totp.ts (mới) → RFC 6238 HMAC-SHA1                  │
│  Sửa callers: zkp/index.ts, zkp/zkauth.ts                   │
└─────────────────────────────────────────────────────────────┘
        │ (nền cho Phần 2, 3)
        ▼
┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐
│ Phần 1: TOTP     │  │ Phần 2: zkAuth   │  │ Phần 3: ZKPass   │
│ Block enroll trùng│  │ Merkle proof thật│  │ Passphrase+client│
│ Bỏ verifCode     │  │ Endpoint confirm │  │ Bỏ fallback      │
└──────────────────┘  └──────────────────┘  └──────────────────┘
```

---

## Phần 0 — Nền tảng crypto client

### Vấn đề
`apps/web/src/crypto.ts:sha256Hex` (sync) hiện là `String.hashCode` lặp 8 lần → không phải SHA-256. Mọi ZKP client-side (ZKPass commitment, zkAuth Merkle leaves) đều sai nền tảng.

### Thay đổi

**`apps/web/src/crypto.ts`:**
- Đổi `sha256Hex(data: string)` → `async`, nội dung dùng `crypto.subtle.digest("SHA-256")` (đã có `sha256HexAsync`, sẽ được dùng thay thế hoàn toàn).
- Giữ tên hàm `sha256Hex` nhưng trả `Promise<string>` để callers cập nhật tự nhiên qua lỗi TypeScript.
- Xóa `sha256HexAsync` thừa (gộp vào `sha256Hex`).

**`apps/web/src/crypto/totp.ts` (mới):**
- `generateTotp(secretBase32: string, timestep: number, digits = 6, step = 30): string` — RFC 6238:
  - HMAC-SHA1 key = base32-decode(secretBase32).
  - counter = `Math.floor(unixTime / step)` (truyền vào qua `timestep` param cho test).
  - dynamic truncation → 6 chữ số.
- `base32Decode(s: string): Uint8Array` — decode base32 (RFC 4648).

**`apps/web/src/zkp/index.ts`:**
- `deriveKey(uid, masterSecret)` → `async deriveKey(uid, passphrase)`: PBKDF2 (Web Crypto `subtle.deriveBits`) với salt = uid, 100k vòng, output 256-bit. `masterSecret` rename → `passphrase`.
- `generateZKPassProof` → đã async, gọi `sha256Hex` async trong stub path.

**`apps/web/src/zkp/zkauth.ts`:**
- `buildMerkleTree(leaves)` → `async` (merkleNodeHash dùng `sha256Hex` async).
- `createZkAuthEnrollment()` → `async`: leaves tính bằng `generateTotp(totpSecret, timestep)` thật + `sha256Hex(code:timestep)` async.
- `generateMerkleProofFromTree` → `async`.
- Bỏ `sha256Hex` import cũ, dùng async.

### Lưu ý async lan truyền
Các trang Enroll phải `await` các hàm trên. Đây là thay đổi cơ bản đúng đắn, không tránh được.

---

## Phần 1 — TOTP: block enroll trùng + bỏ rò rỉ mã

### Vấn đề
- `factor.ts:96-105`: enroll auto-revoke mã cũ rồi tạo mới.
- `factor.ts:127-134`: trả `verificationCode` về client.

### Thay đổi

**`packages/shared/src/index.ts`:**
- Thêm `FACTOR_008: "Active factor already exists — revoke it first"`.

**`apps/api/src/modules/factor.ts` — `POST /factors/totp/enroll`:**
- Bỏ logic auto-revoke (dòng 96-105).
- Tìm factor `(userId, totp)`:
  - Nếu `status === active` → `throw AppError("FACTOR_008", 409, ...)`.
  - Nếu `status === pending` hoặc `revoked` → **upsert** trên row hiện có: reset secret (mã hóa mới), status → pending. (Tránh conflict `@@unique([userId,type])`.)
  - Nếu không có row → create mới.
- Bỏ dòng sinh `verificationCode` (127) và field trong response (133-134).

**`apps/web/src/pages/EnrollTotpPage.tsx`:**
- Khi mount, gọi `factorApi.list()`. Nếu có factor TOTP active → ẩn form Generate, hiện cảnh báo "Đã có TOTP active, hãy xóa factor hiện tại trước" + nút "Đi đến Bảo mật".
- Bỏ xử lý `data.verificationCode` (nếu có).

**`apps/web/src/i18n/{en,vi}.ts`:**
- Thêm `enroll.totp.alreadyActive`, `enroll.totp.alreadyActiveDesc`, `enroll.totp.goToSecurity`.

**`apps/api/src/factor.test.ts`:**
- Test: enroll khi đã có active → 409 FACTOR_008.
- Test: enroll khi chỉ có revoked → thành công (row được update).
- Test: enroll khi pending → thành công (reset secret).

### Tiêu chí hoàn thành Phần 1
- Không thể enroll TOTP thứ 2 khi đang active (API + UI).
- Response enroll không còn `verificationCode`.
- Test pass: `npm run test`.

---

## Phần 2 — zkAuth: TOTP chuẩn + Merkle proof thật + endpoint confirm

### Vấn đề
- `EnrollZkauthPage.handleConfirm` (dòng 51-58) không gọi API → factor kẹt `pending`.
- Leaves dùng TOTP giả → Google Authenticator sai mã.
- `confirmToken`/`confirmSecret` sinh rời, không ai verify.

### Thay đổi

**`apps/api/src/modules/factor.ts` — `POST /factors/zkauth/enroll`:**
- Áp dụng rule FACTOR_008 + upsert (như Phần 1).
- **Lưu `totpSecret` mã hóa** vào `secretCiphertext/iv/tag` của factor (cột đã có, tái dùng).
- Bỏ sinh `confirmToken`/`confirmSecret` (287-296).
- Response: `{ factorId, status: "pending", otpauthUri }` — `otpauthUri` để client hiện QR/đường dẫn thêm vào Google Authenticator.

**`apps/api/src/modules/factor.ts` — `POST /factors/zkauth/confirm` (mới):**
- Schema: `{ factorId: uuid, token: string(6) }`.
- Verify token khớp `totpSecret` (giải mã) qua `verifyTotpToken`.
- Đúng → status active, `confirmedAt`, sinh recovery codes (như TOTP confirm).
- Trả `{ status: "active", recoveryCodes }`.

**`apps/api/src/modules/auth.ts` — case `ZkTotp` (verify challenge):**
- Giải mã `totpSecret` từ factor, verify `token` thật (RFC 6238) bằng `verifyTotpToken`.
- **Tạo challenge inline** trong chính handler verify (không tách endpoint riêng như zkpass): tính `timestep = floor(now/30000)`, lưu `{ timestep, merkleRoot }` vào store key `zkauth:challenge:<challengeId>` (TTL 5 phút) ngay trước khi verify proof. Lý do: zkpass tách endpoint vì cần client sinh proof Groth16 phức tạp; zkAuth chỉ cần Merkle proof từ localStorage tree nên gom inline đơn giản hơn.
- Verify `merkleProof`: `verifyZkAuthProof(proof, merkleRoot, token, timestep)` — leaf = `sha256(code:timestep)`.
- Giữ `catch → verified = false`.

**`apps/api/src/modules/zkauth.ts`:**
- `verifyZkAuthProof` giữ logic (leaf = `sha256(code:timestep)`) — đảm bảo server và client Phần 0 cùng định nghĩa leaf.

**`apps/web/src/zkp/zkauth.ts`:**
- Đảm bảo leaves = `sha256Hex(generateTotp(secret, timestep) + ":" + timestep)` (async).

**`apps/web/src/pages/EnrollZkauthPage.tsx` — rewrite:**
- **intro:** nút "Generate" → `await createZkAuthEnrollment()` → lưu tree vào `localStorage["zkauth:tree"]` → gọi enroll API → nhận `factorId` + `otpauthUri`.
- **confirm:** hiện `otpauthUri` (copy/QR) + ô nhập mã TOTP → gọi `/factors/zkauth/confirm`.
- **done:** hiện recovery codes.

**`apps/web/src/pages/LoginPage.tsx` — nhánh zk_totp (dòng 127-133):**
- Đã có khung. Cập nhật: `generateMerkleProofFromTree` giờ async → `await`. Token nhập = mã TOTP từ Google Authenticator.

**`apps/web/src/i18n/{en,vi}.ts`:**
- Thêm keys cho zkauth confirm/recovery (nếu thiếu).

**`apps/web/src/api.ts`:**
- Thêm `zkauthConfirm({ factorId, token })`.

### Tiêu chí hoàn thành Phần 2
- zkAuth enroll → confirm → factor lên active (không kẹt pending).
- Google Authenticator sinh đúng mã khớp Merkle tree.
- Login zk_totp: nhập mã + Merkle proof verify server-side thành công.
- Test API: enroll/confirm/reject.

---

## Phần 3 — ZKPass: passphrase + private key client-side

### Vấn đề
- `EnrollZkpassPage:32-50`: `masterSecret` hardcode + hash giả.
- `factor.ts:233`: `recoveryPhrase` deterministic, vô nghĩa.
- `auth.ts:500-502`: fallback `pub_signals.length >= 2` → bypass.

### Thay đổi

**`apps/web/src/pages/EnrollZkpassPage.tsx` — rewrite:**
- Form: input `uid` + `passphrase` (mới, ≥8 ký tự, type=password).
- `await derivePrivateKey(uid, passphrase)` (PBKDF2 thật từ Phần 0).
- `commitment = "0x" + await sha256Hex(privateKey + ":" + uid)`.
- Gửi enroll `{ uid, commitment }` (không gửi private key, bỏ publicKey hoặc giữ optional metadata).
- Lưu `{ privateKey, uid }` vào `localStorage["zkpass:keys"]`.
- Bỏ recoveryPhrase; thay bằng cảnh báo rõ "Lưu passphrase/private key — mất thì phải xóa và enroll lại".

**`apps/api/src/modules/factor.ts` — `POST /factors/zkpass/enroll`:**
- Schema: `publicKey` → optional (bỏ yêu cầu).
- Áp dụng rule FACTOR_008 + upsert (nhất quán).
- Bỏ `recoveryPhrase` deterministic (233). Trả `{ factorId, status: "active" }`.
- **Lưu ý:** ZKPass lên `active` ngay khi enroll (không có bước confirm) — đây là thiết kế hiện tại và cố ý giữ: commitment được sinh client-side từ passphrase, enrollment = đăng ký commitment công khai; việc "sở hữu key" chỉ được chứng minh lúc login qua ZK proof. Khác TOTP/zkAuth cần confirm vì secret do server phát/phải verify token khớp trước khi active.

**`apps/api/src/modules/auth.ts` — case `ZkPasswordless`:**
- **Bỏ fallback `pub_signals.length >= 2`** (500-502): nếu không có challenge data → fail (`verified = false`).

**`apps/api/src/zkp/passwordless.ts` — `verifyZKPassProof` / stub:**
- Có verification key → snarkjs groth16.verify (giữ).
- Không có vKey (dev): stub verify đổi thành:
  - So sánh `proof.pub_signals[0]` (commitment) với `factor.commitment` đã lưu (truyền vào qua tham số mới).
  - Nếu khớp → true; else false.
  - **Ghi chú rõ:** dev-only, không verify authHash thật (server không có privateKey — giới hạn bản chất ZK khi chưa có circuit thật). Production cần circuit Groth16 thật.
  - Cập nhật signature: thêm tham số `expectedCommitment: string`.

**`apps/api/src/modules/auth.ts` — case `ZkPasswordless`:**
- Truyền `factor.commitment` vào `verifyZKPassProof`.

**`apps/web/src/pages/LoginPage.tsx` — nhánh zk_passwordless (mới):**
- Client lấy `privateKey` + `uid` từ `localStorage["zkpass:keys"]`.
- Lấy nonce từ `/zkpass/challenge`.
- `proof = await generateZKPassProof(uid, nonce, privateKey)`.
- Gửi `{ challengeId, factorId, token: "", proofData: proof }` lên `/auth/challenge/verify`.

### Tiêu chí hoàn thành Phần 3
- ZKPass enroll dùng passphrase (không hardcode secret).
- Private key chỉ ở client.
- Verify không còn fallback bypass; dev stub check commitment khớp.
- Login zk_passwordless chạy được.

---

## Cân nhắc bảo mật

- **Private key ZKPass ở localStorage:** đúng model ZK (server không thấy), nhưng mất nếu xóa trình duyệt. Cảnh báo rõ trong UI. Đây là tradeoff đã chọn, phù hợp scope demo/đồ án.
- **Dev stub ZKPass:** check commitment khớp là kiểm tra tối thiểu hợp lý; attacker biết commitment (public) nhưng không chứng minh được quyền sở hữu key khi có circuit thật. Đã ghi chú giới hạn.
- **TOTP secret zkAuth mã hóa server-side:** server decrypt được để verify token (cần thiết cho confirm + login verify). Khác ZKPass (client-only) vì zkAuth bản chất là TOTP+Merkle, secret phải server verify được token.
- **Không commit secret thật:** passphrase, private key chỉ ở client/localStorage, không log.

## Testing

- `apps/api/src/factor.test.ts`: thêm test FACTOR_008 (3 loại factor), zkauth confirm, zkpass enroll không recoveryPhrase.
- `apps/api/src/auth.test.ts`: thêm test verify zk_totp với Merkle proof đúng/sai; zk_passwordless không fallback bypass.
- `npm run test`, `npm run lint`, `npm run build` phải pass trước PR.
- Contract tests không liên quan (không đổi Solidity).

## Ngoài phạm vi (YAGNI)

- Circuit Groth16 thật cho ZKPass (cần zkey/wasm build) — giữ dev stub có ý nghĩa.
- Lưu Merkle tree zkAuth server-side (multi-device) — đã chọn localStorage.
- Recovery phrase cho ZKPass — đã chọn bỏ + cảnh báo.
- Re-roll TOTP có xác nhận — đã chọn block hẳn.

## Thứ tự triển khai

1. Phần 0 (crypto nền) — làm đầu tiên, lan truyền async.
2. Phần 1 (TOTP) — độc lập, đơn giản nhất.
3. Phần 2 (zkAuth) — phụ thuộc Phần 0.
4. Phần 3 (ZKPass) — phụ thuộc Phần 0.

## Cập nhật tài liệu (yêu cầu bổ sung)

Khi triển khai, cập nhật tài liệu để phản ánh hành vi mới — chỉ bổ sung phần cần thiết, không viết lại toàn bộ.

**`README.md` (cần cập nhật — vì mô tả hiện tại đã lạc hậu/sai):**
- Mục **Tính năng chính → Nhiều loại yếu tố xác thực**: làm rõ mô hình bảo mật từng factor:
  - `totp` — 1 mã/tài khoản; phải xóa factor cũ mới tạo được mã mới.
  - `zk_totp` (zkAuth) — TOTP RFC 6238 + Merkle proof chứng minh mã thuộc tree đã đăng ký; secret mã hóa server-side để verify token; tree lưu client-side (localStorage).
  - `zk_passwordless` (ZKPass) — passphrase do user nhập → derive private key (PBKDF2) ở client; private key chỉ ở client; commitment công khai lưu server; login sinh ZK proof.
- Mục **API REST → Factors**: thêm endpoint mới `POST /v1/factors/zkauth/confirm`; ghi chú `POST /factors/totp/enroll` trả 409 `FACTOR_008` nếu đã active; bỏ/note `verificationCode` không còn trả về.
- Mục **ZKP → Browser-side**: note `apps/web/src/crypto.ts` giờ dùng SHA-256 thật (Web Crypto) + `apps/web/src/crypto/totp.ts` (RFC 6238) — mọi hash client-side là async thật.
- Mục **Bảo mật**: bổ sung cảnh báo rằng private key ZKPass nằm ở localStorage (mất khi xóa trình duyệt → phải xóa factor và enroll lại); dev-mode ZKPass stub chỉ verify commitment (ghi chú giới hạn, cần circuit Groth16 thật cho production).
- Mục **Tài khoản demo**: nếu demo account cần TOTP secret mới (do đổi seed/sinh mã), cập nhật; nếu không thì giữ.

**`AGENTS.md` (cập nhật tối thiểu — chỉ nếu cần cho contributor):**
- Mục **Security & Configuration Tips**: bổ sung 1 dòng về giới hạn bảo mật ZK (private key client-side localStorage; không commit passphrase; dev stub chỉ verify commitment, cần circuit thật cho production) — vì đây là điểm contributor/agent dễ làm sai.
- **Không** thêm mục mới hay thay đổi cấu trúc — AGENTS.md đã đủ, chỉ bổ sung ghi chú bảo mật liên quan ZK.

**Nguyên tắc cập nhật tài liệu:** chính xác, không nói quá (over-claim). Ghi rõ cái gì chạy thật vs cái gì là dev-only stub. Đây là đồ án → trung thực về giới hạn quan trọng hơn là tuyên bố "đã bảo mật đầy đủ".
