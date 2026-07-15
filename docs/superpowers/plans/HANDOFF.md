# Handoff: zkAuth Epoch Root Rotation

Nhánh: `feat/zkauth-epoch-rotation`
Cập nhật gần nhất: 2026-07-15

## Mục tiêu

Loại bỏ giới hạn ~128 phút của zkAuth factor bằng cơ chế xoay Merkle root theo epoch,
không lưu TOTP secret dạng backend-decryptable và không bắt người dùng quét lại QR mỗi epoch.
Secret chỉ nằm trong payload v2 được mã hóa bằng khóa MetaMask; browser giải mã để tạo
tree/epoch kế tiếp, đăng ký root mới qua `setRoot`, chứng minh mã hiện tại rồi mới chuyển epoch.

## Trạng thái hiện tại (ĐÃ XONG và XANH)

- Data model: `Factor` thêm các cột epoch/payloadVersion/previousRoot/rotationTxHash
  (migration `apps/api/prisma/migrations/20260715000000_add_zkauth_epoch_rotation/`).
- Shared types (`packages/shared/src/index.ts`): payload v2, discriminated challenge
  `mode: "verify" | "rotate"`, request/response cho rotation prepare/submit và
  login rotate-and-verify, wallet purpose `"rotate"`.
- API:
  - `apps/api/src/modules/zkauth-rotation.ts` — service rotation (challenge, invariants,
    verify Groth16 theo newRoot, xác nhận chain, cập nhật atomic + grace period).
  - `apps/api/src/modules/chain/wallet-registry.ts` — helper receipt/calldata dùng chung
    (`isExpectedMerkleRootRegistration`, `isExpectedMerkleRootRevocation`,
    `confirmWalletScopedTransaction`).
  - `apps/api/src/modules/zkauth.ts`, `factor.ts`, `wallet-challenges.ts`, `wallet-tokens.ts` — nối route.
- Web:
  - `apps/web/src/zkp/zkauthRotation.ts` + `zkp/zkauth.ts` (`createZkAuthEpoch`,
    `generateZkAuthProofFromTree`).
  - `wallet/factorEnvelope.ts` (payload v1/v2 strict union), `wallet/mfaFlow.ts`,
    `api.ts`, `LoginPage.tsx`, `SecurityPage.tsx`, `EnrollZkAuthPage.tsx` (enroll ra v2).
- Docs: `docs/zkauth-architecture.md` đã chuyển từ "dự kiến" sang "đã triển khai";
  README cập nhật; plan đầy đủ tại `docs/superpowers/plans/2026-07-15-zkauth-epoch-root-rotation.md`.

### Kết quả validation (lượt chạy gần nhất, tất cả exit 0)

- `npm run db:generate`
- `npm run lint`
- `npm run build`
- `npm test` (API Vitest)
- `npm run test:browser` (Playwright)

## Quyết định bảo mật quan trọng (giữ nguyên)

- Envelope ngoài giữ version 1; chỉ payload zkAuth mã hóa chuyển v1 -> v2.
- API không bao giờ nhận/giải mã `totpSecret`, `treeJson`, mã TOTP hoặc witness dạng plaintext.
- KHÔNG dùng khóa/ví backend để tự động rotation hay truy cập secret.
- Factor payload v1 cũ vẫn bắt buộc MFA (không hạ xuống password-only); cần revoke/re-enroll
  một lần mới có khả năng rotation.
- Login-triggered rotation chỉ cấp session sau khi proof theo newRoot thành công.

## Việc còn lại (TÙY CHỌN — chỉ là dọn trùng lặp, không phải bug)

1. `apps/web/src/pages/SecurityPage.tsx` (~:98 và :139): `handleCleanup` và `handleRotate`
   lặp scaffolding wallet-operation -> tách helper `withWalletOperation`.
2. `apps/web/tests/independent-zk-factors-harness.tsx` (:229-267 vs :163-198):
   `mountZkAuthEnrollment` lặp simulator của `mountZkPassEnrollment` -> tham số hóa 1 helper theo factor type.
3. `apps/api/src/factor.test.ts` (:402-460) và `apps/api/src/zk-routes.test.ts` (:490-534):
   cặp test cleanup/grace-period trùng fixture -> gộp bằng `it.each`.
4. `apps/web/tests/independent-zk-factors.browser.spec.ts:53`: assertion
   `indexOf(...).toBeLessThan(...)` thừa vì đã có `toEqual([...])` -> xóa.

## Lưu ý

- `.claude/` và `CLAUDE.md` đã được thêm vào `.gitignore` (repo dùng quy ước `AGENTS.md`).
- Trước khi PR: `npm run lint`, `npm test`, `npm run build`; thêm `npm run test:contracts`
  nếu đụng Solidity/deploy.
