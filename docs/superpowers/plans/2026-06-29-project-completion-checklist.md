# Project Completion Checklist

## Mục tiêu chốt dự án

- demo ổn định end-to-end;
- blockchain MFA minh bạch trạng thái;
- production path không còn stub âm thầm;
- audit và auth có kiểm thử đủ để release.

## Nhóm 1. UI và trải nghiệm vận hành

- [x] Hiển thị rõ trạng thái factor blockchain:
  - `pending_chain_confirm`
  - `pending_revoke`
  - `chain_failed`
- [x] Tự polling factor khi giao dịch còn pending.
- [x] Hiển thị `blockchain status` trên web cho admin.
- [x] Có khu riêng cho factor lỗi / cần can thiệp.
- [x] Có CTA rõ cho retry / re-enroll khi factor lỗi.

## Nhóm 2. Độ ổn định luồng auth

- [x] Giữ session qua `F5` trong cùng browser session.
- [~] Thêm regression test cho:
  - login
  - MFA verify
  - `F5` không mất session
  - logout xóa session
  ghi chú: đã có API regression test `login -> me -> refresh -> logout`.
- [x] Tách access token secret và refresh token secret.
- [x] Rà lại cookie production:
  - `HttpOnly`
  - `Secure`
  - `SameSite`

## Nhóm 3. Blockchain MFA production path

- [x] Có `BLOCKCHAIN_MODE=simulated|strict`.
- [x] Strict mode fail-closed khi chain-state verify không khả dụng.
- [x] Factor blockchain chỉ `active` sau receipt thành công.
- [x] Loại bỏ stub khỏi production path hoàn toàn.
  ghi chú: proof mode production giờ dùng Groth16 thật; web sync proving asset vào `apps/web/public/zkp`, enroll lấy commitment thật từ proof public signal.
- [x] Bắt buộc verification key thật cho ZKPass production.
  ghi chú: preflight fail-closed nếu thiếu vkey hoặc API/Web lệch proof mode.
- [x] Ràng buộc proof với commitment, nonce, uid, circuit version đầy đủ.
  ghi chú: circuit đã public hóa `uid, nonce`; server bind `commitment + uid field + nonce`; enroll/verify chỉ nhận `circuitVersion=v1.0.0` trong real mode.
- [x] Kế hoạch cutover ZKPass production:
  - migrate hoặc re-enroll factor cũ
  - bật proof thật bằng cờ release rõ ràng
  - xác nhận client/server cùng một hệ commitment
  ghi chú: cutover đã chốt bằng `ZKPASS_PROOF_MODE=real`, `VITE_ZKPASS_REAL_PROOFS=true`, re-enroll factor mới trên commitment production thật; preflight fail sớm nếu lệch mode hoặc thiếu asset.

## Nhóm 4. Audit và reconcile

- [~] Tách audit anchor sang outbox/job.
  ghi chú: đã có outbox inline trên `AuthEvent` với `anchorAttempts`, `lastAnchorAttemptAt`, `nextAnchorAttemptAt`; chưa có queue/outbox table riêng.
- [x] Retry + backoff khi anchor thất bại.
- [x] Reconcile DB với on-chain event định kỳ.
- [x] Telemetry cho tx `pending` / `failed`.
  ghi chú: audit stats đã có `failedCount`, `queuedCount`, `retryDueCount`, `retryScheduledCount`; retry `already anchored` giờ được coi là terminal `anchored`, không kẹt fail giả.

## Nhóm 5. zkAuth lifecycle

- [~] Giảm lệ thuộc `localStorage`.
  ghi chú: web đã tự phục hồi `treeJson` từ server cache nếu local mất.
- [x] Hỗ trợ rolling root / rotation.
- [~] Có cách recovery/re-enroll rõ khi mất tree client-side.
  ghi chú: login tự retry với tree từ server; Security page có nút restore tree cho thiết bị.

## Nhóm 6. Test và release gate

- [x] `npm run lint`
- [x] `npm run test`
- [x] `npm run build`
- [x] `npm run test:contracts`
- [x] Manual test:
  - register
  - login password only
  - login MFA
  - enroll/revoke TOTP
  - enroll/revoke zkPass
  - enroll/confirm/revoke zkAuth
  - factor revoke on-chain không login được
  ghi chú: đã xác nhận bằng HTTP runtime thật trong [2026-06-30-manual-qa-log.md](/E:/DOANTN/docs/superpowers/plans/2026-06-30-manual-qa-log.md)
- [x] Kiểm tra `.env` / secret trước release.
- [x] Rotate key thật đã từng lưu trong file local nếu còn dùng.
  ghi chú: local runtime secret đã rotate ngày `2026-06-30`; preflight còn chặn duy nhất `ZKPASS_PROOF_MODE=real`.
- [x] Deploy rehearsal:
  - deploy contracts testnet
  - update API env
  - start app strict mode
  - run smoke auth + factor + audit
  ghi chú: đã deploy rehearsal mới lên zkSync testnet và ghi evidence vào [2026-06-30-release-rehearsal-runbook.md](/E:/DOANTN/docs/superpowers/plans/2026-06-30-release-rehearsal-runbook.md).

## Thứ tự làm tiếp

1. Cân nhắc thêm E2E browser chính thức cho `login/reload/enroll/revoke` để thay cho smoke HTTP.
2. Nếu muốn harden thêm, tách audit outbox thành bảng/job riêng thay vì inline trên `AuthEvent`.
3. Nếu muốn nâng tiếp zkAuth, hoàn thiện recovery khi mất tree trên thiết bị mới.
