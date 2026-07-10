# Secret Rotation Checklist

## Bắt buộc rotate trước release

- `apps/api/.env:PRIVATE_KEY`
- `apps/api/.env:JWT_SECRET`
- `apps/api/.env:REFRESH_JWT_SECRET`
- `apps/api/.env:APP_ENCRYPTION_KEY`
- `apps/contracts/.env:WALLET_PRIVATE_KEY` nếu có

## Lý do

- `apps/api/.env` hiện chứa private key local dạng rõ
- key dev từng lộ không được dùng tiếp cho staging/production

## Checklist thực thi

1. Tạo ví deployer mới cho testnet/release
2. Chuyển số dư testnet tối thiểu sang ví mới
3. Cập nhật `PRIVATE_KEY` ở API
4. Cập nhật `WALLET_PRIVATE_KEY` ở contracts deploy
5. Tạo mới `JWT_SECRET`
6. Tạo mới `REFRESH_JWT_SECRET`
7. Tạo mới `APP_ENCRYPTION_KEY`
8. Restart API
9. Login lại để xác nhận token mới hoạt động

## Lệnh gợi ý tạo secret

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

## Kiểm tra sau rotate

- `npm run release:preflight`
- token cũ không còn refresh được
- deploy script vẫn chạy với key mới
- blockchain status vẫn connected
- enroll/revoke factor vẫn gửi tx thành công
- manual QA 2026-06-30 đã xác nhận flow factor chạy lại bình thường sau fix nonce manager; vẫn phải rotate key thật trước release

## Trạng thái hiện tại

- `.gitignore` đã chặn `apps/*/.env`, nên secret local không bị track mặc định
- placeholder trong `.env.example` và `README.md` đang sạch
- ngày `2026-06-30` đã rotate local runtime secret:
  - `apps/api/.env:PRIVATE_KEY`
  - `apps/api/.env:APP_ENCRYPTION_KEY`
  - `apps/api/.env:JWT_SECRET`
  - `apps/api/.env:REFRESH_JWT_SECRET`
  - `apps/contracts/.env:WALLET_PRIVATE_KEY`
- đã chuyển `0.01` ETH testnet sang ví deployer mới; funding tx: `0xf7d3346374085afb732ab4d627abab9f075fa6a801a7b880d0b552a712da8440`
- `apps/api/.env` đã bật `BLOCKCHAIN_MODE=strict`
- `apps/web/.env` đã được tạo với `VITE_ZKPASS_REAL_PROOFS=false` để mode local hiện tại không giả làm rollout production
- `release:preflight` hiện còn fail đúng 1 điểm: `ZKPASS_PROOF_MODE` chưa là `real`

## Không làm

- không copy secret thật vào `.env.example`
- không commit `.env`
- không dùng lại key dev cũ
