# Huong Dan Chay Project Blockchain MFA

Tai lieu nay dung cho repo `XacThucBlockChain`: web React, API Express/Prisma/PostgreSQL, Redis tuy chon va smart contract Hardhat.

## 1. Yeu cau cai dat

- Node.js 24+ va npm 11+.
- PostgreSQL 16 native tren Windows.
- Redis khong bat buoc. Neu khong co Redis, API tu dung in-memory store cho dev.

## 2. Cai dependencies

```powershell
cd E:\DOANTN
npm.cmd install
```

## 3. Tao file moi truong API

```powershell
Copy-Item apps/api/.env.example apps/api/.env
```

Mac dinh API dung:

```text
DATABASE_URL=postgresql://mfa:mfa_dev_password@localhost:5432/blockchain_mfa?schema=public
```

## 4. Chuan bi PostgreSQL native

Kiem tra PostgreSQL:

```powershell
npm.cmd run dev:infra:native
```

Neu PostgreSQL chua chay, start service:

```powershell
Get-Service postgresql*
Start-Service postgresql-x64-16
```

Tao role/database dev va test. Thay password ben duoi bang mat khau superuser `postgres` cua may ban:

```powershell
$env:POSTGRES_PASSWORD='<postgres_password>'
npm.cmd run db:setup:native
Remove-Item Env:\POSTGRES_PASSWORD
```

Script se tao/cap nhat:

```text
User: mfa
Password: mfa_dev_password
Database dev: blockchain_mfa
Database test: blockchain_mfa_test
```

## 5. Migrate va seed database

```powershell
npm.cmd run db:migrate
npm.cmd run db:seed
```

Seed tao user demo:

```text
Email: demo@example.com
Password: DemoPass123!
```

TOTP secret va recovery codes se duoc in ra terminal khi seed lan dau.

## 6. Chay project

```powershell
npm.cmd run dev
```

Mo trinh duyet:

- Web: http://localhost:5173
- API health: http://localhost:4000/health

## 7. Luong demo tren web

1. Vao tab Dang ky MFA.
2. Tao user moi bang email/password.
3. Quet QR bang Google Authenticator hoac nhap manual secret.
4. Nhap ma TOTP 6 so de kich hoat MFA.
5. Sang tab Dang nhap, nhap email/password.
6. Nhap ma TOTP de hoan tat dang nhap.
7. Xem Security Overview va Audit trail.

## 8. Chay test va build

```powershell
npm.cmd run test:native
npm.cmd run test
npm.cmd run build
```

Trong do:

- `test:native` chay integration test tren PostgreSQL native database `blockchain_mfa_test`.
- `test` chay API unit tests va contract tests.
- `build` build API va web.

## 9. Xem DB bang pgAdmin

Tao server trong pgAdmin voi thong tin:

```text
Host: localhost
Port: 5432
Maintenance database: blockchain_mfa
Username: mfa
Password: mfa_dev_password
```

Cac bang chinh:

```text
User
Credential
Factor
RecoveryCode
RefreshToken
MfaChallenge
AuthEvent
AuditAnchor
```

Query mau:

```sql
SELECT id, email, "displayName", roles, "createdAt", "lastLoginAt"
FROM "User";

SELECT id, "userId", type, status, label, "confirmedAt", "createdAt"
FROM "Factor";

SELECT "eventType", outcome, reason, "anchorStatus", "txHash", "createdAt"
FROM "AuthEvent"
ORDER BY "createdAt" DESC
LIMIT 20;
```

## 10. Blockchain local tuy chon

Neu muon anchor audit len Hardhat local:

Terminal 1:

```powershell
npm.cmd run chain
```

Terminal 2:

```powershell
npm.cmd run deploy:local
```

Sau do dien cac gia tri `RPC_URL`, `PRIVATE_KEY`, `AUDIT_CONTRACT_ADDRESS` vao `apps/api/.env`.
Neu bo trong cac bien nay, API se dung simulated audit anchor cho demo offline.

## 11. Loi thuong gap

Neu PowerShell chan `npm`, dung `npm.cmd`.

Neu `Prisma generate` bi `EPERM query_engine-windows.dll.node`, dung process API dang chay roi chay lai:

```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match 'dist/index.js|apps/api' } | Select-Object ProcessId,Name,CommandLine
Stop-Process -Id <PID> -Force
npm.cmd run db:generate
```

Neu quen password `postgres`, tam doi `pg_hba.conf` sang `trust`, restart service, dat lai password bang `ALTER USER postgres WITH PASSWORD '...';`, sau do doi lai `scram-sha-256`.