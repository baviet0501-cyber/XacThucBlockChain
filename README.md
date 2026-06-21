# Blockchain MFA

Hệ thống xác thực đa yếu tố (MFA) kết hợp **Zero-Knowledge Proof (ZKP)** và **blockchain** để neo (anchor) sự kiện xác thực lên on-chain, đảm bảo tính toàn vẹn, không thể tiết lộ thông tin người dùng, và có thể kiểm chứng độc lập.

Dự án là npm workspace TypeScript gồm: API (Express + Prisma), Web (Vite + React), Smart Contracts (Hardhat) và bộ công cụ ZKP (circom + snarkjs).

---

## 📑 Mục lục

- [Tính năng chính](#-tính-năng-chính)
- [Kiến trúc tổng quan](#-kiến-trúc-tổng-quan)
- [Yêu cầu môi trường](#-yêu-cầu-môi-trường)
- [Cài đặt nhanh](#-cài-đặt-nhanh)
- [Các lệnh thường dùng](#-các-lệnh-thường-dùng)
- [Cấu hình biến môi trường](#-cấu-hình-biến-môi-trường)
- [Cơ sở dữ liệu](#-cơ-sở-dữ-liệu)
- [API REST](#-api-rest)
- [Ứng dụng Web](#-ứng-dụng-web)
- [Smart Contracts](#-smart-contracts)
- [Zero-Knowledge Proof (ZKP)](#-zero-knowledge-proof-zkp)
- [Tài khoản demo](#-tài-khoản-demo)
- [Kiểm thử](#-kiểm-thử)
- [Quy ước đóng góp](#-quy-ước-đóng-góp)
- [Bảo mật](#-bảo-mật)

---

## ✨ Tính năng chính

- **Đăng ký / Đăng nhập** bằng mật khẩu + MFA (TOTP hoặc ZK).
- **Nhiều loại yếu tố xác thực**:
  - `password` – mật khẩu (Argon/BCrypt).
  - `totp` – mã 6 chữ số RFC 6238 (otplib). **Một tài khoản chỉ có một mã active**; phải thu hồi factor cũ mới sinh được mã mới.
  - `zk_passwordless` (ZKPass) – người dùng nhập passphrase → derive private key (PBKDF2, Web Crypto) **ở client**; chỉ commitment công khai gửi lên server; login sinh ZK proof. Phải có circuit Groth16 thật để verify đầy đủ (demo dùng stub chỉ đối chiếu commitment).
  - `zk_totp` (zkAuth) – TOTP RFC 6238 + Merkle proof chứng minh mã thuộc cây đã đăng ký lúc enroll. Secret mã hoá server-side để verify token; Merkle tree lưu client-side (localStorage).
- **Zero-Knowledge Proof**: sinh và kiểm chứng proof bằng snarkjs; Merkle tree để chứng minh thành viên.
- **Audit trail neo blockchain**: mỗi `AuthEvent` được hash và **anchor** lên contract `AuthAuditTrail.sol`. Nếu chưa cấu hình RPC, hệ thống chạy ở chế độ **simulated** (giả lập).
- **Refresh token + session** có giới hạn thời gian (access 15m, refresh 30d).
- **Rate limiting, Helmet, CORS** ở tầng middleware.
- **Web đa ngôn ngữ** (vi/en) với dark/light theme.

---

## 🏗 Kiến trúc tổng quan

```
┌──────────────┐      HTTPS/JSON       ┌──────────────────────┐      EVM RPC      ┌─────────────────┐
│  apps/web    │  ───────────────────▶ │      apps/api        │ ────────────────▶ │  apps/contracts │
│  Vite/React  │   /v1 (Bearer JWT)    │  Express + Prisma    │  anchor audit     │  Hardhat/Solidity│
│  (port 5173) │  ◀─────────────────── │  (port 4000)         │                   │  AuthAuditTrail  │
└──────────────┘                       └──────────────────────┘                   └─────────────────┘
                                              │   ▲
                            PostgreSQL        │   │ in-memory / Redis
                                              ▼   │
                                       ┌─────────────────┐    proving/verifying     ┌────────────────┐
                                       │  PostgreSQL DB  │ ◀──────────────────────▶ │  zkp/ (circom) │
                                       │  (Prisma)       │   snarkjs keys/witness   │  passwordless  │
                                       └─────────────────┘                          └────────────────┘
```

Các gói chia sẻ type/schema qua `packages/shared` (`@blockchain-mfa/shared`).

---

## 🧰 Yêu cầu môi trường

- **Node.js** ≥ 20 (khuyến nghị LTS).
- **PostgreSQL** ≥ 14 (có thể dùng Docker hoặc cài native qua `scripts/setup-postgres-native.ps1`).
- *(tuỳ chọn)* **Redis** – nếu không có, API tự fallback sang in-memory store.
- *(tuỳ chọn)* **circom** + **snarkjs** – chỉ cần nếu compile/verify ZK thật; demo có stub proof.
- *(tuỳ chọn)* **Hardhat node** – để anchor audit thật thay vì simulated.

---

## 🚀 Cài đặt nhanh

```bash
# 1. Clone & cài dependency toàn workspace
git clone <repo-url> blockchain-mfa && cd blockchain-mfa
npm install

# 2. Cấu hình biến môi trường
cp apps/api/.env.example apps/api/.env
#    → sửa DATABASE_URL, JWT_SECRET, APP_ENCRYPTION_KEY cho máy của bạn

# 3. Khởi tạo database (Prisma)
npm run db:generate
npm run db:migrate
npm run db:seed            # tạo 5 user demo + sự kiện audit

# 4. Chạy dev (API + Web song song)
npm run dev
#    API:  http://localhost:4000
#    Web:  http://localhost:5173
```

> 💡 Trên Windows, nếu gặp lỗi native module của bcrypt/Prisma, chạy `scripts/setup-postgres-native.ps1` hoặc `node scripts/check-native-infra.mjs`.

---

## 🛠 Các lệnh thường dùng

Chạy ở **thư mục gốc** (root) trừ khi ghi chú thêm.

| Lệnh                       | Mô tả                                                          |
| -------------------------- | ------------------------------------------------------------- |
| `npm install`              | Cài dependency cho cả workspace                               |
| `npm run dev`              | Chạy API + Web song song (concurrently)                       |
| `npm run dev:api`          | Chỉ chạy API (`tsx watch`)                                    |
| `npm run dev:web`          | Chỉ chạy Web (Vite)                                           |
| `npm run dev:contracts`    | Chỉ chạy Hardhat node nội bộ                                  |
| `npm run build`            | Build `packages/shared` → `apps/api` → `apps/web`             |
| `npm run build:contracts`  | Compile Solidity (`hardhat compile`)                          |
| `npm run lint`             | Kiểm tra type: `tsc --noEmit`                                 |
| `npm run test`             | Chạy Vitest suite của API                                     |
| `npm run test:contracts`   | Chạy test Hardhat (Solidity)                                  |
| `npm run db:generate`      | Sinh Prisma Client                                            |
| `npm run db:migrate`       | Tạo/áp dụng migration (`prisma migrate dev`)                  |
| `npm run db:seed`          | Seed dữ liệu demo                                             |

Lệnh riêng cho từng workspace: `npm run <script> -w apps/api`, `-w apps/web`, `-w apps/contracts`, `-w zkp`.

---

## 🔐 Cấu hình biến môi trường

Tạo `apps/api/.env` từ `apps/api/.env.example`:

```env
# API runtime
PORT=4000
WEB_ORIGIN=http://localhost:5173
ISSUER_NAME=Blockchain MFA Demo

# PostgreSQL
DATABASE_URL=postgresql://mfa:mfa_dev_password@localhost:5432/blockchain_mfa?schema=public

# (tuỳ chọn) Redis – để trống để fallback in-memory
REDIS_URL=

# Khoá mã hoá secret (AES GCM) cho TOTP/recovery – 32 byte
APP_ENCRYPTION_KEY=dev-only-change-me-32-byte-secret!

# JWT
JWT_SECRET=dev-jwt-secret-change-in-production
JWT_EXPIRES_IN=15m
REFRESH_EXPIRES_IN=30d

# (tuỳ chọn) Blockchain anchoring – để trống để dùng simulated
RPC_URL=
PRIVATE_KEY=
AUDIT_CONTRACT_ADDRESS=
MERKLE_ROOT_REGISTRY_ADDRESS=
```

Các giá trị này được đọc trong `apps/api/src/config.ts`. **Bắt buộc**: `DATABASE_URL`, `APP_ENCRYPTION_KEY`, `JWT_SECRET`.

---

## 🗄 Cơ sở dữ liệu

Dùng **PostgreSQL** + **Prisma**. Schema nằm ở `apps/api/prisma/schema.prisma`. Các model chính:

| Model             | Vai trò                                                                |
| ----------------- | --------------------------------------------------------------------- |
| `User`            | Người dùng, có `roles[]` (owner/admin/member/viewer)                  |
| `Credential`      | Thông tin đăng nhập (`password` hoặc `uidHash` cho ZKPass)             |
| `Factor`          | Yếu tố MFA: TOTP (secret mã hoá) / ZKPass / zkAuth                    |
| `RecoveryCode`    | Mã khôi phục (hash)                                                   |
| `Session`         | Phiên đăng nhập, lưu `tokenHash`, `factorsUsed/Required`              |
| `MfaChallenge`    | Challenge MFA có TTL (`CHALLENGE_TTL_MINUTES = 5`)                    |
| `AuthEvent`       | Sự kiện xác thực – có `eventHash`, `proofHash`, `merkleRoot`, anchor  |
| `AuditAnchor`     | Thông tin neo on-chain (txHash, blockNumber, chainId)                 |
| `ContractState`   | Trạng thái contract đã deploy                                         |
| `MerkleTreeCache` | Cache Merkle tree cho factor zkAuth                                   |

Lệnh quản lý:

```bash
npm run db:generate        # sinh @prisma/client
npm run db:migrate         # tạo migration mới + apply
npm run db:seed            # nạp dữ liệu demo
```

---

## 🌐 API REST

API mount ở `/v1` (cũng alias `/api`). Các route được đăng ký qua `createApp()` trong `apps/api/src/app.ts`.

### Auth (`apps/api/src/modules/auth.ts`)

| Method | Endpoint                | Auth | Mô tả                                       |
| ------ | ----------------------- | ---- | ------------------------------------------ |
| POST   | `/v1/auth/register`     | –    | Đăng ký user mới + cấp token               |
| POST   | `/v1/auth/login`        | –    | Đăng nhập → trả `requires_mfa` hoặc token  |
| POST   | `/v1/auth/challenge/verify` | – | Xác minh challenge MFA (TOTP/ZK)            |
| POST   | `/v1/auth/refresh`      | –    | Đổi access token bằng refresh token        |
| POST   | `/v1/auth/logout`       | ✅   | Thu hồi session hiện tại                   |
| GET    | `/v1/auth/me`           | ✅   | Thông tin user đang đăng nhập              |

### Factors (`apps/api/src/modules/factor.ts`)

| Method | Endpoint                  | Auth | Mô tả                          |
| ------ | ------------------------- | ---- | ----------------------------- |
| GET    | `/v1/factors`             | ✅   | Liệt kê factor của user       |
| POST   | `/v1/factors/totp/enroll` | ✅   | Bắt đầu đăng ký TOTP (sinh QR)|
| POST   | `/v1/factors/totp/confirm`| ✅   | Xác nhận TOTP bằng mã đầu tiên|
| POST   | `/v1/factors/zkpass/enroll` | ✅ | Đăng ký factor ZKPass         |
| POST   | `/v1/factors/zkauth/enroll` | ✅ | Đăng ký factor zkAuth (sinh TOTP secret + Merkle root; trả otpauthUri) |
| POST   | `/v1/factors/zkauth/confirm`| ✅ | Kích hoạt zkAuth bằng mã TOTP đầu tiên (lên active + sinh recovery codes) |
| DELETE | `/v1/factors/:id`         | ✅   | Thu hồi factor                |

> **Lưu ý enroll:** `POST /v1/factors/totp/enroll` trả `409 FACTOR_008` nếu user đã có factor TOTP đang active. Response không còn trả `verificationCode` (tránh rò rỉ mã).

### ZK Pass (`apps/api/src/modules/zkpass.ts`)

| Method | Endpoint                  | Auth | Mô tả                                       |
| ------ | ------------------------- | ---- | ------------------------------------------ |
| POST   | `/v1/zkpass/challenge`    | –    | Tạo challenge cho ZKPass login             |
| POST   | `/v1/zkpass/verify`       | –    | Verify ZK proof + cấp token                |
| POST   | `/v1/zkpass/stub-proof`   | ✅   | Sinh stub proof (demo, không cần circom)   |

### ZK Auth (`apps/api/src/modules/zkauth.ts`)

| Method | Endpoint                   | Auth | Mô tả                              |
| ------ | -------------------------- | ---- | --------------------------------- |
| POST   | `/v1/zkauth/challenge`     | –    | Tạo challenge zkAuth              |
| POST   | `/v1/zkauth/verify`        | –    | Verify Merkle proof + cấp token   |
| POST   | `/v1/zkauth/enroll-data`   | ✅   | Lấy dữ liệu để dựng Merkle tree   |

### Audit (`apps/api/src/modules/audit.ts`)

| Method | Endpoint                | Auth | Mô tả                              |
| ------ | ----------------------- | ---- | --------------------------------- |
| GET    | `/v1/audit/events`      | ✅   | Danh sách sự kiện (có phân trang) |
| GET    | `/v1/audit/events/:id`  | ✅   | Chi tiết một sự kiện              |
| GET    | `/v1/audit/stats`       | ✅   | Thống kê (success rate, byDay...) |

### Blockchain & Health

| Method | Endpoint                    | Auth | Mô tả                              |
| ------ | --------------------------- | ---- | --------------------------------- |
| GET    | `/v1/blockchain/status`     | ✅   | Trạng thái kết nối/anchor mode    |
| GET    | `/v1/blockchain/contracts`  | ✅   | Danh sách contract đã deploy      |
| GET    | `/v1/health`                | –    | Healthcheck DB/Redis/blockchain   |

> Mọi request cần header `Authorization: Bearer <accessToken>`. Khi access token hết hạn, web client tự gọi `/v1/auth/refresh`.

---

## 🖥 Ứng dụng Web

`apps/web` – Vite + React 19 + React Router 7 + TailwindCSS v4. Cấu trúc:

```
apps/web/src/
├── App.tsx                 # Router chính + guard isAuthenticated
├── api.ts                  # HTTP client (fetch, auto-refresh)
├── crypto.ts               # helper crypto ở trình duyệt
├── components/
│   ├── auth/               # BrandPanel (màn login/đăng ký)
│   ├── layout/             # Shell, Sidebar, Topbar, ThemeInitializer
│   └── ui/                 # Button, Card, Input, Toast, Badge...
├── hooks/                  # useSession, useI18n, useTheme, useAudits...
├── i18n/                   # en.ts, vi.ts
├── pages/                  # LoginPage, RegisterPage, DashboardPage...
└── zkp/                    # zkauth.ts (browser-side proof)
```

Các route chính (định nghĩa trong `App.tsx`):

| Route             | Yêu cầu đăng nhập | Trang                         |
| ----------------- | ----------------- | ----------------------------- |
| `/login`          | ❌                 | Đăng nhập                    |
| `/register`       | ❌                 | Đăng ký tài khoản            |
| `/`               | ✅                 | Dashboard                    |
| `/security`       | ✅                 | Quản lý factors / bảo mật    |
| `/enroll/totp`    | ✅                 | Đăng ký TOTP                 |
| `/enroll/zkpass`  | ✅                 | Đăng ký ZKPass               |
| `/enroll/zkauth`  | ✅                 | Đăng ký zkAuth               |
| `/audit`          | ✅                 | Xem audit events / stats     |
| `/onboarding`     | –                 | Wizard onboarding lần đầu    |
| `/zkpass`         | redirect          | → `/enroll/zkpass` (legacy)  |

Web gọi API qua `apps/web/src/api.ts` với prefix `/v1`; Vite proxy về `http://localhost:4000`.

---

## 📜 Smart Contracts

Nằm ở `apps/contracts` (Hardhat + zkSync Era toolchain). Các contract chính trong `apps/contracts/contracts/`:

- **`AuthAuditTrail.sol`** – nhận `eventHash` của `AuthEvent`, emit event on-chain để làm audit anchor bất biến. Được API gọi tự động (async) mỗi khi login/register/verify.
- **`CommitmentRegistry.sol`** – đăng ký commitment của ZKPass khi enroll, revoke khi user thu hồi factor.
- **`MerkleRootRegistry.sol`** – đăng ký Merkle root của zkAuth khi enroll, revoke khi thu hồi.

```bash
npm run dev:contracts          # chạy Hardhat node nội bộ (port 8545)
npm run build:contracts        # compile Solidity (solc local)
npm run test:contracts         # hardhat test
# Deploy (chạy trong apps/contracts):
npm run deploy:local           # deploy lên localhost (Hardhat in-memory)
npm run deploy:zksync          # deploy lên zkSync Era Sepolia testnet
```

Script deploy:
- Local: `apps/contracts/scripts/deploy.ts` (ethers pattern).
- zkSync: `apps/contracts/deploy/deploy.ts` (zkSync Deployer pattern, tự verify trên explorer).

### 🌉 Deploy lên zkSync Era Sepolia (testnet chính)

```bash
# 1. Tạo ví MetaMask trên zkSync Era Sepolia, nhận ETH test miễn phí từ faucet:
#    https://sepolia.explorer.zksync.io/  →  faucet link
# 2. Copy private key testnet vào apps/contracts/.env:
#    WALLET_PRIVATE_KEY=0x<test-key>
# 3. Compile + deploy:
cd apps/contracts
npm run deploy:zksync
# → in ra 3 contract address (đã auto-verify trên explorer)
# 4. Copy 3 address vào apps/api/.env:
#    AUDIT_CONTRACT_ADDRESS=0x...
#    MERKLE_ROOT_REGISTRY_ADDRESS=0x...
#    COMMITMENT_REGISTRY_ADDRESS=0x...
#    RPC_URL=https://sepolia.era.zksync.dev
#    PRIVATE_KEY=<cùng wallet deploy>
#    CHAIN_ID=300
```

Sau khi cấu hình, mọi enroll ZKPass/zkAuth và sự kiện audit sẽ được anchor **thật sự on-chain** trên zkSync Era Sepolia. Xem tx tại https://sepolia.explorer.zksync.io/.

> **Chi phí:** testnet = 0đ (ETH test free từ faucet). Audit anchoring là **async** — user không phải đợi tx (~2-5s confirm), tx chạy nền sau khi API trả response. Nếu RPC/address chưa cấu hình, app tự fallback về "simulated" off-chain mode.

---

## 🧮 Zero-Knowledge Proof (ZKP)

Bộ công cụ ở `zkp/`:

- **Circuit**: `zkp/circuits/passwordless.circom` – circuit passwordless login.
- **Setup/compile**:
  ```bash
  npm run setup -w zkp     # scripts/setup-zkpass.sh (trusted setup)
  npm run build -w zkp     # scripts/compile-circuit.sh
  ```
- **Server-side**: `apps/api/src/zkp/`
  - `passwordless.ts` – `generateNonce`, `derivePrivateKey`, `computeCommitment`, `verifyZKPassProof`, `generateStubProof`.
  - `merkle.ts` – Merkle tree (độ sâu `ZK_MERKLE_TREE_DEPTH = 8`).
  - `zkauth.ts` – trợ tạ zkAuth.
- **Browser-side**:
  - `apps/web/src/crypto.ts` – SHA-256 thật (Web Crypto `subtle`), **async**.
  - `apps/web/src/crypto/totp.ts` – TOTP RFC 6238 (HMAC-SHA1) tương thích Google Authenticator.
  - `apps/web/src/zkp/zkauth.ts` – dựng Merkle tree & sinh Merkle proof trong trình duyệt.
  - `apps/web/src/zkp/index.ts` – derive key PBKDF2 + sinh proof ZKPass.

Trong môi trường demo (chưa setup proving key), dùng endpoint `/v1/zkpass/stub-proof` để sinh proof giả lập và vẫn chạy đủ luồng.

---

## 👤 Tài khoản demo

Sau khi `npm run db:seed`, có 5 user (mật khẩu mặc định của seed). Ví dụ:

| Email                  | Role    | Ghi chú                          |
| ---------------------- | ------- | -------------------------------- |
| `demo@example.com`     | owner   | TOTP secret: `JBSWY3DPEHPK3PXP`  |
| `admin@example.com`    | admin   |                                  |
| `alice@example.com`    | member  |                                  |
| `bob@example.com`      | member  |                                  |
| `charlie@example.com`  | member  |                                  |

> ⚠️ TOTP secret trên chỉ dành cho môi trường dev/demo. Nhập vào Google Authenticator ("Blockchain MFA Demo") để lấy mã 6 số khi đăng nhập.

Script quản lý user: `node scripts/delete-user.mjs` (xoá user theo email/id).

---

## 🧪 Kiểm thử

```bash
npm run test               # Vitest (apps/api): auth, factor, audit, merkle, zkauth, security
npm run test:contracts     # Hardhat (apps/contracts): AuthAuditTrail.test.ts
npm run lint               # tsc --noEmit toàn workspace
npm run build              # build đầy đủ (verify type-check)
```

Test API dùng Vitest + Supertest (`apps/api/src/*.test.ts`). Test contract dùng Hardhat (`apps/contracts/test/`).

Có thêm script kiểm thử luồng ZKPass:

```bash
node scripts/test-zkpass-direct.mjs
node scripts/test-zkpass-flow.mjs
```

---

## 🤝 Quy ước đóng góp

- Dùng **ESM TypeScript** toàn dự án.
- Import tường minh, tôn trọng ranh giới workspace: dùng `@blockchain-mfa/shared` cho type/schema dùng chung.
- Phong cách: thụt lề 2 khoảng trắng, dùng semicolon, nháy kép `""`, React component `PascalCase`, hàm/biến `camelCase`, test đặt `*.test.ts`.
- **Conventional Commits**: `type(scope): summary`
  - `type`: `feat`, `fix`, `refactor`, `docs`, `test`, `chore`...
  - `scope`: `api`, `web`, `contracts`, `shared`, `zkp`.
  - VD: `feat(api): add zkpass stub-proof endpoint`, `fix(web): redirect legacy /zkpass`.
- PR cần có: mô tả, liên kết issue (nếu có), kết quả test/lint/build, ghi chú migration, ảnh chụp nếu có thay đổi UI.
- Trước khi mở PR, chạy: `npm run lint`, `npm run test`, `npm run build` (+ `npm run test:contracts` nếu động vào Solidity/deploy).

---

## 🛡 Bảo mật

- **Không commit secret thật**: private key, `DATABASE_URL` thật, `JWT_SECRET`, `APP_ENCRYPTION_KEY`, mnemonic ví... Chỉ giữ placeholder trong `.env.example`.
- Giữ giá trị runtime trong file `.env` (đã bị `.gitignore`).
- Phần nhạy cảm cần review kỹ: **auth, roles, CORS, cookie, verify ZK proof, Prisma migration, cấu hình Hardhat network**. Ưu tiên thay đổi nhỏ + có test.
- Đổi `JWT_SECRET` và `APP_ENCRYPTION_KEY` cho môi trường production.
- Chỉ bật RPC/anchoring thật khi đã có private key dành riêng cho testnet.
- **Private key ZKPass nằm ở localStorage**: đúng model zero-knowledge (server không thấy key), nhưng nếu xoá bộ nhớ trình duyệt sẽ mất key → phải thu hồi factor và đăng ký lại. Cảnh báo hiển thị rõ trong UI.
- **Dev-mode ZKPass**: khi chưa có circuit Groth16 thật (`zkp/build/verification_key.json`), server chỉ đối chiếu commitment trong public signals — đây là kiểm tra tối thiểu, **không phải ranh giới bảo mật đầy đủ**. Production cần compile circuit (`npm run setup -w zkp`) + đặt verification key.
- **zkAuth Merkle tree** cũng lưu localStorage; mỗi tree gồm 256 mã TOTP tương lai (~128 phút). Hết hạn → phải re-enroll.

---

> 📖 Xem thêm `AGENTS.md` để biết hướng dẫn chi tiết dành cho agent/contributor.
