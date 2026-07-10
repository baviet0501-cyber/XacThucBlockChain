# ZK Setup (Giai đoạn 1) — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Biến trusted setup của ZKPass thành một script Node có thể chạy lại được trên máy dev, sản xuất ra các artifact Groth16 đã verify (r1cs, wasm, zkey, vkey) để hệ thống thoát khỏi chế độ stub.

**Architecture:** Port `zkp/scripts/setup-zkpass.sh` (bash) sang `zkp/scripts/setup.mjs` (Node ESM). Script gọi circom CLI (compile) và snarkjs CLI (ceremony: Powers of Tau → Groth16 → export vkey) qua một helper `run()`; snarkjs binary được resolve qua trường `bin` của chính package để không phụ thuộc `npx` hay PATH. Một script `test-circuit.mjs` thực hiện round-trip prove→verify bằng API lập trình `snarkjs.groth16` — đây là "cổng self-verify" duy nhất xác nhận setup đúng. Verification key (public) được commit ở `zkp/verification_key.json` (ngoài `build/` bị gitignore) để deployment không phải chạy lại ceremony.

**Tech Stack:** Node ESM, snarkjs 0.7.6 (CLI cho ceremony + API cho prove/verify), circom 2.x, circomlib Poseidon. Circuit hiện hữu `zkp/circuits/passwordless.circom` đã dùng Poseidon đúng — KHÔNG sửa circuit trong giai đoạn này.

- **Bối cảnh quan trọng (đã khảo sát):**
- `circom` CLI hiện **bị hỏng** (global install thiếu `cli.js`) → Task 1 phải sửa trước.
- `snarkjs` 0.7.6 đã có ở root `node_modules` → OK.
- Circuit `passwordless.circom`: public inputs `uid`, `nonce`; private input `privateKey`; outputs `commitment`, `authHash`. Vì vậy `publicSignals` = `[commitment, authHash, uid, nonce]` (4 phần tử).
- `.gitignore` có rule `build/` (dòng 4) + `zkp/**/*.wasm`/`*.zkey`/`*.r1cs` → toàn bộ `zkp/build/` bị ignore, bao gồm cả vkey. Nên vkey phải được commit ở vị trí ngoài `build/`.
- `zkp/package.json` script `test` tham chiếu `scripts/test-circuit.js` nhưng file **không tồn tại**.

**Đính chính quan trọng sau khi chạy setup (2026-06-23):**
- `circom` binary 2.2.3 tải trực tiếp về `scripts/bin/circom.exe` (không phải PATH) — giải pháp cuối cùng của Task 1.
- Circuit compile cần `-l <root>/node_modules` vì circomlib chỉ ở root, không ở `zkp/node_modules` (include path `../node_modules` trong circuit resolve nhầm).
- **`publicSignals` thực tế CHỈ 2 phần tử** (nPublic=2): theo mặc định circom 2.x, mọi `signal input` là private; chỉ `signal output` public. Vậy publicSignals = `[commitment, authHash]`, KHÔNG phải 4. → Stage 3 (ZK wire) SẼ CẦN sửa circuit khai báo `uid`, `nonce` public (dùng `component main { public [uid, nonce] } = Passwordless();`) nếu muốn verify chúng. Đây là scope của **Giai đoạn 2 (ZK fix)**, không phải Stage 1. Stage 1 chỉ verify setup nhất quán (Task 4 assert length 2, không 4).

---

## File Structure

| Hành động | Đường dẫn | Trách nhiệm |
|-----------|-----------|-------------|
| Create | `zkp/scripts/lib/run.mjs` | `run(cmd,args,cwd,opts)` — execFileSync wrapper; `snarkBin()` — resolve CLI snarkjs qua `bin` field; `requireCircom()` — preflight + hướng dẫn cài. |
| Create | `zkp/scripts/setup.mjs` | Orchestrate: Powers of Tau → circom compile → Groth16 setup → contribute → export vkey → copy vkey ra `zkp/verification_key.json`. |
| Create | `zkp/scripts/test-circuit.mjs` | Round-trip: fullProve input cố định → groth16.verify → assert true + đúng shape publicSignals. |
| Delete | `zkp/scripts/setup-zkpass.sh` | Thay bằng setup.mjs. |
| Delete | `zkp/scripts/compile-circuit.sh` | Gộp vào setup.mjs (bước compile). |
| Modify | `zkp/package.json` | Trỏ `setup`/`test` sang `.mjs`; bỏ `build`. |
| Modify | `package.json` (root) | Thêm `zk:setup`, `zk:test` chạy `.mjs` trực tiếp từ root. |
| Modify | `.gitignore` | Cho phép commit `zkp/verification_key.json` (file ngoài `build/`). |

**Lưu ý workspace:** `zkp/` KHÔNG nằm trong `workspaces` của root (chỉ `packages/*`,`apps/*`). Nên root scripts gọi `.mjs` trực tiếp bằng `node zkp/scripts/...`; `createRequire` trong `run.mjs` sẽ resolve snarkjs từ `node_modules` root (Node đi ngược thư mục). Không cần thêm `zkp` vào workspaces.

---

## Task 1: Sửa cài đặt circom CLI — ĐÃ XONG

**Kết quả thực tế (2026-06-23):**
- npm package `circom` (0.5.46, JS wrapper cũ, deprecated) **không dùng được** với circuit `pragma circom 2.1.6`.
- Không có Rust toolchain (cargo/rustup) trên máy.
- **Giải pháp đã áp dụng:** tải binary circom 2.2.3 từ iden3 releases, đặt ở `scripts/bin/circom.exe`.
- Đã gỡ npm shim `circom` cũ.
- Binary tham chiếu tuyệt đối qua `circomBin()` trong `run.mjs` (xem Task 2), không phụ thuộc PATH.

Verify: `E:/DOANTN/scripts/bin/circom.exe --version` → `circom compiler 2.2.3` ✅

**Lưu ý:** `scripts/bin/` bị `.gitignore`? — Không (chỉ `node_modules/`, `dist/`, `build/`). Nhưng binary 12MB nên KHÔNG commit; thêm rule ignore ở Task 6. Mỗi máy dev phải tự tải binary (document ở README, task ngoài scope).

---

## Task 2: Tạo helper `run.mjs` + kiểm tra smoke

**Files:**
- Create: `zkp/scripts/lib/run.mjs`

- [ ] **Step 1: Viết helper**

Create `zkp/scripts/lib/run.mjs`:
```js
// Shared exec helper + snarkjs/circom resolvers cho các setup script.
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const IS_WIN = process.platform === "win32";

/** Đường dẫn tuyệt đối tới CLI entry của snarkjs (qua trường bin). */
export function snarkBin() {
  const pkg = require("snarkjs/package.json");
  return require.resolve("snarkjs/" + pkg.bin.snarkjs);
}

/** Chạy lệnh, thừa kế stdio. shell=true trên Windows để resolve .cmd/.exe native. */
export function run(cmd, args, cwd, opts = {}) {
  console.log(`  $ ${cmd} ${args.join(" ")}`);
  execFileSync(cmd, args, {
    cwd,
    stdio: "inherit",
    shell: IS_WIN,
    ...opts,
  });
}

/** Throw kèm hướng dẫn nếu circom không có. */
export function requireCircom() {
  try {
    execFileSync("circom", ["--version"], { stdio: "ignore", shell: IS_WIN });
  } catch {
    throw new Error(
      "circom CLI không tìm thấy. Cài bằng:\n" +
        "  npm install -g circom\n" +
        "hoặc https://docs.circom.io/getting-started/installation/\n" +
        "Sau đó chạy lại: npm run zk:setup"
    );
  }
}
```

- [ ] **Step 2: Smoke test resolver bằng node one-liner**

Run từ root:
```cmd
node -e "import('./zkp/scripts/lib/run.mjs').then(m => { console.log('snarkBin:', m.snarkBin()); m.requireCircom(); console.log('circom OK'); })"
```
Expected: in đường dẫn `snarkBin` (kết thúc bằng `...snarkjs/build/cli.cjs` hoặc tương tự) và `circom OK`. Nếu lỗi "circom không tìm thấy" → quay Task 1.

- [ ] **Step 3: Commit**

```bash
git add zkp/scripts/lib/run.mjs
git commit -m "feat(zkp): thêm run.mjs helper cho setup script (snarkjs bin resolver + circom preflight)"
```

---

## Task 3: Tạo `setup.mjs` và chạy trusted setup

**Files:**
- Create: `zkp/scripts/setup.mjs`

- [ ] **Step 1: Viết setup.mjs**

Create `zkp/scripts/setup.mjs`:
```js
#!/usr/bin/env node
// ZKPass trusted setup (Node port của setup-zkpass.sh).
// Sản xuất: r1cs, wasm, passwordless_final.zkey, verification_key.json.
import { mkdirSync, existsSync, rmSync, copyFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { run, snarkBin, requireCircom } from "./lib/run.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, "../../");
const CIRCUIT = path.join(REPO, "zkp/circuits/passwordless.circom");
const BUILD = path.join(REPO, "zkp/build");
const PTAU = path.join(BUILD, "pot14_final.ptau");
const R1CS = path.join(BUILD, "passwordless.r1cs");
const ZKEY_INIT = path.join(BUILD, "passwordless_0000.zkey");
const ZKEY_FINAL = path.join(BUILD, "passwordless_final.zkey");
const VKEY_BUILD = path.join(BUILD, "verification_key.json");
const VKEY_COMMIT = path.join(REPO, "zkp/verification_key.json"); // commit được
const POWER = 14;
const entropy = () => `zkpass-${Date.now()}-${Math.random()}`;

const step = (m) => console.log(`\n▶ ${m}`);
const ok = (m) => console.log(`  ✓ ${m}`);

// 0. Preflight
requireCircom();
mkdirSync(BUILD, { recursive: true });

// 1. Powers of Tau (bỏ qua nếu ptau đã có)
if (!existsSync(PTAU)) {
  step(`Phase 1 — Powers of Tau (pot${POWER})`);
  run(process.execPath, [snarkBin(), "powersoftau", "new", "bn128", String(POWER), PTAU], REPO);
  run(process.execPath, [snarkBin(), "powersoftau", "contribute", PTAU, PTAU, "--name=First", `-e=${entropy()}`], REPO);
  run(process.execPath, [snarkBin(), "powersoftau", "prepare", "phase2", PTAU, PTAU], REPO);
  ok("pot" + POWER + "_final.ptau sẵn sàng");
} else {
  ok("pot" + POWER + "_final.ptau đã có, bỏ qua");
}

// 2. Compile circuit
step("Compile circuit (circom)");
run("circom", [CIRCUIT, "--r1cs", "--wasm", "--sym", "-o", BUILD, "--O2"], REPO, { shell: process.platform === "win32" });
ok("passwordless.r1cs + passwordless.wasm");

// 3. Groth16 circuit-specific setup
step("Phase 2 — Groth16 proving key");
run(process.execPath, [snarkBin(), "groth16", "setup", R1CS, PTAU, ZKEY_INIT], REPO);
run(process.execPath, [snarkBin(), "zkey", "contribute", ZKEY_INIT, ZKEY_FINAL, "--name=Contributor", `-e=${entropy()}`], REPO);
rmSync(ZKEY_INIT, { force: true });

// 4. Export verification key
step("Export verification key");
run(process.execPath, [snarkBin(), "zkey", "export", "verificationkey", ZKEY_FINAL, VKEY_BUILD], REPO);
copyFileSync(VKEY_BUILD, VKEY_COMMIT); // copy ra ngoài build/ để commit
ok("verification_key.json");

// 5. Thống kê circuit
step("Circuit stats");
run(process.execPath, [snarkBin(), "r1cs", "info", R1CS], REPO);

console.log("\n✅ ZKPass setup hoàn tất.");
console.log("   r1cs:  " + R1CS);
console.log("   wasm:  " + path.join(BUILD, "passwordless_js/passwordless.wasm"));
console.log("   zkey:  " + ZKEY_FINAL);
console.log("   vkey:  " + VKEY_BUILD + " (commit copy: " + VKEY_COMMIT + ")");
```

- [ ] **Step 2: Chạy setup**

Run từ root:
```cmd
node zkp/scripts/setup.mjs
```
Expected: log qua 5 phase, kết thúc `✅ ZKPass setup hoàn tất.` Lần đầu chạy mất ~1-3 phút (Powers of Tau pot14).

- [ ] **Step 3: Verify artifacts tồn tại**

Run:
```cmd
dir /b zkp\build\passwordless.r1cs zkp\build\passwordless_js\passwordless.wasm zkp\build\passwordless_final.zkey zkp\build\verification_key.json zkp\verification_key.json
```
Expected: 5 file đều tồn tại (không lỗi "Could not find").

- [ ] **Step 4: Kiểm tra vkey là JSON hợp lệ có protocol Groth16**

Run:
```cmd
node -e "const v=require('./zkp/verification_key.json'); console.log('protocol:', v.protocol); console.log('curve:', v.curve); console.log('nPublic:', v.nPublic);"
```
Expected: `protocol: groth16`, `curve: bn128`, `nPublic: 4` (4 public signals: 2 outputs + uid + nonce).

- [ ] **Step 5: Chưa commit** — sẽ commit ở Task 6 sau khi test round-trip pass.

---

## Task 4: Tạo `test-circuit.mjs` — cổng self-verify

Đây là verification chính của cả Stage 1: nếu proof tạo ra verify được với vkey, setup đúng.

**Files:**
- Create: `zkp/scripts/test-circuit.mjs`

- [ ] **Step 1: Viết test round-trip**

Create `zkp/scripts/test-circuit.mjs`:
```js
// Round-trip prove→verify — xác nhận artifact setup nhất quán.
import snarkjs from "snarkjs";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import assert from "node:assert/strict";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BUILD = path.join(__dirname, "../build");
const WASM = path.join(BUILD, "passwordless_js/passwordless.wasm");
const ZKEY = path.join(BUILD, "passwordless_final.zkey");
const VKEY = path.join(BUILD, "verification_key.json");

const vkey = JSON.parse(readFileSync(VKEY, "utf8"));

// Input cố định (field elements < prime bn128).
const input = { uid: "1", nonce: "2", privateKey: "3" };

console.log("▶ Sinh proof...");
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
console.log("  publicSignals:", publicSignals);

console.log("▶ Verify proof...");
const valid = await snarkjs.groth16.verify(vkey, publicSignals, proof);

assert.equal(valid, true, "proof phải verify với vkey đã export");
assert.equal(publicSignals.length, 4, "publicSignals = [commitment, authHash, uid, nonce]");
assert.equal(publicSignals[2], "1", "uid xuất hiện lại ở publicSignals[2]");
assert.equal(publicSignals[3], "2", "nonce xuất hiện lại ở publicSignals[3]");

console.log("\n✅ Round-trip OK: proof sinh và verify thành công.");
```

- [ ] **Step 2: Chạy test**

Run từ root:
```cmd
node zkp/scripts/test-circuit.mjs
```
Expected: `✅ Round-trip OK: proof sinh và verify thành công.` Nếu fail "Cannot find module snarkjs" → đã chạy sai vị trí; chạy từ root. Nếu `verify` trả false → artifact setup sai, chạy lại Task 3.

- [ ] **Step 3: Commit**

```bash
git add zkp/scripts/setup.mjs zkp/scripts/test-circuit.mjs zkp/scripts/lib/run.mjs
git commit -m "feat(zkp): port trusted setup sang Node .mjs + thêm test round-trip

- setup.mjs: Powers of Tau → circom compile → Groth16 → export vkey,
  copy vkey ra zk/verification_key.json để commit (ngoài build/ bị gitignore).
- test-circuit.mjs: fullProve + groth16.verify, assert shape publicSignals.
- lib/run.mjs: exec helper + snarkjs bin resolver + circom preflight."
```

---

## Task 5: Cập nhật package.json scripts + xoá bash cũ

**Files:**
- Modify: `zkp/package.json`
- Modify: `package.json` (root)
- Delete: `zkp/scripts/setup-zkpass.sh`
- Delete: `zkp/scripts/compile-circuit.sh`

- [ ] **Step 1: Cập nhật zkp/package.json**

Modify `zkp/package.json` — thay block `scripts` (dòng 6-10) thành:
```json
  "scripts": {
    "setup": "node scripts/setup.mjs",
    "test": "node scripts/test-circuit.mjs"
  },
```

- [ ] **Step 2: Thêm convenience scripts ở root package.json**

Modify `package.json` (root) — thêm 2 dòng vào block `scripts` (sau dòng `"lint": "tsc --noEmit",`):
```json
    "zk:setup": "node zkp/scripts/setup.mjs",
    "zk:test": "node zkp/scripts/test-circuit.mjs",
```

- [ ] **Step 3: Xoá 2 bash script cũ**

```cmd
del zkp\scripts\setup-zkpass.sh
del zkp\scripts\compile-circuit.sh
```

- [ ] **Step 4: Verify root script chạy được**

Run:
```cmd
npm run zk:test
```
Expected: `✅ Round-trip OK: proof sinh và verify thành công.`

- [ ] **Step 5: Commit**

```bash
git add zkp/package.json package.json
git rm zkp/scripts/setup-zkpass.sh zkp/scripts/compile-circuit.sh
git commit -m "feat(zkp): trỏ npm scripts sang .mjs + thêm zk:setup/zk:test ở root, xoá bash cũ"
```

---

## Task 6: Cho phép commit vkey + commit artifact công khai

**Files:**
- Modify: `.gitignore`
- Create (đã sinh ở Task 3): `zkp/verification_key.json`

- [ ] **Step 1: Bổ sung comment + bảo vệ vkey trong .gitignore**

Modify `.gitignore` — sau block `# ZK circuits` (dòng 37-42), thêm:
```
# Verification key là dữ liệu công khai — commit để deployment verify được
zkp/verification_key.json
```
(Khoản mục này KHÔNG có dấu `!` vì mục đích là **chống quên**: file nằm ngoài `build/` nên mặc định KHÔNG bị ignore — dòng này chỉ là comment tài liệu. Nếu muốn explicit, dùng `!zkp/verification_key.json`.)

Thực tế sửa: thay block hiện tại
```
# ZK circuits
zkp/**/*.ptau
zkp/**/*.zkey
zkp/**/*.wasm
zkp/**/*.r1cs
zkp/**/*.sym
```
thành:
```
# ZK circuits — ignore proving material, KEEP public verification key
zkp/**/*.ptau
zkp/**/*.zkey
zkp/**/*.wasm
zkp/**/*.r1cs
zkp/**/*.sym
# verification_key.json ở zkp/verification_key.json (ngoài build/) được commit
```

- [ ] **Step 2: Kiểm tra git thấy vkey (không bị ignore)**

Run:
```cmd
git check-ignore zkp\verification_key.json
```
Expected: **không in gì** (exit code 1) — nghĩa là file KHÔNG bị ignore. Nếu in ra path → fix gitignore (file đang bị rule nào đó khớp).

- [ ] **Step 3: Stage vkey và kiểm tra diff**

```cmd
git add zkp/verification_key.json
git status --short
```
Expected: thấy `A  zkp/verification_key.json`.

- [ ] **Step 4: Commit**

```bash
git add .gitignore
git commit -m "feat(zkp): commit verification_key.json công khai để deployment thoát stub

- .gitignore: làm rõ chỉ ignore proving material, vkey ở ngoài build/ được commit.
- zkp/verification_key.json: artifact sinh từ setup.mjs (Groth16, bn128, nPublic=4)."
```

---

## Self-Review

**1. Spec coverage:**
- "cài circom" → Task 1. ✅
- "rewrite script setup Node" → Task 2 (helper) + Task 3 (setup.mjs). ✅
- "script tự verify" (cột Test) → Task 4 (test-circuit.mjs round-trip). ✅
- Migration: "không" → không có task DB. ✅ (đúng — Stage 1 không động DB.)
- Phụ thuộc chéo: không (Stage 1 độc lập). ✅

**2. Placeholder scan:** không có "TBD"/"handle edge cases". Mọi code step có code đầy đủ, mọi verify step có command + expected output. ✅

**3. Type consistency:**
- `snarkBin()` dùng ở Task 3 = định nghĩa ở Task 2. ✅
- `requireCircom()` / `run()` consistent. ✅
- publicSignals shape `[commitment, authHash, uid, nonce]` (length 4, uid ở index 2, nonce index 3) — khớp giữa comment circuit và assert ở Task 4. ✅
- VKEY_COMMIT path `zkp/verification_key.json` khớp giữa setup.mjs (Task 3), gitignore (Task 6), và Stage 3 handoff. ✅

---

# Handoff — Giai đoạn 2-5 (outline, chưa phải task bite-sized)

Các giai đoạn sau KHÔNG phụ thuộc tuần tự nghiêm ngặt, nhưng Stage 2→3→4 là chuỗi ZK nên làm theo thứ tự. **Stage 1 phải hoàn tất trước** (cần artifact thật). Stage 5 (Backend) độc lập, làm song song bất cứ lúc nào.

## Giai đoạn 2 — ZK fix (Poseidon client + uid field)
- **Goal:** client (web) derive commitment bằng Poseidon đúng chuẩn circuit; thêm `circomlibjs` dep; đảm bảo uid là public input nhất quán hai phía.
- **Key files:** `apps/web/src/zkp/index.ts` (commitment derivation), `apps/web/package.json` (+`circomlibjs`), `apps/api/src/zkp/passwordless.ts` (kiểm tra `publicSignals` mapping), `zkp/circuits/passwordless.circom` (chỉ đọc — đã đúng Poseidon).
- **Approach:** Cài `circomlibjs` ở `apps/web`. Trong `index.ts`, thay mọi derivation commitment stub bằng `poseidon([privateKey, uid])`; verify kết quả trùng `commitment` public output của proof (Stage 4 sẽ assert). Kiểm tra API map `publicSignals[0]=commitment`, `[1]=authHash`, `[2]=uid`, `[3]=nonce`.
- **Test:** unit test web: `deriveCommitment(pk, uid) === publicSignals[0]` cho input cố định.
- **Risk:** circomlibjs Poseidon phải dùng cùng params (bn128) với circomlib circuit — kiểm tra hash trùng bằng số cố định trước khi tin.
- **Acceptance:** lint + build web pass; unit test Poseidon trùng circuit pass.

## Giai đoạn 3 — ZK wire (bỏ stub, dùng proof thật)
- **Prerequisite:** Stage 1 xong (vkey thật ở `zkp/verification_key.json`).
- **Goal:** API verify bằng Groth16 thật, không fallback stub; tắt dev route `/zkpass/stub-proof`; deploy Groth16 Verifier contract on-chain (tuỳ chọn hardening).
- **Key files:** `apps/api/src/zkp/passwordless.ts:30-50` (`getVerificationKey` phải tìm thấy vkey), `:91-124` (`verifyZKPassProof` — bỏ nhánh stub), `:138-159` (xoá `stubVerify`), `apps/api/src/modules/zkpass.ts:138-166` (xoá route stub-proof), `apps/web/src/zkp/index.ts:71-103` (bỏ fallback `generateStubProof`), `apps/contracts/contracts/` (thêm Groth16 Verifier sinh bởi `snarkjs zkey export solidityverifier`).
- **Migration "revoke legacy":** Enrollment hiện tin commitment client gửi không verify (Stage survey). Khi bật verify thật, mọi `Factor` cũ `type=zk_passwordless` không có proof hợp lệ → cần chính sách: (a) buộc đăng ký lại, hoặc (b) grandfathering. Quyết định trong brainstorming, rồi viết task migrate `Factor` cũ sang `status=revoked` + migration script.
- **Approach:** Sửa `getVerificationKey()` đọc `zkp/verification_key.json` (đường dẫn commit ở Stage 1). Bỏ nhánh `if (!vkey) stubVerify`. Bỏ route stub + web fallback. Sinh Verifier contract: `snarkjs zkey export solidityverifier zkp/build/passwordless_final.zkey apps/contracts/contracts/ZKPassVerifier.sol`, wire vào `CommitmentRegistry` hoặc verify off-chain-only giai đoạn đầu.
- **Test:** unit `verifyZKPassProof` với proof thật (sinh từ test-circuit.mjs) → true; proof giả → false/app-error. Integration: enroll→challenge→verify round-trip dùng prover thật.
- **Risk:** zkSync Era có thể không hỗ trợ Groth16 precompile như Ethereum L1 → verify on-chain zkSync cần kiểm tra; nếu không, verify off-chain + anchor commitment on-chain.
- **Acceptance:** không còn log "stub verification"; test real-path pass; stub route trả 404.

## Giai đoạn 4 — ZK test (E2E + dọn stub còn sót)
- **Goal:** `apps/api/src/zkpass.test.ts` cover verify thật + round-trip; xoá hết code stub còn sót (helper `generateStubProof`, type `StubProof` nếu có).
- **Key files:** tạo `apps/api/src/zkpass.test.ts`; mở rộng `apps/api/src/factor.test.ts` (test enroll verify proof); dọn `apps/web/src/zkp/index.ts` (`generateStubProof`).
- **Approach:** Test fixture sinh proof thật 1 lần (dùng wasm+zkey) cache vào test; `supertest` round-trip register→enroll→challenge→verify→login. Manual: chạy UI thật trên localhost, đăng ký ZKPass, đăng nhập.
- **Test:** chính nó là task test.
- **Acceptance:** `npm run test` cover ZKPass real path; `npm run lint` không còn ref `stub` ngoài comment lịch sử.

## Giai đoạn 5 — Backend (eventHash + rate limit + recovery)
- **Độc lập — làm song song bất kỳ lúc nào.**
- **eventHash:** đã implement (compute SHA-256, anchor on-chain). **Gap:** trộn `Date.now()` → hash không re-verify được. Nếu spec yêu cầu verifiable digest, bỏ `Date.now()` hoặc tách thành `eventId` riêng + `eventHash` deterministic trên (user, outcome, factor). Quyết định trong brainstorming.
- **rate limit:** đã có global (300/min). **Gap:** không tighten per-route login/enroll/verify. Thêm rate limiter thứ cấp chặt hơn (vd login 10/min/IP) cho `/auth/login`, `/auth/challenge/verify`, `/factors/*/enroll`. Key files: `apps/api/src/middleware/rateLimit.ts`, wire ở route.
- **recovery code:** generate + bcrypt cost-12 đã xong. **Gap lớn:** `verifyRecoveryCode()` chỉ test gọi, không có route tiêu thụ; `RecoveryCode.usedAt` không bao giờ ghi. Thêm route `POST /auth/recovery` (verify code → issue JWT/cho reset factor), ghi `usedAt` (one-time), + UI web. Key files: `apps/api/src/modules/auth.ts` (route mới), `apps/api/src/security.ts:187` (đã có helper), `apps/web` (page recovery).
- **Test:** unit recovery verify + one-time; integration recovery login; rate-limit per-route test.
- **Acceptance:** `npm run test` + `npm run lint` pass; recovery login làm được thủ công qua UI.

---
