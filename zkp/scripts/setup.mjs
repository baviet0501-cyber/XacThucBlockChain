#!/usr/bin/env node
// ZKPass trusted setup (Node port của setup-zkpass.sh).
// Sản xuất: r1cs, wasm, passwordless_final.zkey, verification_key.json.
import { mkdirSync, existsSync, rmSync, copyFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { run, snarkBin, circomBin, requireCircom } from "./lib/run.mjs";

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
const node = process.execPath;
const snark = snarkBin();
const circom = circomBin();

// 1. Powers of Tau (bỏ qua nếu ptau đã có)
//    Lưu ý snarkjs 0.7.6: `prepare phase2` KHÔNG được dùng cùng tên file
//    input/output (sẽ corrupt file). Phải ghi ra file tạm rồi rename.
if (!existsSync(PTAU)) {
  step(`Phase 1 — Powers of Tau (pot${POWER})`);
  const PTAU_RAW = path.join(BUILD, `pot${POWER}_raw.ptau`);
  const PTAU_CONTRIB = path.join(BUILD, `pot${POWER}_contrib.ptau`);
  run(node, [snark, "powersoftau", "new", "bn128", String(POWER), PTAU_RAW], REPO);
  run(node, [snark, "powersoftau", "contribute", PTAU_RAW, PTAU_CONTRIB, "--name=First", `-e=${entropy()}`], REPO);
  run(node, [snark, "powersoftau", "prepare", "phase2", PTAU_CONTRIB, PTAU], REPO);
  rmSync(PTAU_RAW, { force: true });
  rmSync(PTAU_CONTRIB, { force: true });
  ok(`pot${POWER}_final.ptau sẵn sàng`);
} else {
  ok(`pot${POWER}_final.ptau đã có, bỏ qua`);
}

// 2. Compile circuit
//    -l <root>/node_modules: circom resolve include path tương đối với file circuit
//    (zkp/circuits/), nên "../node_modules/circomlib" tìm nhầm zkp/node_modules.
//    Add root node_modules vào library search path để tìm circomlib.
step("Compile circuit (circom)");
const NODE_MODULES = path.join(REPO, "node_modules");
run(circom, [CIRCUIT, "--r1cs", "--wasm", "--sym", "-o", BUILD, "-l", NODE_MODULES, "--O2"], REPO);
ok("passwordless.r1cs + passwordless.wasm");

// 3. Groth16 circuit-specific setup
step("Phase 2 — Groth16 proving key");
run(node, [snark, "groth16", "setup", R1CS, PTAU, ZKEY_INIT], REPO);
run(node, [snark, "zkey", "contribute", ZKEY_INIT, ZKEY_FINAL, "--name=Contributor", `-e=${entropy()}`], REPO);
rmSync(ZKEY_INIT, { force: true });

// 4. Export verification key
step("Export verification key");
run(node, [snark, "zkey", "export", "verificationkey", ZKEY_FINAL, VKEY_BUILD], REPO);
copyFileSync(VKEY_BUILD, VKEY_COMMIT); // copy ra ngoài build/ để commit
ok("verification_key.json");

// 5. Thống kê circuit
step("Circuit stats");
run(node, [snark, "r1cs", "info", R1CS], REPO);

console.log("\n✅ ZKPass setup hoàn tất.");
console.log("   r1cs:  " + R1CS);
console.log("   wasm:  " + path.join(BUILD, "passwordless_js/passwordless.wasm"));
console.log("   zkey:  " + ZKEY_FINAL);
console.log("   vkey:  " + VKEY_BUILD + " (commit copy: " + VKEY_COMMIT + ")");
