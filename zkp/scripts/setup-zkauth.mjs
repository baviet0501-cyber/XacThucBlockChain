#!/usr/bin/env node
import { mkdirSync, existsSync, rmSync, copyFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { run, snarkBin, circomBin, requireCircom } from "./lib/run.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, "../../");
const CIRCUIT = path.join(REPO, "zkp/circuits/zkauth.circom");
const BUILD = path.join(REPO, "zkp/build");
const PTAU = path.join(BUILD, "pot14_final.ptau");
const R1CS = path.join(BUILD, "zkauth.r1cs");
const ZKEY_INIT = path.join(BUILD, "zkauth_0000.zkey");
const ZKEY_FINAL = path.join(BUILD, "zkauth_final.zkey");
const VKEY_BUILD = path.join(BUILD, "zkauth_verification_key.json");
const VKEY_COMMIT = path.join(REPO, "zkp/zkauth_verification_key.json");
const POWER = 14;
// ponytail: local PTAU is fine for thesis prototype; production upgrade is public ceremony.
const entropy = () => `zkauth-${randomBytes(32).toString("hex")}`;

const step = (m) => console.log(`\n▶ ${m}`);
const ok = (m) => console.log(`  ✓ ${m}`);

requireCircom();
mkdirSync(BUILD, { recursive: true });
const node = process.execPath;
const snark = snarkBin();
const circom = circomBin();

if (!existsSync(PTAU)) {
  step(`Phase 1 — Powers of Tau (pot${POWER})`);
  const PTAU_RAW = path.join(BUILD, `pot${POWER}_raw.ptau`);
  const PTAU_CONTRIB = path.join(BUILD, `pot${POWER}_contrib.ptau`);
  run(node, [snark, "powersoftau", "new", "bn128", String(POWER), PTAU_RAW], REPO);
  run(node, [snark, "powersoftau", "contribute", PTAU_RAW, PTAU_CONTRIB, "--name=First", `-e=${entropy()}`], REPO);
  run(node, [snark, "powersoftau", "prepare", "phase2", PTAU_CONTRIB, PTAU], REPO);
  rmSync(PTAU_RAW, { force: true });
  rmSync(PTAU_CONTRIB, { force: true });
  ok(`pot${POWER}_final.ptau ready`);
} else {
  ok(`pot${POWER}_final.ptau exists, skip`);
}

step("Compile circuit (circom)");
const NODE_MODULES = path.join(REPO, "node_modules");
run(circom, [CIRCUIT, "--r1cs", "--wasm", "--sym", "-o", BUILD, "-l", NODE_MODULES, "--O2"], REPO);
ok("zkauth.r1cs + zkauth.wasm");

step("Phase 2 — Groth16 proving key");
run(node, [snark, "groth16", "setup", R1CS, PTAU, ZKEY_INIT], REPO);
run(node, [snark, "zkey", "contribute", ZKEY_INIT, ZKEY_FINAL, "--name=Contributor", `-e=${entropy()}`], REPO);
rmSync(ZKEY_INIT, { force: true });

step("Export verification key");
run(node, [snark, "zkey", "export", "verificationkey", ZKEY_FINAL, VKEY_BUILD], REPO);
copyFileSync(VKEY_BUILD, VKEY_COMMIT);
ok("zkauth_verification_key.json");

step("Circuit stats");
run(node, [snark, "r1cs", "info", R1CS], REPO);

console.log("\n✅ zkAuth setup complete.");
console.log("   r1cs:  " + R1CS);
console.log("   wasm:  " + path.join(BUILD, "zkauth_js/zkauth.wasm"));
console.log("   zkey:  " + ZKEY_FINAL);
console.log("   vkey:  " + VKEY_BUILD + " (commit copy: " + VKEY_COMMIT + ")");
