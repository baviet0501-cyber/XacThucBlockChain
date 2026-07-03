#!/usr/bin/env node
// Round-trip prove/verify cho passwordless.circom — smoke test cả ZK pipeline.
// Chạy sau khi đã `zk:setup`. Yêu cầu: passwordless_final.zkey + wasm + vkey.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, "../../");
const BUILD = path.join(REPO, "zkp/build");

const WASM = path.join(BUILD, "passwordless_js/passwordless.wasm");
const ZKEY = path.join(BUILD, "passwordless_final.zkey");
const VKEY = path.join(REPO, "zkp/verification_key.json");

const snarkjs = require("snarkjs");

const step = (m) => console.log(`\n▶ ${m}`);
const ok = (m) => console.log(`  ✓ ${m}`);

// Input mô phỏng app: privateKey derive client-side, uid/nonce do server/session cấp.
const input = {
  uid: "12345",
  nonce: "67890",
  privateKey: "9876543210987654321",
};

step("Groth16 fullProve");
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
ok("proof được sinh ra");
console.log("  publicSignals =", JSON.stringify(publicSignals));

step("Verify (positive)");
const vkey = JSON.parse(readFileSync(VKEY, "utf8"));
const valid = await snarkjs.groth16.verify(vkey, publicSignals, proof);
if (!valid) throw new Error("Verify thất bại — proof không khớp verification_key");
ok("verify = true");

step("Verify (negative —篡改 publicSignals)");
const tampered = [...publicSignals];
tampered[0] = (BigInt(tampered[0]) + 1n).toString();
const tamperedValid = await snarkjs.groth16.verify(vkey, tampered, proof);
if (tamperedValid) throw new Error("Proof bị sửa vẫn verify được — pipeline sai!");
ok("tampered verify = false (đúng)");

step("Assert public binding");
if (publicSignals.length !== 4) {
  throw new Error(`Expected 4 public signals [commitment, authHash, uid, nonce], got ${publicSignals.length}`);
}
if (publicSignals[2] !== input.uid) {
  throw new Error(`Expected publicSignals[2] === uid (${input.uid}), got ${publicSignals[2]}`);
}
if (publicSignals[3] !== input.nonce) {
  throw new Error(`Expected publicSignals[3] === nonce (${input.nonce}), got ${publicSignals[3]}`);
}
ok("publicSignals bind commitment + authHash + uid + nonce");

console.log(`\n✅ Round-trip prove/verify PASS (nPublic=${vkey.nPublic}).`);
