#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const snarkjs = require("snarkjs");
const { buildPoseidon } = require("circomlibjs");

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, "../../");
const BUILD = path.join(REPO, "zkp/build");
const firstExisting = (candidates, label) => {
  const resolved = candidates.find(existsSync);
  if (!resolved) throw new Error(`Missing ${label}; checked: ${candidates.join(", ")}`);
  return resolved;
};
const WASM = firstExisting([
  path.join(BUILD, "zkauth_js/zkauth.wasm"),
  path.join(REPO, "apps/web/public/zkp/zkauth.wasm"),
], "zkAuth wasm");
const ZKEY = firstExisting([
  path.join(BUILD, "zkauth_final.zkey"),
  path.join(REPO, "apps/web/public/zkp/zkauth_final.zkey"),
], "zkAuth proving key");
const VKEY = path.join(REPO, "zkp/zkauth_verification_key.json");
const DEPTH = 8;
const LEAF_COUNT = 1 << DEPTH;

const step = (m) => console.log(`\n▶ ${m}`);
const ok = (m) => console.log(`  ✓ ${m}`);
const toSignal = (x) => BigInt(x).toString();

const poseidon = await buildPoseidon();
console.log(`Using wasm: ${path.relative(REPO, WASM)}`);
console.log(`Using zkey: ${path.relative(REPO, ZKEY)}`);
const poseidonHash = (values) => poseidon.F.toObject(poseidon(values.map(BigInt))).toString();

function buildTree(leaves) {
  const layers = [leaves];
  let current = leaves;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      next.push(poseidonHash([current[i], current[i + 1] ?? current[i]]));
    }
    layers.push(next);
    current = next;
  }
  return { root: current[0], layers };
}

function proofFor(layers, leafIndex) {
  const pathElements = [];
  const pathIndices = [];
  let idx = leafIndex;
  for (let level = 0; level < DEPTH; level++) {
    const layer = layers[level];
    const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
    pathElements.push(layer[siblingIdx] ?? layer[idx]);
    pathIndices.push(idx % 2);
    idx = Math.floor(idx / 2);
  }
  return { pathElements, pathIndices };
}

const timestep = "12345678";
const nonce = "987654321";
const code = "123456";
const leafIndex = 42;
const leaves = Array.from({ length: LEAF_COUNT }, (_, i) => poseidonHash([1000000 + i, timestep]));
leaves[leafIndex] = poseidonHash([code, timestep]);
const tree = buildTree(leaves);
const merkleProof = proofFor(tree.layers, leafIndex);

const input = {
  root: tree.root,
  timestep,
  nonce,
  code,
  pathElements: merkleProof.pathElements,
  pathIndices: merkleProof.pathIndices,
};

step("Groth16 fullProve");
const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);
ok("proof generated");
console.log("  publicSignals =", JSON.stringify(publicSignals));
const [nullifier, rootSignal, timestepSignal, nonceSignal] = publicSignals;

step("Verify (positive)");
const vkey = JSON.parse(readFileSync(VKEY, "utf8"));
const valid = await snarkjs.groth16.verify(vkey, publicSignals, proof);
if (!valid) throw new Error("zkAuth proof did not verify");
ok("verify = true");

step("Verify (negative — tampered root)");
const tamperedRoot = [...publicSignals];
tamperedRoot[1] = toSignal((BigInt(tamperedRoot[1]) + 1n) % BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617"));
const tamperedRootValid = await snarkjs.groth16.verify(vkey, tamperedRoot, proof);
if (tamperedRootValid) throw new Error("tampered zkAuth root signal still verified");
ok("tampered root verify = false");

step("Verify (negative — tampered nonce)");
const tamperedNonce = [...publicSignals];
tamperedNonce[3] = toSignal((BigInt(tamperedNonce[3]) + 1n) % BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617"));
const tamperedNonceValid = await snarkjs.groth16.verify(vkey, tamperedNonce, proof);
if (tamperedNonceValid) throw new Error("tampered zkAuth nonce signal still verified");
ok("tampered nonce verify = false");

step("Assert public binding");
const expectedNullifier = poseidonHash([tree.root, timestep, nonce]);
if (nullifier !== expectedNullifier) {
  throw new Error(`Expected publicSignals[0] nullifier ${expectedNullifier}, got ${nullifier}`);
}
if (rootSignal !== tree.root) {
  throw new Error(`Expected publicSignals[1] root ${tree.root}, got ${rootSignal}`);
}
if (timestepSignal !== timestep) {
  throw new Error(`Expected publicSignals[2] timestep ${timestep}, got ${timestepSignal}`);
}
if (nonceSignal !== nonce) {
  throw new Error(`Expected publicSignals[3] nonce ${nonce}, got ${nonceSignal}`);
}
ok("publicSignals bind nonce/root nullifier + root + timestep + nonce");

console.log(`\n✅ zkAuth round-trip prove/verify PASS (nPublic=${vkey.nPublic}).`);
process.exit(0);
