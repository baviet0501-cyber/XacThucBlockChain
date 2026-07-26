import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const root = process.cwd();

function readEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const env = {};
  for (const rawLine of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq !== -1) env[line.slice(0, eq).trim()] = line.slice(eq + 1).trim();
  }
  return env;
}

function isMissing(value) {
  return value == null || value === "";
}

function looksPlaceholder(value) {
  if (isMissing(value)) return true;
  const lowered = String(value).toLowerCase();
  return lowered.includes("change-in-production") ||
    lowered.includes("dev-only") ||
    lowered.includes("placeholder") ||
    lowered === "changeme" || /^0x0+$/.test(value);
}

const failures = [];
const notes = [];
const fail = (message) => failures.push(message);
const fromRoot = (...parts) => path.join(root, ...parts);

function requireNonempty(relativePath, label = relativePath) {
  const filePath = fromRoot(relativePath);
  if (!fs.existsSync(filePath) || fs.statSync(filePath).size === 0) {
    fail(`Missing or empty ${label}: ${relativePath}`);
    return false;
  }
  return true;
}

function requireTracked(relativePath) {
  try {
    execFileSync("git", ["ls-files", "--error-unmatch", "--", relativePath], {
      cwd: root,
      stdio: "ignore",
    });
  } catch {
    fail(`Release artifact is not tracked by git: ${relativePath}`);
  }
}

function requireVerificationKey(relativePath, expectedPublicSignals) {
  if (!requireNonempty(relativePath, "verification key")) return;
  try {
    const key = JSON.parse(fs.readFileSync(fromRoot(relativePath), "utf8"));
    if (key.protocol !== "groth16" || key.curve !== "bn128" || key.nPublic !== expectedPublicSignals) {
      fail(`${relativePath} is not the expected Groth16/bn128 key with nPublic=${expectedPublicSignals}`);
    }
  } catch {
    fail(`${relativePath} is not valid JSON`);
  }
}

const apiEnvPath = fromRoot("apps/api/.env");
const contractsEnvPath = fromRoot("apps/contracts/.env");
const apiEnv = readEnvFile(apiEnvPath);
const contractsEnv = readEnvFile(contractsEnvPath);

if (!fs.existsSync(apiEnvPath)) fail("Missing apps/api/.env");
if (!fs.existsSync(contractsEnvPath)) fail("Missing apps/contracts/.env");
if (apiEnv.BLOCKCHAIN_MODE !== "strict") fail("apps/api/.env must set BLOCKCHAIN_MODE=strict");
if (apiEnv.ZKPASS_PROOF_MODE !== "real") fail("apps/api/.env must set ZKPASS_PROOF_MODE=real");
if (apiEnv.CHAIN_ID !== "300") fail("apps/api/.env must set CHAIN_ID=300 (zkSync Era Sepolia)");

for (const key of ["APP_ENCRYPTION_KEY", "JWT_SECRET", "REFRESH_JWT_SECRET"]) {
  if (looksPlaceholder(apiEnv[key])) fail(`apps/api/.env:${key} is missing or placeholder/dev`);
}
for (const key of [
  "PRIVATE_KEY", "AUDIT_CONTRACT_ADDRESS", "MERKLE_ROOT_REGISTRY_ADDRESS",
  "COMMITMENT_REGISTRY_ADDRESS", "RPC_URL",
]) {
  if (isMissing(apiEnv[key])) fail(`apps/api/.env:${key} is required for strict rehearsal`);
}
if (looksPlaceholder(apiEnv.PRIVATE_KEY)) fail("apps/api/.env:PRIVATE_KEY looks placeholder/dev");
if (looksPlaceholder(contractsEnv.WALLET_PRIVATE_KEY)) {
  fail("apps/contracts/.env:WALLET_PRIVATE_KEY is missing or placeholder/dev");
}

const assets = [
  "apps/web/public/zkp/passwordless.wasm",
  "apps/web/public/zkp/passwordless_final.zkey",
  "apps/web/public/zkp/zkauth.wasm",
  "apps/web/public/zkp/zkauth_final.zkey",
];
for (const asset of assets) {
  requireNonempty(asset, "browser proving artifact");
  requireTracked(asset);
}

requireVerificationKey("zkp/verification_key.json", 4);
requireVerificationKey("zkp/zkauth_verification_key.json", 4);
requireTracked("zkp/verification_key.json");
requireTracked("zkp/zkauth_verification_key.json");

const zkpassSource = fs.readFileSync(fromRoot("apps/web/src/zkp/index.ts"), "utf8");
const zkauthSource = fs.readFileSync(fromRoot("apps/web/src/zkp/zkauth.ts"), "utf8");
if (!zkpassSource.includes("generateRealZKPassProof") || !zkpassSource.includes("groth16.fullProve")) {
  fail("Web ZKPass real Groth16 generator is missing");
}
if (!zkauthSource.includes("generateZkAuthProofFromTree") || !zkauthSource.includes("groth16.fullProve")) {
  fail("Web zkAuth real Groth16 generator is missing");
}

const activeWebFiles = [
  "apps/web/src/pages/EnrollZkPassPage.tsx",
  "apps/web/src/pages/EnrollZkAuthPage.tsx",
  "apps/web/src/pages/LoginPage.tsx",
  "apps/web/src/wallet/mfaFlow.ts",
  "apps/web/src/zkp/index.ts",
  "apps/web/src/zkp/zkauth.ts",
  "apps/web/src/zkp/zkauthRotation.ts",
];
const forbidden = [/pbkdf2/i, /passphrase/i, /VITE_ZKPASS_REAL_PROOFS/, /useRealProofs\s*\(/, /stubProof/i];
for (const relativePath of activeWebFiles) {
  // A missing file is a preflight failure, not a crash: the gate must still report
  // everything else it collected instead of dying on the first ENOENT.
  if (!fs.existsSync(fromRoot(relativePath))) {
    fail(`Active web file ${relativePath} is missing — update activeWebFiles in this script`);
    continue;
  }
  const source = fs.readFileSync(fromRoot(relativePath), "utf8");
  for (const pattern of forbidden) {
    if (pattern.test(source)) fail(`${relativePath} still contains obsolete active-path token ${pattern}`);
  }
}

function abiSignatures(relativePath) {
  const artifact = JSON.parse(fs.readFileSync(fromRoot(relativePath), "utf8"));
  return new Set(artifact.abi.filter((item) => item.type === "function").map((item) =>
    `${item.name}(${item.inputs.map((input) => input.type).join(",")})`
  ));
}

try {
  const commitments = abiSignatures("apps/contracts/artifacts/contracts/CommitmentRegistry.sol/CommitmentRegistry.json");
  const roots = abiSignatures("apps/contracts/artifacts/contracts/MerkleRootRegistry.sol/MerkleRootRegistry.json");
  for (const signature of ["register(bytes32,bytes32)", "verify(address,bytes32)", "revoke(address,bytes32)"]) {
    if (!commitments.has(signature)) fail(`CommitmentRegistry artifact lacks wallet-scoped ${signature}`);
  }
  for (const signature of ["setRoot(bytes32)", "verify(address,bytes32[],bytes32,bytes32)", "revokeRoot(address,bytes32)"]) {
    if (!roots.has(signature)) fail(`MerkleRootRegistry artifact lacks wallet-scoped ${signature}`);
  }
  const commitmentContract = fs.readFileSync(fromRoot("apps/contracts/contracts/CommitmentRegistry.sol"), "utf8");
  const rootContract = fs.readFileSync(fromRoot("apps/contracts/contracts/MerkleRootRegistry.sol"), "utf8");
  if (!/msg\.sender\s*==\s*user\s*\|\|\s*msg\.sender\s*==\s*owner/.test(commitmentContract)) {
    fail("CommitmentRegistry source lacks wallet-or-owner revoke authorization");
  }
  if (!/msg\.sender\s*==\s*user\s*\|\|\s*msg\.sender\s*==\s*owner/.test(rootContract)) {
    fail("MerkleRootRegistry source lacks wallet-or-owner authorization");
  }
} catch (error) {
  fail(`Unable to validate wallet-scoped contract artifacts: ${error.message}`);
}

if (failures.length) {
  console.error("release preflight: FAIL");
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

notes.push("wallet MFA: real Groth16 only");
notes.push("network: zkSync Era Sepolia (chainId 300)");
notes.push("proving assets: 4 tracked, nonempty");
notes.push("verification keys: ZKPass nPublic=4, zkAuth nPublic=4");
notes.push("contracts: wallet-scoped ABI and revoke authorization checked");
console.log("release preflight: PASS");
for (const note of notes) console.log(`- ${note}`);
