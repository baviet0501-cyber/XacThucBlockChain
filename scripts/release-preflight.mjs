import fs from "node:fs";
import path from "node:path";

const root = process.cwd();

function readEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const lines = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  const env = {};
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    env[key] = value;
  }
  return env;
}

function isMissing(value) {
  return value == null || value === "";
}

function looksPlaceholder(value) {
  if (isMissing(value)) return true;
  const lowered = String(value).toLowerCase();
  return (
    lowered.includes("change-in-production") ||
    lowered.includes("dev-only") ||
    lowered.includes("placeholder") ||
    lowered === "changeme" ||
    /^0x0+$/.test(value)
  );
}

function fail(message, failures) {
  failures.push(message);
}

const apiEnvPath = path.join(root, "apps/api/.env");
const webEnvPath = path.join(root, "apps/web/.env");
const contractsEnvPath = path.join(root, "apps/contracts/.env");
const verificationKeyPath = path.join(root, "zkp/build/verification_key.json");
const webZkpSourcePath = path.join(root, "apps/web/src/zkp/index.ts");
const webWasmPath = path.join(root, "apps/web/public/zkp/passwordless.wasm");
const webZkeyPath = path.join(root, "apps/web/public/zkp/passwordless_final.zkey");

const apiEnv = readEnvFile(apiEnvPath);
const webEnv = readEnvFile(webEnvPath);
const contractsEnv = readEnvFile(contractsEnvPath);
const failures = [];
const notes = [];

if (!fs.existsSync(apiEnvPath)) fail("Missing apps/api/.env", failures);
if (!fs.existsSync(contractsEnvPath)) fail("Missing apps/contracts/.env", failures);

const apiProofMode = apiEnv.ZKPASS_PROOF_MODE || "stub";
const webProofMode = webEnv.VITE_ZKPASS_REAL_PROOFS === "true" ? "real" : "stub";

if ((apiEnv.BLOCKCHAIN_MODE || "simulated") !== "strict") {
  fail("apps/api/.env must set BLOCKCHAIN_MODE=strict for release rehearsal", failures);
}

for (const key of ["APP_ENCRYPTION_KEY", "JWT_SECRET", "REFRESH_JWT_SECRET"]) {
  if (looksPlaceholder(apiEnv[key])) {
    fail(`apps/api/.env:${key} is missing or still placeholder/dev value`, failures);
  }
}

for (const key of [
  "PRIVATE_KEY",
  "AUDIT_CONTRACT_ADDRESS",
  "MERKLE_ROOT_REGISTRY_ADDRESS",
  "COMMITMENT_REGISTRY_ADDRESS",
  "RPC_URL",
]) {
  if (isMissing(apiEnv[key])) {
    fail(`apps/api/.env:${key} is required for strict rehearsal`, failures);
  }
}

if (looksPlaceholder(apiEnv.PRIVATE_KEY)) {
  fail("apps/api/.env:PRIVATE_KEY still looks placeholder/dev", failures);
}

if (looksPlaceholder(contractsEnv.WALLET_PRIVATE_KEY)) {
  fail("apps/contracts/.env:WALLET_PRIVATE_KEY is missing or still placeholder/dev", failures);
}

if (apiProofMode !== webProofMode) {
  fail(
    `ZKPass proof mode mismatch: api=${apiProofMode}, web=${webProofMode}. Sync apps/api/.env and apps/web/.env`,
    failures
  );
}

if (apiProofMode !== "real") {
  fail("ZKPASS_PROOF_MODE must be real for production release rehearsal", failures);
}

if (apiProofMode === "real" && !fs.existsSync(verificationKeyPath)) {
  fail("Missing zkp/build/verification_key.json for ZKPass real proof mode", failures);
}

if (apiProofMode === "real") {
  if (!fs.existsSync(webWasmPath)) {
    fail("Missing apps/web/public/zkp/passwordless.wasm for browser-side real proof generation", failures);
  }
  if (!fs.existsSync(webZkeyPath)) {
    fail("Missing apps/web/public/zkp/passwordless_final.zkey for browser-side real proof generation", failures);
  }
  if (fs.existsSync(webZkpSourcePath)) {
    const webZkpSource = fs.readFileSync(webZkpSourcePath, "utf8");
    const hasRealCommitmentPath =
      webZkpSource.includes("if (useRealProofs()) {") &&
      webZkpSource.includes("const result = await fullProveZKPass(uid, \"0\", privateKey);");
    if (!hasRealCommitmentPath) {
      fail(
        "apps/web/src/zkp/index.ts is missing a real-proof commitment path for ZKPass enrollment; rollout would mismatch server verification",
        failures
      );
    }
  }
}

if (failures.length > 0) {
  console.error("release preflight: FAIL");
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

notes.push(`api proof mode: ${apiProofMode}`);
notes.push(`web proof mode: ${webProofMode}`);
notes.push(`verification key: ${verificationKeyPath}`);

console.log("release preflight: PASS");
for (const note of notes) console.log(`- ${note}`);
