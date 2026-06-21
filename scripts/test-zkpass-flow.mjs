/**
 * Full ZKPass flow test with debugging
 */
const BASE = "http://localhost:4000/v1";
const testId = Date.now();
const email = `zkpass-${testId}@test.com`;
const password = "TestPass123!";

let accessToken = "";
let mfaChallengeId = "";
let zkFactorId = "";
let nonce = "";
let stubProof;

import crypto from "node:crypto";

function genCommitment(uid) {
  const hash = crypto.createHash("sha256").update(uid + ":" + "stub-secret").digest("hex");
  return "0x" + crypto.createHash("sha256").update(hash + ":" + uid).digest("hex");
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...options.headers };
  if (accessToken) headers["Authorization"] = `Bearer ${accessToken}`;
  const res = await fetch(`${BASE}${path}`, {
    ...options,
    headers,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  let data;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, ok: res.ok, data };
}

function assert(condition, msg) {
  if (!condition) { console.error(`❌ FAIL: ${msg}`); process.exit(1); }
  console.log(`  ✅ ${msg}`);
}

async function main() {
  console.log(`\n🧪 ZKPass Full Flow Test (ID: ${testId})\n`);

  // ── 1. Register ──────────────────────────────────
  console.log("1️⃣  Register");
  const reg = await api("/auth/register", {
    method: "POST",
    body: { email, password, displayName: "ZKPass Test" },
  });
  console.log(`  Response: ${JSON.stringify(reg.data).substring(0, 100)}...`);
  assert(reg.status === 201, `Register: 201 (got ${reg.status})`);

  // ── 2. Login (no MFA yet) ────────────────────────
  console.log("\n2️⃣  Login (no MFA)");
  const login1 = await api("/auth/login", { method: "POST", body: { email, password } });
  console.log(`  Response status: ${login1.data.status}`);
  assert(login1.status === 200, `Login: 200 (got ${login1.status})`);
  assert(login1.data.status === "authenticated", "Authenticated directly");
  accessToken = login1.data.accessToken;

  // ── 3. Enroll ZKPass factor ──────────────────────
  console.log("\n3️⃣  Enroll ZKPass factor");
  const uid = `zkp-user-${testId}`;
  const commitment = genCommitment(uid);
  const enroll = await api("/factors/zkpass/enroll", {
    method: "POST",
    body: {
      uid,
      commitment,
      publicKey: "0x" + "ab".repeat(32),
      circuitVersion: "passwordless-v1",
    },
  });
  console.log(`  Response: ${JSON.stringify(enroll.data)}`);
  assert(enroll.status === 201, `Enroll: 201 (got ${enroll.status})`);
  zkFactorId = enroll.data.factorId;
  console.log(`  Factor: ${zkFactorId}, status: ${enroll.data.status}`);

  // ── 3.5 Verify factor is active via API ──────────
  console.log("\n3.5️⃣  Check factors list");
  const factorsList = await api("/factors", { method: "GET" });
  console.log(`  Factors: ${JSON.stringify(factorsList.data)}`);
  assert(factorsList.ok, "Factors list returned ok");

  const zkFactor = factorsList.data.factors?.find(f => f.id === zkFactorId);
  if (zkFactor) {
    console.log(`  ZKPass factor status: ${zkFactor.status}`);
  }

  // ── 4. Login again → MFA required ────────────────
  console.log("\n4️⃣  Login (expecting MFA)");
  const login2 = await api("/auth/login", { method: "POST", body: { email, password } });
  console.log(`  Response: ${JSON.stringify(login2.data).substring(0, 200)}`);
  assert(login2.status === 200, `Login2: 200 (got ${login2.status})`);

  if (login2.data.status === "requires_mfa") {
    mfaChallengeId = login2.data.challengeId;
    const factors = login2.data.factors || [];
    console.log(`  MFA required! challengeId: ${mfaChallengeId}`);
    console.log(`  Available factors: ${factors.length} (${factors.map(f => f.type + ':' + f.status).join(', ')})`);
    assert(mfaChallengeId, "Got MFA challengeId");
    assert(factors.length > 0, "Has at least one factor");
  } else {
    console.log(`  Status: ${login2.data.status} — MFA NOT triggered!`);
    accessToken = login2.data.accessToken;
  }

  // ── 5. Create ZKPass challenge ────────────────────
  if (!mfaChallengeId) {
    console.log("\n❌ Can't proceed: No MFA challenge. Trying enroll with direct activation...");
    process.exit(1);
  }

  console.log("\n5️⃣  Create ZKPass challenge");
  const challenge = await api("/zkpass/challenge", {
    method: "POST",
    body: { uid, challengeId: mfaChallengeId },
  });
  console.log(`  Response: ${JSON.stringify(challenge.data)}`);
  assert(challenge.status === 201 || challenge.status === 200,
    `Challenge: 200/201 (got ${challenge.status})`);
  nonce = challenge.data.nonce;
  console.log(`  Nonce: ${nonce}`);

  // ── 6. Generate stub proof ────────────────────────
  console.log("\n6️⃣  Generate stub proof");
  const stub = await api("/zkpass/stub-proof", {
    method: "POST",
    body: { uid, nonce },
  });
  console.log(`  Response status: ${stub.status}`);
  assert(stub.status === 200, `Stub proof: 200 (got ${stub.status})`);
  stubProof = stub.data.proof;
  console.log(`  Commitment: ${stubProof.pub_signals[0].substring(0, 20)}...`);
  console.log(`  AuthHash: ${stubProof.pub_signals[1].substring(0, 20)}...`);

  // ── 7. Verify proof via MFA challenge verify ──────
  console.log("\n7️⃣  Verify ZKPass proof (via challenge verify)");
  const verify = await api("/auth/challenge/verify", {
    method: "POST",
    body: {
      challengeId: mfaChallengeId,
      factorId: zkFactorId,
      token: "000000",
      proofData: stubProof,
    },
  });
  console.log(`  Response: ${JSON.stringify(verify.data).substring(0, 300)}`);
  assert(verify.status === 200, `Verify MFA: 200 (got ${verify.status})`);
  assert(verify.data.status === "authenticated", "MFA authenticated!");

  // ── Summary ───────────────────────────────────────
  console.log("\n═══════════════════════════════════════");
  console.log("✅ All ZKPass flow tests passed!");
  console.log("═══════════════════════════════════════\n");
}

main().catch((err) => {
  console.error("\n❌ Test failed:", err.message);
  process.exit(1);
});
