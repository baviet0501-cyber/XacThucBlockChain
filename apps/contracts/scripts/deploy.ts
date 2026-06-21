import { ethers } from "hardhat";

async function main() {
  console.log("🚀 Deploying contracts...\n");

  // ── AuthAuditTrail ────────────────────────────────
  const AuthAuditTrail = await ethers.getContractFactory("AuthAuditTrail");
  const audit = await AuthAuditTrail.deploy();
  await audit.waitForDeployment();
  const auditAddress = await audit.getAddress();
  console.log(`✅ AuthAuditTrail: ${auditAddress}`);

  // ── CommitmentRegistry ────────────────────────────
  const CommitmentRegistry = await ethers.getContractFactory("CommitmentRegistry");
  const commitment = await CommitmentRegistry.deploy();
  await commitment.waitForDeployment();
  const commitmentAddress = await commitment.getAddress();
  console.log(`✅ CommitmentRegistry: ${commitmentAddress}`);

  // ── MerkleRootRegistry ────────────────────────────
  const MerkleRootRegistry = await ethers.getContractFactory("MerkleRootRegistry");
  const merkle = await MerkleRootRegistry.deploy();
  await merkle.waitForDeployment();
  const merkleAddress = await merkle.getAddress();
  console.log(`✅ MerkleRootRegistry: ${merkleAddress}`);

  console.log("\n📋 Deployment Summary:");
  console.log(`  AuthAuditTrail:     ${auditAddress}`);
  console.log(`  CommitmentRegistry: ${commitmentAddress}`);
  console.log(`  MerkleRootRegistry: ${merkleAddress}`);

  // Save deployment addresses
  const fs = require("fs");
  const path = require("path");

  const networkInfo = await ethers.provider.getNetwork();
  const deployment = {
    network: networkInfo.name,
    chainId: Number(networkInfo.chainId),
    contracts: {
      AuthAuditTrail: auditAddress,
      CommitmentRegistry: commitmentAddress,
      MerkleRootRegistry: merkleAddress,
    },
    timestamp: new Date().toISOString(),
  };

  const deploymentsDir = path.join(__dirname, "../deployments");
  if (!fs.existsSync(deploymentsDir)) {
    fs.mkdirSync(deploymentsDir, { recursive: true });
  }

  const networkName = networkInfo.name;
  fs.writeFileSync(
    path.join(deploymentsDir, `${networkName}.json`),
    JSON.stringify(deployment, null, 2)
  );
  console.log(`\n💾 Deployment saved to deployments/${networkName}.json`);
}

main().catch((error) => {
  console.error("❌ Deployment failed:", error);
  process.exitCode = 1;
});
