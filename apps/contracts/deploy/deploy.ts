import { HardhatRuntimeEnvironment } from "hardhat/types";
import { Deployer } from "@matterlabs/hardhat-zksync-deploy";
import { Wallet } from "zksync-ethers";
import { formatEther } from "ethers";
import * as dotenv from "dotenv";
import * as fs from "fs";
import * as path from "path";

dotenv.config();

/**
 * Deploys the three MFA contracts to zkSync Era Sepolia (or any zkSync network):
 *   - AuthAuditTrail
 *   - CommitmentRegistry   (ZKPass)
 *   - MerkleRootRegistry   (zkAuth)
 *
 * All three have no constructor args. After deploy, addresses are written to
 * apps/contracts/deployments/<networkName>.json so the API can pick them up.
 */
export default async function (hre: HardhatRuntimeEnvironment) {
  const privateKey = process.env.WALLET_PRIVATE_KEY;
  if (!privateKey) {
    console.error("Missing WALLET_PRIVATE_KEY in apps/contracts/.env");
    process.exit(1);
  }

  const wallet = new Wallet(privateKey);
  const deployer = new Deployer(hre, wallet);

  const deploymentReceipt = async (name: string, contract: any) => {
    const transaction = contract.deploymentTransaction();
    if (!transaction) {
      throw new Error(`${name} deployment transaction is unavailable`);
    }
    const receipt = await transaction.wait();
    if (!receipt || receipt.status !== 1) {
      throw new Error(`${name} deployment transaction failed`);
    }
    const gasPrice = receipt.gasPrice ?? 0n;
    return {
      hash: receipt.hash,
      blockNumber: Number(receipt.blockNumber),
      gasUsed: receipt.gasUsed.toString(),
      feeEth: formatEther(receipt.gasUsed * gasPrice),
    };
  };

  console.log(`Deployer address: ${wallet.address}`);
  console.log(`Network: ${hre.network.name}`);
  console.log("");

  // ── Deploy AuthAuditTrail ────────────────────────────
  const auditArtifact = await deployer.loadArtifact("AuthAuditTrail");
  const audit = await deployer.deploy(auditArtifact);
  await audit.waitForDeployment();
  const auditTx = await deploymentReceipt("AuthAuditTrail", audit);
  const auditAddr = await audit.getAddress();
  console.log(`✓ AuthAuditTrail deployed → ${auditAddr} (${auditTx.hash})`);

  // ── Deploy CommitmentRegistry (ZKPass) ───────────────
  const commitmentArtifact = await deployer.loadArtifact("CommitmentRegistry");
  const commitment = await deployer.deploy(commitmentArtifact);
  await commitment.waitForDeployment();
  const commitmentTx = await deploymentReceipt("CommitmentRegistry", commitment);
  const commitmentAddr = await commitment.getAddress();
  console.log(`✓ CommitmentRegistry deployed → ${commitmentAddr} (${commitmentTx.hash})`);

  // ── Deploy MerkleRootRegistry (zkAuth) ───────────────
  const merkleArtifact = await deployer.loadArtifact("MerkleRootRegistry");
  const merkle = await deployer.deploy(merkleArtifact);
  await merkle.waitForDeployment();
  const merkleTx = await deploymentReceipt("MerkleRootRegistry", merkle);
  const merkleAddr = await merkle.getAddress();
  console.log(`✓ MerkleRootRegistry deployed → ${merkleAddr} (${merkleTx.hash})`);

  // ── Auto-verify on zkSync explorer ───────────────────
  // ── Persist deployment record FIRST (before verify) ─
  // Verification can hang or fail; we don't want that to lose the addresses.
  const chainId = hre.network.config.chainId ?? 300;
  const deploymentsDir = path.join(__dirname, "..", "deployments");
  fs.mkdirSync(deploymentsDir, { recursive: true });
  const recordPath = path.join(deploymentsDir, `${hre.network.name}.json`);
  const apiEnvPath = path.join(deploymentsDir, `${hre.network.name}.api.env`);
  const apiEnv = [
    `CHAIN_ID=${chainId}`,
    `AUDIT_CONTRACT_ADDRESS=${auditAddr}`,
    `COMMITMENT_REGISTRY_ADDRESS=${commitmentAddr}`,
    `MERKLE_ROOT_REGISTRY_ADDRESS=${merkleAddr}`,
    "BLOCKCHAIN_MODE=strict",
    "ZKPASS_PROOF_MODE=real",
    "",
  ].join("\n");

  // ── Auto-verify on zkSync explorer (best-effort, non-fatal) ──
  // Wrap in Promise.race with a per-contract timeout so a hung explorer
  // verification can't block the whole script.
  const verified: { name: string; address: string; status: string }[] = [];
  const verifyWithTimeout = async (name: string, address: string) => {
    const timeoutMs = 60_000;
    try {
      await Promise.race([
        hre.run("verify:verify", {
          contract: `contracts/${name}.sol:${name}`,
          address,
          constructorArguments: [],
        }),
        new Promise((_, reject) =>
          setTimeout(() => reject(new Error("verify timeout")), timeoutMs)
        ),
      ]);
      verified.push({ name, address, status: "verified" });
      console.log(`  ↳ ${name} verified on explorer`);
    } catch (err: any) {
      const msg = err?.message?.slice(0, 100) ?? String(err);
      verified.push({ name, address, status: `verify_skipped: ${msg}` });
      console.log(`  ↳ ${name} verify skipped: ${msg}`);
    }
  };

  fs.writeFileSync(
    recordPath,
    JSON.stringify(
      {
        network: hre.network.name,
        chainId,
        contracts: {
          AuthAuditTrail: auditAddr,
          CommitmentRegistry: commitmentAddr,
          MerkleRootRegistry: merkleAddr,
        },
        transactions: {
          AuthAuditTrail: auditTx,
          CommitmentRegistry: commitmentTx,
          MerkleRootRegistry: merkleTx,
        },
        verified: [], // updated after verify
        deployer: wallet.address,
        timestamp: new Date().toISOString(),
      },
      null,
      2
    )
  );
  fs.writeFileSync(apiEnvPath, apiEnv);

  // Now verify (will update record file at the end).
  for (const [name, address] of [
    ["AuthAuditTrail", auditAddr],
    ["CommitmentRegistry", commitmentAddr],
    ["MerkleRootRegistry", merkleAddr],
  ] as const) {
    await verifyWithTimeout(name, address);
  }

  // Re-write with verification results.
  fs.writeFileSync(
    recordPath,
    JSON.stringify(
      {
        network: hre.network.name,
        chainId,
        contracts: {
          AuthAuditTrail: auditAddr,
          CommitmentRegistry: commitmentAddr,
          MerkleRootRegistry: merkleAddr,
        },
        transactions: {
          AuthAuditTrail: auditTx,
          CommitmentRegistry: commitmentTx,
          MerkleRootRegistry: merkleTx,
        },
        verified,
        deployer: wallet.address,
        timestamp: new Date().toISOString(),
      },
      null,
      2
    )
  );
  fs.writeFileSync(apiEnvPath, apiEnv);

  console.log("");
  console.log("─── Deployment summary ───");
  console.log(`Network:        ${hre.network.name} (chainId ${chainId})`);
  console.log(`AuthAuditTrail: ${auditAddr}`);
  console.log(`CommitmentReg:  ${commitmentAddr}`);
  console.log(`MerkleRootReg:  ${merkleAddr}`);
  console.log(`Record saved:   ${recordPath}`);
  console.log(`API env saved:  ${apiEnvPath}`);
  console.log("");
  console.log("→ Copy this snippet into apps/api/.env:");
  console.log(apiEnv.trimEnd());
  console.log("");
  console.log("→ Explorer: https://sepolia.explorer.zksync.io/");
}
