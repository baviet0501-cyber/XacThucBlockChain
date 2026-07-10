import { expect } from "chai";
import { ethers } from "hardhat";

/**
 * Assert that a contract call reverts with the given reason string.
 * Replacement for `.to.be.revertedWith(...)` (requires @nomicfoundation/hardhat-chai-matchers
 * which is not installed in this workspace).
 */
async function expectRevert(promise: Promise<unknown>, expectedReason: string): Promise<void> {
  let caught: unknown = null;
  try {
    await promise;
  } catch (err) {
    caught = err;
  }
  expect(caught, "expected transaction to revert").to.not.equal(null);
  const msg =
    caught instanceof Error
      ? caught.message
      : typeof caught === "string"
        ? caught
        : JSON.stringify(caught);
  expect(msg, `expected revert reason "${expectedReason}" not found in: ${msg}`).to.include(
    expectedReason
  );
}

describe("AuthAuditTrail", function () {
  async function deployFixture() {
    const [owner, user1] = await ethers.getSigners();
    const AuthAuditTrail = await ethers.getContractFactory("AuthAuditTrail");
    const contract = await AuthAuditTrail.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user1 };
  }

  it("should deploy with correct owner", async function () {
    const { contract, owner } = await deployFixture();
    expect(await contract.owner()).to.equal(owner.address);
  });

  it("should anchor an event hash", async function () {
    const { contract } = await deployFixture();
    const eventHash = ethers.keccak256(ethers.toUtf8Bytes("test-event"));

    await contract.anchorEvent(eventHash);
    const result = await contract.verifyEvent(eventHash);

    expect(result.exists).to.be.true;
    expect(Number(result.blockNumber)).to.be.gt(0);
  });

  it("should reject duplicate event hash", async function () {
    const { contract, owner } = await deployFixture();
    const eventHash = ethers.keccak256(ethers.toUtf8Bytes("test-event"));

    await contract.anchorEvent(eventHash);
    await expectRevert(contract.anchorEvent(eventHash), "AuthAuditTrail: already anchored");
  });

  it("should batch anchor events", async function () {
    const { contract } = await deployFixture();
    const hashes = [
      ethers.keccak256(ethers.toUtf8Bytes("event-1")),
      ethers.keccak256(ethers.toUtf8Bytes("event-2")),
      ethers.keccak256(ethers.toUtf8Bytes("event-3")),
    ];

    await contract.batchAnchor(hashes);
    expect(Number(await contract.getEventCount())).to.equal(3);
  });

  it("should pause and unpause", async function () {
    const { contract } = await deployFixture();
    const eventHash = ethers.keccak256(ethers.toUtf8Bytes("test"));

    await contract.pause();
    await expectRevert(contract.anchorEvent(eventHash), "AuthAuditTrail: paused");

    await contract.unpause();
    await contract.anchorEvent(eventHash);
    const result = await contract.verifyEvent(eventHash);
    expect(result.exists).to.be.true;
  });

  it("should allow owner transfer", async function () {
    const { contract, user1 } = await deployFixture();
    await contract.transferOwnership(user1.address);
    expect(await contract.owner()).to.equal(user1.address);
  });

  it("should reject anchorEvent from non-owner", async function () {
    const { contract, user1 } = await deployFixture();
    const eventHash = ethers.keccak256(ethers.toUtf8Bytes("test-event"));
    await expectRevert(
      contract.connect(user1).anchorEvent(eventHash),
      "AuthAuditTrail: not owner"
    );
  });

  it("should reject batchAnchor from non-owner", async function () {
    const { contract, user1 } = await deployFixture();
    const hashes = [ethers.keccak256(ethers.toUtf8Bytes("event-1"))];
    await expectRevert(
      contract.connect(user1).batchAnchor(hashes),
      "AuthAuditTrail: not owner"
    );
  });
});

describe("CommitmentRegistry", function () {
  async function deployFixture() {
    const [owner, user1] = await ethers.getSigners();
    const Contract = await ethers.getContractFactory("CommitmentRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user1 };
  }

  it("should register and verify commitment", async function () {
    const { contract, owner } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));

    const uidHash = ethers.sha256(ethers.toUtf8Bytes("uidHash123"));
    await contract.register(commitment, uidHash);
    const active = await contract.verify(owner.address, commitment);
    expect(active).to.be.true;
  });

  it("should revoke commitment", async function () {
    const { contract, owner } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));

    const uidHash = ethers.sha256(ethers.toUtf8Bytes("uidHash123"));
    await contract.register(commitment, uidHash);
    // register() stores the entry under msg.sender, and the owner can revoke it.
    await contract.revoke(owner.address, commitment);
    const active = await contract.verify(owner.address, commitment);
    expect(active).to.be.false;
  });

  it("should let a non-owner self-register", async function () {
    const { contract, user1 } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("uidHash123"));
    await contract.connect(user1).register(commitment, uidHash);
    expect((await contract.getRegistration(user1.address, commitment)).user).to.equal(user1.address);
  });
});

describe("MerkleRootRegistry", function () {
  async function deployFixture() {
    const [owner, user1] = await ethers.getSigners();
    const Contract = await ethers.getContractFactory("MerkleRootRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user1 };
  }

  it("should set and verify Merkle root", async function () {
    const { contract, owner } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));

    await contract.setRoot(root);
    const info = await contract.getRoot(owner.address, root);
    expect(info.user).to.equal(owner.address);
    expect(info.active).to.be.true;
  });

  it("should let a non-owner self-register a root", async function () {
    const { contract, user1 } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));
    await contract.connect(user1).setRoot(root);
    expect((await contract.getRoot(user1.address, root)).user).to.equal(user1.address);
  });
});
