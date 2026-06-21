import { expect } from "chai";
import { ethers } from "hardhat";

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
    expect(result.blockNumber).to.be.gt(0);
  });

  it("should reject duplicate event hash", async function () {
    const { contract } = await deployFixture();
    const eventHash = ethers.keccak256(ethers.toUtf8Bytes("test-event"));

    await contract.anchorEvent(eventHash);
    await expect(
      contract.anchorEvent(eventHash)
    ).to.be.revertedWith("AuthAuditTrail: already anchored");
  });

  it("should batch anchor events", async function () {
    const { contract } = await deployFixture();
    const hashes = [
      ethers.keccak256(ethers.toUtf8Bytes("event-1")),
      ethers.keccak256(ethers.toUtf8Bytes("event-2")),
      ethers.keccak256(ethers.toUtf8Bytes("event-3")),
    ];

    await contract.batchAnchor(hashes);
    expect(await contract.getEventCount()).to.equal(3);
  });

  it("should pause and unpause", async function () {
    const { contract } = await deployFixture();
    const eventHash = ethers.keccak256(ethers.toUtf8Bytes("test"));

    await contract.pause();
    await expect(
      contract.anchorEvent(eventHash)
    ).to.be.revertedWith("AuthAuditTrail: paused");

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
    const { contract, user1 } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));

    await contract.connect(user1).register(commitment, "uidHash123");
    const active = await contract.verify(commitment);
    expect(active).to.be.true;
  });

  it("should revoke commitment", async function () {
    const { contract, user1 } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));

    await contract.connect(user1).register(commitment, "uidHash123");
    await contract.connect(user1).revoke(commitment);
    const active = await contract.verify(commitment);
    expect(active).to.be.false;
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
    const { contract, user1 } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));

    await contract.connect(user1).setRoot(root);
    const info = await contract.getRoot(root);
    expect(info.user).to.equal(user1.address);
    expect(info.active).to.be.true;
  });
});
