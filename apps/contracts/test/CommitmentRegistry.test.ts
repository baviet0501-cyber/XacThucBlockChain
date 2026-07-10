import { expect } from "chai";
import { ethers } from "hardhat";

async function expectRevert(promise: Promise<unknown>, expectedReason: string): Promise<void> {
  let caught: unknown = null;
  try {
    await promise;
  } catch (error) {
    caught = error;
  }
  expect(caught, "expected transaction to revert").to.not.equal(null);
  expect(caught instanceof Error ? caught.message : String(caught)).to.include(expectedReason);
}

describe("CommitmentRegistry", function () {
  async function deployFixture() {
    const [owner, user, other] = await ethers.getSigners();
    const Contract = await ethers.getContractFactory("CommitmentRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user, other };
  }

  it("lets a wallet self-register a commitment and records bytes32 identity data", async function () {
    const { contract, user } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(user).register(commitment, uidHash);

    const registration = await contract.getRegistration(commitment);
    expect(registration.user).to.equal(user.address);
    expect(registration.uidHash).to.equal(uidHash);
    expect(registration.active).to.equal(true);
  });

  it("allows only the registering wallet or contract owner to revoke", async function () {
    const { contract, owner, user, other } = await deployFixture();
    const userCommitment = ethers.keccak256(ethers.toUtf8Bytes("user-commitment"));
    const emergencyCommitment = ethers.keccak256(ethers.toUtf8Bytes("emergency-commitment"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(user).register(userCommitment, uidHash);
    await expectRevert(
      contract.connect(other).revoke(userCommitment),
      "CommitmentRegistry: not authorized",
    );
    await contract.connect(user).revoke(userCommitment);
    expect(await contract.verify(userCommitment)).to.equal(false);

    await contract.connect(user).register(emergencyCommitment, uidHash);
    await contract.connect(owner).revoke(emergencyCommitment);
    expect(await contract.verify(emergencyCommitment)).to.equal(false);
  });

  it("preserves the historical owner and list entry when a commitment is reactivated", async function () {
    const { contract, user, other } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("reactivated-commitment"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(user).register(commitment, uidHash);
    await contract.connect(user).revoke(commitment);

    await expectRevert(
      contract.connect(other).register(commitment, uidHash),
      "CommitmentRegistry: not registered user",
    );

    await contract.connect(user).register(commitment, uidHash);
    const registration = await contract.getRegistration(commitment);
    expect(registration.user).to.equal(user.address);
    expect(registration.active).to.equal(true);
    expect(await contract.getCommitmentCount()).to.equal(1n);
  });

  it("reports both the registered user and revoker for normal and emergency revocation", async function () {
    const { contract, owner, user } = await deployFixture();
    const normalCommitment = ethers.keccak256(ethers.toUtf8Bytes("normal-revoke"));
    const emergencyCommitment = ethers.keccak256(ethers.toUtf8Bytes("emergency-revoke"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(user).register(normalCommitment, uidHash);
    const normalReceipt = await (await contract.connect(user).revoke(normalCommitment)).wait();
    const normalEvent = normalReceipt!.logs
      .map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "CommitmentRevoked");
    expect(normalEvent?.args.registeredUser).to.equal(user.address);
    expect(normalEvent?.args.revokedBy).to.equal(user.address);

    await contract.connect(user).register(emergencyCommitment, uidHash);
    const emergencyReceipt = await (await contract.connect(owner).revoke(emergencyCommitment)).wait();
    const emergencyEvent = emergencyReceipt!.logs
      .map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "CommitmentRevoked");
    expect(emergencyEvent?.args.registeredUser).to.equal(user.address);
    expect(emergencyEvent?.args.revokedBy).to.equal(owner.address);
  });
});
