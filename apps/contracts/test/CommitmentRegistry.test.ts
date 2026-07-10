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
    const [owner, user, attacker, other] = await ethers.getSigners();
    const Contract = await ethers.getContractFactory("CommitmentRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user, attacker, other };
  }

  it("scopes copied commitment calldata to each registering wallet", async function () {
    const { contract, user, attacker } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("copied-commitment"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(attacker).register(commitment, uidHash);
    await contract.connect(user).register(commitment, uidHash);

    expect(await contract.verify(attacker.address, commitment)).to.equal(true);
    expect(await contract.verify(user.address, commitment)).to.equal(true);
    expect((await contract.getRegistration(attacker.address, commitment)).user).to.equal(attacker.address);
    expect((await contract.getRegistration(user.address, commitment)).user).to.equal(user.address);
    expect(await contract.getCommitmentCount()).to.equal(2n);
    const first = await contract.commitmentList(0);
    const second = await contract.commitmentList(1);
    expect([first.user, second.user]).to.have.members([attacker.address, user.address]);
    expect(first.commitment).to.equal(commitment);
    expect(second.commitment).to.equal(commitment);
  });

  it("reactivates only the same wallet with the same uidHash and no duplicate list entry", async function () {
    const { contract, user } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("reactivated-commitment"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));
    const differentUidHash = ethers.sha256(ethers.toUtf8Bytes("other@example.com"));

    await contract.connect(user).register(commitment, uidHash);
    await contract.connect(user).revoke(user.address, commitment);
    await expectRevert(
      contract.connect(user).register(commitment, differentUidHash),
      "CommitmentRegistry: uid hash mismatch",
    );
    await contract.connect(user).register(commitment, uidHash);

    const registration = await contract.getRegistration(user.address, commitment);
    expect(registration.user).to.equal(user.address);
    expect(registration.uidHash).to.equal(uidHash);
    expect(registration.active).to.equal(true);
    expect(await contract.getCommitmentCount()).to.equal(1n);
  });

  it("allows only the registered wallet or contract owner to revoke that wallet entry", async function () {
    const { contract, owner, user, other } = await deployFixture();
    const commitment = ethers.keccak256(ethers.toUtf8Bytes("user-commitment"));
    const emergencyCommitment = ethers.keccak256(ethers.toUtf8Bytes("emergency-commitment"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(user).register(commitment, uidHash);
    await expectRevert(
      contract.connect(other).revoke(user.address, commitment),
      "CommitmentRegistry: not authorized",
    );
    await contract.connect(user).revoke(user.address, commitment);
    expect(await contract.verify(user.address, commitment)).to.equal(false);

    await contract.connect(user).register(emergencyCommitment, uidHash);
    await contract.connect(owner).revoke(user.address, emergencyCommitment);
    expect(await contract.verify(user.address, emergencyCommitment)).to.equal(false);
  });

  it("reports registered user and revoker for normal and emergency revocation", async function () {
    const { contract, owner, user } = await deployFixture();
    const normalCommitment = ethers.keccak256(ethers.toUtf8Bytes("normal-revoke"));
    const emergencyCommitment = ethers.keccak256(ethers.toUtf8Bytes("emergency-revoke"));
    const uidHash = ethers.sha256(ethers.toUtf8Bytes("user@example.com"));

    await contract.connect(user).register(normalCommitment, uidHash);
    const normalReceipt = await (await contract.connect(user).revoke(user.address, normalCommitment)).wait();
    const normalEvent = normalReceipt!.logs.map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "CommitmentRevoked");
    expect(normalEvent?.args.registeredUser).to.equal(user.address);
    expect(normalEvent?.args.revokedBy).to.equal(user.address);

    await contract.connect(user).register(emergencyCommitment, uidHash);
    const emergencyReceipt = await (
      await contract.connect(owner).revoke(user.address, emergencyCommitment)
    ).wait();
    const emergencyEvent = emergencyReceipt!.logs.map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "CommitmentRevoked");
    expect(emergencyEvent?.args.registeredUser).to.equal(user.address);
    expect(emergencyEvent?.args.revokedBy).to.equal(owner.address);
  });
});
