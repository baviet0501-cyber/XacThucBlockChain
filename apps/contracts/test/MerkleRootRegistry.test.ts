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

describe("MerkleRootRegistry", function () {
  async function deployFixture() {
    const [owner, user, attacker, other] = await ethers.getSigners();
    const Contract = await ethers.getContractFactory("MerkleRootRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user, attacker, other };
  }

  it("scopes copied root calldata to each registering wallet", async function () {
    const { contract, user, attacker } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("copied-root"));

    await contract.connect(attacker).setRoot(root);
    await contract.connect(user).setRoot(root);

    expect((await contract.getRoot(attacker.address, root)).active).to.equal(true);
    expect((await contract.getRoot(user.address, root)).active).to.equal(true);
    const first = await contract.rootList(0);
    const second = await contract.rootList(1);
    expect([first.user, second.user]).to.have.members([attacker.address, user.address]);
    expect(first.root).to.equal(root);
    expect(second.root).to.equal(root);
    expect(await contract.getRootCount()).to.equal(2n);
  });

  it("reactivates the same wallet entry without duplicating its list key", async function () {
    const { contract, user } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("reactivated-root"));

    await contract.connect(user).setRoot(root);
    await contract.connect(user).revokeRoot(user.address, root);
    await contract.connect(user).setRoot(root);

    expect((await contract.getRoot(user.address, root)).active).to.equal(true);
    const key = await contract.rootList(0);
    expect(key.user).to.equal(user.address);
    expect(key.root).to.equal(root);
    await expectRevert(contract.rootList(1), "Transaction reverted without a reason");
  });

  it("authorizes revoke and consume against the explicit registered wallet", async function () {
    const { contract, owner, user, other } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("user-root"));
    const ownerConsumedRoot = ethers.keccak256(ethers.toUtf8Bytes("owner-consume"));

    await contract.connect(user).setRoot(root);
    await expectRevert(
      contract.connect(other).verifyAndConsume(user.address, [], root, root),
      "MerkleRootRegistry: not authorized",
    );
    expect(await contract.connect(user).verifyAndConsume.staticCall(user.address, [], root, root)).to.equal(true);
    await contract.connect(user).verifyAndConsume(user.address, [], root, root);
    expect((await contract.getRoot(user.address, root)).usedCount).to.equal(1n);
    await expectRevert(
      contract.connect(other).revokeRoot(user.address, root),
      "MerkleRootRegistry: not authorized",
    );
    await contract.connect(owner).revokeRoot(user.address, root);
    expect((await contract.getRoot(user.address, root)).active).to.equal(false);

    await contract.connect(user).setRoot(ownerConsumedRoot);
    await contract.connect(owner).verifyAndConsume(user.address, [], ownerConsumedRoot, ownerConsumedRoot);
    expect((await contract.getRoot(user.address, ownerConsumedRoot)).usedCount).to.equal(1n);
  });

  it("attributes proof consumption to the registered wallet for user and owner calls", async function () {
    const { contract, owner, user } = await deployFixture();
    const userRoot = ethers.keccak256(ethers.toUtf8Bytes("user-consume-event"));
    const ownerRoot = ethers.keccak256(ethers.toUtf8Bytes("owner-consume-event"));

    await contract.connect(user).setRoot(userRoot);
    const userReceipt = await (
      await contract.connect(user).verifyAndConsume(user.address, [], userRoot, userRoot)
    ).wait();
    const userEvent = userReceipt!.logs.map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "ProofVerified");
    expect(userEvent?.args.registeredUser).to.equal(user.address);

    await contract.connect(user).setRoot(ownerRoot);
    const ownerReceipt = await (
      await contract.connect(owner).verifyAndConsume(user.address, [], ownerRoot, ownerRoot)
    ).wait();
    const ownerEvent = ownerReceipt!.logs.map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "ProofVerified");
    expect(ownerEvent?.args.registeredUser).to.equal(user.address);
  });

  it("reports registered user and revoker for normal and emergency revocation", async function () {
    const { contract, owner, user } = await deployFixture();
    const normalRoot = ethers.keccak256(ethers.toUtf8Bytes("normal-revoke"));
    const emergencyRoot = ethers.keccak256(ethers.toUtf8Bytes("emergency-revoke"));

    await contract.connect(user).setRoot(normalRoot);
    const normalReceipt = await (await contract.connect(user).revokeRoot(user.address, normalRoot)).wait();
    const normalEvent = normalReceipt!.logs.map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "RootRevoked");
    expect(normalEvent?.args.registeredUser).to.equal(user.address);
    expect(normalEvent?.args.revokedBy).to.equal(user.address);

    await contract.connect(user).setRoot(emergencyRoot);
    const emergencyReceipt = await (
      await contract.connect(owner).revokeRoot(user.address, emergencyRoot)
    ).wait();
    const emergencyEvent = emergencyReceipt!.logs.map((log) => contract.interface.parseLog(log))
      .find((event) => event?.name === "RootRevoked");
    expect(emergencyEvent?.args.registeredUser).to.equal(user.address);
    expect(emergencyEvent?.args.revokedBy).to.equal(owner.address);
  });
});
