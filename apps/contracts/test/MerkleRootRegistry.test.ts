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
    const [owner, user, other] = await ethers.getSigners();
    const Contract = await ethers.getContractFactory("MerkleRootRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();
    return { contract, owner, user, other };
  }

  it("lets a wallet self-register a root and records it as the user", async function () {
    const { contract, user } = await deployFixture();
    const root = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));

    await contract.connect(user).setRoot(root);

    const info = await contract.getRoot(root);
    expect(info.user).to.equal(user.address);
    expect(info.active).to.equal(true);
  });

  it("allows only the registering wallet or contract owner to revoke", async function () {
    const { contract, owner, user, other } = await deployFixture();
    const userRoot = ethers.keccak256(ethers.toUtf8Bytes("user-root"));
    const emergencyRoot = ethers.keccak256(ethers.toUtf8Bytes("emergency-root"));

    await contract.connect(user).setRoot(userRoot);
    await expectRevert(
      contract.connect(other).revokeRoot(userRoot),
      "MerkleRootRegistry: not authorized",
    );
    await contract.connect(user).revokeRoot(userRoot);
    expect((await contract.getRoot(userRoot)).active).to.equal(false);

    await contract.connect(user).setRoot(emergencyRoot);
    await contract.connect(owner).revokeRoot(emergencyRoot);
    expect((await contract.getRoot(emergencyRoot)).active).to.equal(false);
  });
});
