import { expect } from "chai";
import { ethers } from "hardhat";

describe("MerkleRootRegistry", function () {
  it("sets, reads, and revokes a root", async function () {
    const Contract = await ethers.getContractFactory("MerkleRootRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();

    const root = ethers.keccak256(ethers.toUtf8Bytes("merkle-root"));

    await contract.setRoot(root);
    let info = await contract.getRoot(root);
    expect(info.active).to.equal(true);

    await contract.revokeRoot(root);
    info = await contract.getRoot(root);
    expect(info.active).to.equal(false);
  });
});
