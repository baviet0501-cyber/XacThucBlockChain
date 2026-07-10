import { expect } from "chai";
import { ethers } from "hardhat";

describe("CommitmentRegistry", function () {
  it("registers, verifies, and revokes a commitment", async function () {
    const Contract = await ethers.getContractFactory("CommitmentRegistry");
    const contract = await Contract.deploy();
    await contract.waitForDeployment();

    const commitment = ethers.keccak256(ethers.toUtf8Bytes("UID:salt"));

    await contract.register(commitment, "uid-hash");
    expect(await contract.verify(commitment)).to.equal(true);

    await contract.revoke(commitment);
    expect(await contract.verify(commitment)).to.equal(false);
  });
});
