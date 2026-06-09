import { expect } from "chai";
import { ethers } from "hardhat";
import { anyValue } from "@nomicfoundation/hardhat-chai-matchers/withArgs";

describe("AuthAuditTrail", function () {
  it("records an authentication anchor", async function () {
    const factory = await ethers.getContractFactory("AuthAuditTrail");
    const contract = await factory.deploy();

    const eventHash = ethers.id("event-1");
    const userCommitment = ethers.id("user-1");
    const factorCommitment = ethers.id("totp");
    const requestCommitment = ethers.id("request-1");

    const [reporter] = await ethers.getSigners();

    await expect(contract.recordAuthentication(eventHash, userCommitment, factorCommitment, requestCommitment, 1))
      .to.emit(contract, "AuthenticationRecorded")
      .withArgs(1, eventHash, userCommitment, factorCommitment, requestCommitment, 1, reporter.address, anyValue);

    expect(await contract.verifyEventHash(eventHash)).to.equal(true);
    expect(await contract.totalEvents()).to.equal(1);
  });

  it("rejects duplicate event hashes", async function () {
    const factory = await ethers.getContractFactory("AuthAuditTrail");
    const contract = await factory.deploy();

    const eventHash = ethers.id("event-1");
    const userCommitment = ethers.id("user-1");
    const factorCommitment = ethers.id("totp");
    const requestCommitment = ethers.id("request-1");

    await contract.recordAuthentication(eventHash, userCommitment, factorCommitment, requestCommitment, 1);

    await expect(
      contract.recordAuthentication(eventHash, userCommitment, factorCommitment, requestCommitment, 1)
    ).to.be.revertedWithCustomError(contract, "DuplicateEventHash");
  });
});
