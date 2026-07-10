import { describe, expect, it, vi } from "vitest";
import { nonceManager } from "viem";

const { chainConfig, DUMMY_TEST_PRIVATE_KEY } = vi.hoisted(() => {
  const DUMMY_TEST_PRIVATE_KEY = `0x${"11".repeat(32)}` as `0x${string}`;

  return {
    DUMMY_TEST_PRIVATE_KEY,
    chainConfig: {
      rpcUrl: "http://127.0.0.1:8545",
      privateKey: DUMMY_TEST_PRIVATE_KEY,
      auditContractAddress: "0x0000000000000000000000000000000000000001",
      merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
      commitmentRegistryAddress: "0x0000000000000000000000000000000000000003",
      chainId: 10,
      hasChainConfig: true,
      isStrictBlockchainMode: false,
    },
  };
});

vi.mock("./config.js", () => ({
  config: chainConfig,
}));

import { chainClient, createChainAccount, padBytes32 } from "./modules/chain/client.js";
import * as chainModule from "./modules/chain/client.js";

describe("chain client account", () => {
  it("attaches viem nonce manager to private-key accounts", () => {
    const account = createChainAccount(DUMMY_TEST_PRIVATE_KEY);

    expect(account.address).toMatch(/^0x[a-fA-F0-9]{40}$/);
    expect(account.nonceManager).toBe(nonceManager);
  });

  it("normalizes decimal and hex values to bytes32 without truncating", () => {
    expect(padBytes32("15")).toBe(`0x${"0".repeat(63)}f`);
    expect(padBytes32("0xAbC")).toBe("0x" + "0".repeat(61) + "abc");
    expect(padBytes32("f".repeat(64))).toBe("0x" + "f".repeat(64));
    expect(() => padBytes32("0x" + "f".repeat(65))).toThrow("too large");
    expect(() => padBytes32("12xz")).toThrow("invalid");
  });

  it("encodes a digits-only SHA-256 digest as hex rather than decimal", () => {
    const normalizeUidHash = (chainModule as typeof chainModule & {
      normalizeUidHash?: (value: string) => `0x${string}`;
    }).normalizeUidHash;
    const digitsOnlyDigest = "12".repeat(32);

    expect(normalizeUidHash).toBeTypeOf("function");
    expect(normalizeUidHash!(digitsOnlyDigest)).toBe(`0x${digitsOnlyDigest}`);
    expect(normalizeUidHash!(`0x${digitsOnlyDigest}`)).toBe(`0x${digitsOnlyDigest}`);
    expect(() => normalizeUidHash!("12")).toThrow("32-byte hex");
    expect(() => normalizeUidHash!("g".repeat(64))).toThrow("32-byte hex");
  });

  it("disables real chain writes in simulated mode even with complete config", () => {
    expect(chainClient.enabled).toBe(false);
  });

  it("enables the chain client only in strict mode with complete config", () => {
    chainConfig.isStrictBlockchainMode = true;
    expect(chainClient.enabled).toBe(true);
    chainConfig.isStrictBlockchainMode = false;
  });
});
