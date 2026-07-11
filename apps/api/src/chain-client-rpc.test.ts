import { beforeEach, describe, expect, it, vi } from "vitest";

const rpcMocks = vi.hoisted(() => ({
  getBytecode: vi.fn(),
  getTransaction: vi.fn(),
  waitForTransactionReceipt: vi.fn(),
}));

const chainConfig = vi.hoisted(() => {
  const dummyTestPrivateKey = `0x${"22".repeat(32)}`;
  return {
    rpcUrl: "http://127.0.0.1:8545",
    privateKey: dummyTestPrivateKey,
    auditContractAddress: "0x0000000000000000000000000000000000000001",
    merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
    commitmentRegistryAddress: "0x0000000000000000000000000000000000000003",
    chainId: 300,
    hasChainConfig: true,
    isStrictBlockchainMode: true,
  };
});

vi.mock("./config.js", () => ({ config: chainConfig }));

vi.mock("viem", async (importOriginal) => {
  const actual = await importOriginal<typeof import("viem")>();
  return {
    ...actual,
    createPublicClient: vi.fn(() => ({
      getBytecode: rpcMocks.getBytecode,
      getTransaction: rpcMocks.getTransaction,
      waitForTransactionReceipt: rpcMocks.waitForTransactionReceipt,
    })),
  };
});

import { chainClient } from "./modules/chain/client.js";

describe("chain client contract bytecode checks", () => {
  beforeEach(() => {
    rpcMocks.getBytecode.mockReset();
    rpcMocks.getTransaction.mockReset();
    rpcMocks.waitForTransactionReceipt.mockReset();
  });

  it("reports deployment only when eth_getCode returns non-empty bytecode", async () => {
    rpcMocks.getBytecode
      .mockResolvedValueOnce("0x60006000")
      .mockResolvedValueOnce("0x")
      .mockRejectedValueOnce(new Error("RPC unavailable"));

    const client = chainClient as typeof chainClient & {
      hasContractCode?: (address: string) => Promise<boolean>;
    };
    const address = "0x0000000000000000000000000000000000000001";

    expect(await client.hasContractCode?.(address)).toBe(true);
    expect(await client.hasContractCode?.(address)).toBe(false);
    expect(await client.hasContractCode?.(address)).toBe(false);
  });

  it("returns configured registry destinations and receipt participants", async () => {
    rpcMocks.waitForTransactionReceipt.mockResolvedValue({
      blockNumber: 42n,
      status: "success",
      from: "0x00000000000000000000000000000000000000aa",
      to: chainConfig.commitmentRegistryAddress,
    });
    rpcMocks.getTransaction.mockResolvedValue({ input: "0xabcdef" });

    expect(chainClient.registryAddresses).toEqual({
      commitment: chainConfig.commitmentRegistryAddress,
      merkleRoot: chainConfig.merkleRootRegistryAddress,
    });
    await expect(chainClient.waitForTx(`0x${"11".repeat(32)}`)).resolves.toEqual({
      blockNumber: 42,
      status: "success",
      from: "0x00000000000000000000000000000000000000aa",
      to: chainConfig.commitmentRegistryAddress,
      input: "0xabcdef",
    });
  });
});
