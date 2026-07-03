import { describe, expect, it } from "vitest";
import { nonceManager } from "viem";
import { createChainAccount } from "./modules/chain/client.js";

describe("chain client account", () => {
  it("attaches viem nonce manager to private-key accounts", () => {
    const account = createChainAccount(
      "0x59c6995e998f97a5a0044966f0945382d7d7fd8c7c3d7f90f7a89a5f3d5e0b5a"
    );

    expect(account.address).toMatch(/^0x[a-fA-F0-9]{40}$/);
    expect(account.nonceManager).toBe(nonceManager);
  });
});
