import { describe, it, expect, vi } from "vitest";

vi.mock("node:fs", () => ({
  default: {
    existsSync: vi.fn(() => false),
    readFileSync: vi.fn(),
  },
}));

vi.mock("./config.js", () => ({
  config: {
    allowDevStubs: false,
    zkpassProofMode: "real",
    get isStrictBlockchainMode() {
      return false;
    },
  },
}));

describe("ZKPass production mode", () => {
  it("should reject verification without a real verification key outside development", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    await expect(
      verifyZKPassProof(
        {
          pi_a: ["0", "0"],
          pi_b: [["0", "0"], ["0", "0"]],
          pi_c: ["0", "0"],
          pub_signals: ["0x" + "1".repeat(64), "0x" + "2".repeat(64)],
        },
        "user@test.com",
        "123",
        "0x" + "1".repeat(64)
      )
    ).rejects.toThrow(/outside development/i);
  });
});
