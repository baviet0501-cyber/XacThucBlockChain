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
    get isRealZkPassProofMode() {
      return true;
    },
  },
}));

describe("ZKPass production mode", () => {
  it("should reject verification without a real verification key outside development", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    await expect(
      verifyZKPassProof(
        {
          pi_a: ["1", "2"],
          pi_b: [["3", "4"], ["5", "6"]],
          pi_c: ["7", "8"],
          pub_signals: ["1", "2", "3", "4"],
        },
        "user@test.com",
        "123",
        "1"
      )
    ).rejects.toThrow(/outside development/i);
  });

  it("should reject stub proofs in real proof mode", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    await expect(
      verifyZKPassProof(
        {
          pi_a: ["0", "0"],
          pi_b: [["0", "0"], ["0", "0"]],
          pi_c: ["0", "0"],
          pub_signals: ["1", "2", "3", "4"],
        },
        "user@test.com",
        "123",
        "1"
      )
    ).resolves.toBe(false);
  });
});
