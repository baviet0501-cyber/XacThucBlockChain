import { describe, it, expect, vi } from "vitest";

vi.mock("snarkjs", () => ({
  groth16: {
    verify: vi.fn(async () => true),
  },
}));

vi.mock("node:fs", () => ({
  default: {
    existsSync: vi.fn(() => true),
    readFileSync: vi.fn(() => JSON.stringify({})),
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

describe("ZKPass production commitment binding", () => {
  it("rejects proof when public commitment does not match registered commitment", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      {
        pi_a: ["1", "2"],
        pi_b: [["3", "4"], ["5", "6"]],
        pi_c: ["7", "8"],
        pub_signals: ["0x" + "1".repeat(64), "0x" + "2".repeat(64)],
      },
      "user@test.com",
      "123",
      "0x" + "a".repeat(64)
    );

    expect(ok).toBe(false);
  });
});
