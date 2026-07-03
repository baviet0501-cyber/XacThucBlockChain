import { createHash } from "node:crypto";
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

const FIELD_PRIME = BigInt(
  "21888242871839275222246405745257275088548364400416034343698204186575808495617"
);

function normalizeUidToField(uid: string) {
  const canonicalUid = uid.trim().toLowerCase();
  const digest = createHash("sha256").update(canonicalUid).digest("hex");
  return (BigInt("0x" + digest) % FIELD_PRIME).toString();
}

describe("ZKPass production public input binding", () => {
  it("rejects proof when public uid field does not match canonical uid", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      {
        pi_a: ["1", "2"],
        pi_b: [["3", "4"], ["5", "6"]],
        pi_c: ["7", "8"],
        pub_signals: [
          "0x" + "1".repeat(64),
          "0x" + "2".repeat(64),
          normalizeUidToField("other@example.com"),
          "123",
        ],
      },
      "user@test.com",
      "123",
      "0x" + "1".repeat(64)
    );

    expect(ok).toBe(false);
  });

  it("rejects proof when public nonce does not match issued nonce", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      {
        pi_a: ["1", "2"],
        pi_b: [["3", "4"], ["5", "6"]],
        pi_c: ["7", "8"],
        pub_signals: [
          "0x" + "1".repeat(64),
          "0x" + "2".repeat(64),
          normalizeUidToField("user@test.com"),
          "999",
        ],
      },
      "user@test.com",
      "123",
      "0x" + "1".repeat(64)
    );

    expect(ok).toBe(false);
  });
});
