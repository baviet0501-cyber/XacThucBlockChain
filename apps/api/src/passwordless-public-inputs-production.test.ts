import { createHash } from "node:crypto";
import { beforeEach, describe, it, expect, vi } from "vitest";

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
const UID = "user@test.com";
const COMMITMENT = "12345678901234567890";
const AUTH_HASH = "98765432109876543210";
const NONCE = "123";

function normalizeUidToField(uid: string) {
  const canonicalUid = uid.trim().toLowerCase();
  const digest = createHash("sha256").update(canonicalUid).digest("hex");
  return (BigInt("0x" + digest) % FIELD_PRIME).toString();
}

function realProof(publicSignals: string[]) {
  return {
    pi_a: ["1", "2"] as [string, string],
    pi_b: [["3", "4"], ["5", "6"]] as [[string, string], [string, string]],
    pi_c: ["7", "8"] as [string, string],
    pub_signals: publicSignals,
  };
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe("ZKPass production public input binding", () => {
  it("accepts decimal public signals in [commitment, authHash, uid, nonce] order", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      realProof([COMMITMENT, AUTH_HASH, normalizeUidToField(UID), NONCE]),
      UID,
      NONCE,
      COMMITMENT
    );

    expect(ok).toBe(true);
    const snarkjs = await import("snarkjs");
    expect((snarkjs as any).groth16.verify).toHaveBeenCalledWith(
      {},
      [COMMITMENT, AUTH_HASH, normalizeUidToField(UID), NONCE],
      { pi_a: ["1", "2"], pi_b: [["3", "4"], ["5", "6"]], pi_c: ["7", "8"] }
    );
  });

  it("rejects proof when public commitment is hex instead of decimal", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");
    const hexCommitment = "0x" + "1".repeat(64);

    const ok = await verifyZKPassProof(
      realProof([hexCommitment, AUTH_HASH, normalizeUidToField(UID), NONCE]),
      UID,
      NONCE,
      hexCommitment
    );

    expect(ok).toBe(false);
  });

  it("rejects proof when public uid field does not match canonical uid", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      realProof([COMMITMENT, AUTH_HASH, normalizeUidToField("other@example.com"), NONCE]),
      UID,
      NONCE,
      COMMITMENT
    );

    expect(ok).toBe(false);
  });

  it("rejects proof when public nonce does not match issued nonce", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      realProof([COMMITMENT, AUTH_HASH, normalizeUidToField(UID), "999"]),
      UID,
      NONCE,
      COMMITMENT
    );

    expect(ok).toBe(false);
  });

  it("rejects proof when issued nonce is not decimal", async () => {
    const { verifyZKPassProof } = await import("./zkp/passwordless.js");

    const ok = await verifyZKPassProof(
      realProof([COMMITMENT, AUTH_HASH, normalizeUidToField(UID), "0x7b"]),
      UID,
      "0x7b",
      COMMITMENT
    );

    expect(ok).toBe(false);
  });
});
