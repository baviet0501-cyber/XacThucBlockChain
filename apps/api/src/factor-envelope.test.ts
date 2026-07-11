import { describe, expect, it } from "vitest";
import { MAX_FACTOR_ENVELOPE_BYTES, parseEncryptedFactorEnvelope } from "./factor-envelope.js";

const validEnvelope = () => JSON.stringify({
  version: "x25519-xsalsa20-poly1305",
  nonce: Buffer.alloc(24).toString("base64"),
  ephemPublicKey: Buffer.alloc(32).toString("base64"),
  ciphertext: Buffer.alloc(16).toString("base64"),
});

describe("encrypted factor envelope validation", () => {
  it("accepts only the expected MetaMask envelope shape", () => {
    expect(parseEncryptedFactorEnvelope(validEnvelope())).toEqual({
      ciphertext: validEnvelope(),
      scheme: "x25519-xsalsa20-poly1305",
      version: 1,
    });
  });

  it("rejects extra fields and oversized ciphertext", () => {
    expect(() => parseEncryptedFactorEnvelope(JSON.stringify({
      ...JSON.parse(validEnvelope()),
      plaintext: "secret",
    }))).toThrow("Invalid encrypted factor envelope");

    expect(() => parseEncryptedFactorEnvelope("x".repeat(MAX_FACTOR_ENVELOPE_BYTES + 1)))
      .toThrow("Encrypted factor envelope is too large");
  });

  it("rejects invalid base64 and incorrect MetaMask field lengths", () => {
    expect(() => parseEncryptedFactorEnvelope(JSON.stringify({
      ...JSON.parse(validEnvelope()),
      nonce: "not-base64",
    }))).toThrow("Invalid encrypted factor envelope");

    expect(() => parseEncryptedFactorEnvelope(JSON.stringify({
      ...JSON.parse(validEnvelope()),
      ephemPublicKey: Buffer.alloc(31).toString("base64"),
    }))).toThrow("Invalid encrypted factor envelope");
  });
});
