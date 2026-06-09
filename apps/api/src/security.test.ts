import { describe, expect, it } from "vitest";
import crypto from "node:crypto";
import {
  bytes32Hash,
  createAuditEventHash,
  createOtpAuthUrl,
  createRecoveryCodeHash,
  createTotpSecret,
  decryptSecret,
  encryptSecret,
  signAccessToken,
  verifyAccessToken,
  verifyTotpToken
} from "./security.js";
import { authenticator } from "otplib";

describe("security helpers", () => {
  it("creates bytes32 hashes for blockchain commitments", () => {
    const hash = bytes32Hash("demo");

    expect(hash).toMatch(/^0x[a-f0-9]{64}$/);
  });

  it("verifies a current TOTP token", () => {
    const secret = createTotpSecret();
    const token = authenticator.generate(secret);

    expect(verifyTotpToken(token, secret)).toBe(true);
  });

  it("builds otpauth urls compatible with authenticator apps", () => {
    const secret = createTotpSecret();
    const url = createOtpAuthUrl("demo@example.com", "Blockchain MFA Demo", secret);

    expect(url).toContain("otpauth://totp/");
    expect(url).toContain("secret=");
  });

  it("creates deterministic event hashes", () => {
    const input = {
      userCommitment: bytes32Hash("user"),
      factorCommitment: bytes32Hash("totp"),
      requestCommitment: bytes32Hash("challenge"),
      outcome: "success" as const,
      occurredAt: "2026-06-09T00:00:00.000Z",
      ipHash: bytes32Hash("ip"),
      userAgentHash: bytes32Hash("ua")
    };

    expect(createAuditEventHash(input)).toBe(createAuditEventHash(input));
  });

  it("encrypts and decrypts TOTP secrets with AES-GCM", () => {
    const key = "test-encryption-key-material";
    const encrypted = encryptSecret("SUPERSECRET", key);

    expect(encrypted.ciphertext).not.toBe("SUPERSECRET");
    expect(decryptSecret(encrypted, key)).toBe("SUPERSECRET");
  });

  it("hashes recovery codes with key material", () => {
    const first = createRecoveryCodeHash("ABC123-DEF456", "key-a");
    const second = createRecoveryCodeHash("abc123-def456", "key-a");
    const third = createRecoveryCodeHash("ABC123-DEF456", "key-b");

    expect(first).toBe(second);
    expect(first).not.toBe(third);
  });

  it("signs and verifies RS256 access tokens", () => {
    const keyPair = crypto.generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" }
    });
    const token = signAccessToken(
      {
        sub: "user-1",
        email: "demo@example.com",
        roles: ["member"],
        sessionId: "session-1",
        mfaVerified: true
      },
      keyPair.privateKey,
      "1h"
    );

    const claims = verifyAccessToken(token, keyPair.publicKey);

    expect(claims.sub).toBe("user-1");
    expect(claims.iss).toBe("blockchain-mfa");
    expect(claims.mfaVerified).toBe(true);
  });
});
