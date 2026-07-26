import { describe, it, expect } from "vitest";
import {
  hashPassword,
  verifyPassword,
  createTotpSecret,
  generateTotpToken,
  verifyTotpToken,
  generateTotpQrUrl,
  encryptSecret,
  encryptSecretDeterministic,
  decryptSecret,
  type EncryptedData,
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  verifyToken,
  randomToken,
  sha256Hex,
  randomId,
  createRecoveryCodes,
  createRecoveryCodeHash,
  verifyRecoveryCode,
} from "./security.js";
import { deriveRefreshSecret } from "./config.js";

describe("Security: Password Hashing", () => {
  it("should hash and verify a password", async () => {
    const password = "TestPass123!";
    const hash = await hashPassword(password);
    expect(hash).toBeTruthy();
    expect(hash).not.toBe(password);

    const valid = await verifyPassword(password, hash);
    expect(valid).toBe(true);
  });

  it("should reject wrong password", async () => {
    const hash = await hashPassword("RealPass123!");
    const valid = await verifyPassword("WrongPass123!", hash);
    expect(valid).toBe(false);
  });
});

describe("Security: TOTP", () => {
  it("should generate a valid TOTP secret", () => {
    const secret = createTotpSecret();
    expect(secret).toBeTruthy();
    expect(typeof secret).toBe("string");
    expect(secret.length).toBeGreaterThan(10);
  });

  it("should generate and verify a TOTP token", () => {
    const secret = createTotpSecret();
    const token = generateTotpToken(secret);
    expect(token).toBeTruthy();
    expect(token.length).toBe(6);
    expect(/^\d{6}$/.test(token)).toBe(true);

    const valid = verifyTotpToken(token, secret);
    expect(valid).toBe(true);
  });

  it("should reject invalid TOTP token", () => {
    const secret = createTotpSecret();
    const valid = verifyTotpToken("000000", secret);
    expect(valid).toBe(false);
  });

  it("should generate proper otpauth URL", () => {
    const secret = createTotpSecret();
    const url = generateTotpQrUrl(secret, "test@example.com");
    expect(url).toContain("otpauth://totp/");
    expect(url).toContain("test%40example.com"); // percent-encoded
    expect(url).toContain("Blockchain");
  });
});

describe("Security: AES-256-GCM Encryption", () => {
  const key = "test-encryption-key-32-bytes-long!";

  it("should encrypt and decrypt a secret", () => {
    const plaintext = "JBSWY3DPEHPK3PXP";
    const encrypted = encryptSecret(plaintext, key);

    expect(encrypted.ciphertext).toBeTruthy();
    expect(encrypted.iv).toBeTruthy();
    expect(encrypted.tag).toBeTruthy();
    expect(encrypted.salt).toBeTruthy();
    expect(encrypted.ciphertext).not.toBe(plaintext);

    const decrypted = decryptSecret(encrypted, key);
    expect(decrypted).toBe(plaintext);
  });

  it("should produce different ciphertexts for same input", () => {
    const plaintext = "JBSWY3DPEHPK3PXP";
    const enc1 = encryptSecret(plaintext, key);
    const enc2 = encryptSecret(plaintext, key);

    expect(enc1.ciphertext).not.toBe(enc2.ciphertext);
    expect(enc1.iv).not.toBe(enc2.iv);
    // Per-row salt must also differ — independent AES key derivation per row.
    expect(enc1.salt).not.toBe(enc2.salt);
  });

  it("should fail to decrypt with wrong key", () => {
    const plaintext = "JBSWY3DPEHPK3PXP";
    const encrypted = encryptSecret(plaintext, key);

    expect(() => decryptSecret(encrypted, "wrong-key-length!")).toThrow();
  });

  it("should decrypt legacy rows (no salt) with the fixed fallback salt", () => {
    // Simulate a legacy row encrypted before per-row salt existed:
    // re-encrypt with the deterministic variant (which does not set salt) and
    // omit the salt field entirely to mimic a DB row that has keySalt = null.
    const plaintext = "JBSWY3DPEHPK3PXP";
    const legacy = encryptSecretDeterministic(plaintext, key);
    const withoutSalt: EncryptedData = {
      ciphertext: legacy.ciphertext,
      iv: legacy.iv,
      tag: legacy.tag,
      // salt intentionally omitted — legacy row
    };
    expect(withoutSalt.salt).toBeUndefined();

    const decrypted = decryptSecret(withoutSalt, key);
    expect(decrypted).toBe(plaintext);
  });
});

describe("Security: JWT", () => {
  const payload = {
    userId: "test-user-id",
    email: "test@example.com",
    roles: ["member"],
    sessionId: "test-session",
  };

  it("should sign and verify access token", () => {
    const token = signAccessToken(payload);
    expect(token).toBeTruthy();
    expect(token.split(".").length).toBe(3);

    const decoded = verifyAccessToken(token);
    expect(decoded.userId).toBe(payload.userId);
    expect(decoded.email).toBe(payload.email);
  });

  it("should sign and verify refresh token", () => {
    const token = signRefreshToken(payload);
    expect(token).toBeTruthy();

    const decoded = verifyRefreshToken(token);
    expect(decoded.sessionId).toBe(payload.sessionId);
  });

  it("verifyToken should stay aliased to access-token verification", () => {
    const token = signAccessToken(payload);
    const decoded = verifyToken(token);
    expect(decoded.userId).toBe(payload.userId);
  });

  it("derives a refresh signing key that is not the access key", () => {
    // Leaving REFRESH_JWT_SECRET unset used to make the two keys identical, so
    // an access token and a refresh token were the same artifact to a verifier.
    expect(deriveRefreshSecret("access-secret")).toBe(sha256Hex("access-secret:refresh"));
    expect(deriveRefreshSecret("access-secret")).not.toBe("access-secret");
  });

  it("refuses an access token presented as a refresh token", () => {
    const accessToken = signAccessToken(payload);
    expect(() => verifyRefreshToken(accessToken)).toThrow();
    expect(() => verifyAccessToken(signRefreshToken(payload))).toThrow();
  });
});

describe("Security: Random Helpers", () => {
  it("should generate random tokens", () => {
    const token1 = randomToken();
    const token2 = randomToken();
    expect(token1).toBeTruthy();
    expect(token1).not.toBe(token2);
    expect(token1.length).toBe(64);
  });

  it("should generate UUIDs", () => {
    const id1 = randomId();
    const id2 = randomId();
    expect(id1).not.toBe(id2);
    expect(id1).toMatch(/^[0-9a-f-]+$/);
  });

  it("should compute SHA256 hex", () => {
    const hash = sha256Hex("test-data");
    expect(hash).toBeTruthy();
    expect(hash.length).toBe(64);
    expect(/^[0-9a-f]+$/.test(hash)).toBe(true);
  });
});

describe("Security: Recovery Codes", () => {
  it("should generate recovery codes", () => {
    const codes = createRecoveryCodes();
    expect(codes.length).toBe(8);
    codes.forEach((code) => {
      expect(code.length).toBe(8);
      expect(/^[0-9A-F]+$/.test(code)).toBe(true);
    });
  });

  it("should generate unique codes each time", () => {
    const codes1 = createRecoveryCodes();
    const codes2 = createRecoveryCodes();
    expect(codes1).not.toEqual(codes2);
  });

  it("should create hashed recovery codes with bcrypt", async () => {
    const code = "ABC12345";
    const hash = await createRecoveryCodeHash(code);
    expect(hash).toBeTruthy();
    // bcrypt hashes look like $2a$<cost>$<salt+hash>
    expect(hash).toMatch(/^\$2[aby]\$\d{2}\$/);

    // bcrypt is non-deterministic (random salt) — two hashes differ...
    const hash2 = await createRecoveryCodeHash(code);
    expect(hash).not.toBe(hash2);

    // ...but both verify against the original code.
    expect(await verifyRecoveryCode(code, hash)).toBe(true);
    expect(await verifyRecoveryCode(code, hash2)).toBe(true);

    // Wrong code fails verification.
    expect(await verifyRecoveryCode("WRONG000", hash)).toBe(false);
  });
});
