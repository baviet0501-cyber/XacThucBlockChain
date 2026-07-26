import { describe, it, expect } from "vitest";

import { createZkAuthChallenge } from "./zkp/zkauth.js";

describe("zkAuth Service", () => {
  describe("createZkAuthChallenge", () => {
    it("should generate a nonce and timestep", () => {
      const challenge = createZkAuthChallenge();
      expect(challenge.nonce).toBeTruthy();
      expect(typeof challenge.nonce).toBe("string");
      expect(challenge.timestep).toBeGreaterThan(0);
      expect(Number.isInteger(challenge.timestep)).toBe(true);
    });

    it("should generate different nonces each time", () => {
      const c1 = createZkAuthChallenge();
      const c2 = createZkAuthChallenge();
      expect(c1.nonce).not.toBe(c2.nonce);
    });
  });
});
