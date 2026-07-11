import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const migrationSql = readFileSync(new URL(
  "../prisma/migrations/20260711233000_factor_encrypted_envelopes/migration.sql",
  import.meta.url
), "utf8");

describe("factor envelope cutover migration", () => {
  it("marks every non-revoked legacy ZK factor as upgrade required", () => {
    expect(migrationSql).toMatch(
      /"status" IN \('pending', 'pending_chain_confirm', 'pending_revoke', 'chain_failed', 'active'\)/
    );
  });
});
