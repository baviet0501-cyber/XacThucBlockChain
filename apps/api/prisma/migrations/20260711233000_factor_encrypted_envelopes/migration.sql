CREATE TYPE "FactorStatus_new" AS ENUM (
    'pending',
    'pending_chain_confirm',
    'pending_revoke',
    'chain_failed',
    'upgrade_required',
    'active',
    'revoked'
);

ALTER TABLE "Factor" ALTER COLUMN "status" DROP DEFAULT;
ALTER TABLE "Factor"
    ALTER COLUMN "status" TYPE "FactorStatus_new"
    USING ("status"::text::"FactorStatus_new");
DROP TYPE "FactorStatus";
ALTER TYPE "FactorStatus_new" RENAME TO "FactorStatus";
ALTER TABLE "Factor" ALTER COLUMN "status" SET DEFAULT 'pending';

ALTER TABLE "Factor" ADD COLUMN "zkPassUid" TEXT;
ALTER TABLE "Factor" ADD COLUMN "zkAuthBaseStep" INTEGER;

CREATE UNIQUE INDEX "Factor_zkPassUid_key" ON "Factor"("zkPassUid");

CREATE TABLE "FactorCredentialEnvelope" (
    "id" TEXT NOT NULL,
    "factorId" TEXT NOT NULL,
    "ciphertext" TEXT NOT NULL,
    "scheme" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "FactorCredentialEnvelope_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "FactorCredentialEnvelope_factorId_key"
    ON "FactorCredentialEnvelope"("factorId");

ALTER TABLE "FactorCredentialEnvelope"
    ADD CONSTRAINT "FactorCredentialEnvelope_factorId_fkey"
    FOREIGN KEY ("factorId") REFERENCES "Factor"("id")
    ON DELETE CASCADE ON UPDATE CASCADE;

UPDATE "Factor"
SET "status" = 'upgrade_required'
WHERE "type" IN ('zk_passwordless', 'zk_totp')
  AND "status" IN ('pending', 'pending_chain_confirm', 'pending_revoke', 'chain_failed', 'active');

DROP TABLE IF EXISTS "WalletCredentialBundle";
DROP TABLE IF EXISTS "MerkleTreeCache";
