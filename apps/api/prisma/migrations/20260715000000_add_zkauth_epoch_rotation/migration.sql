ALTER TABLE "Factor"
  ADD COLUMN "zkAuthEpoch" INTEGER,
  ADD COLUMN "zkAuthPayloadVersion" INTEGER,
  ADD COLUMN "zkAuthPreviousRoot" TEXT,
  ADD COLUMN "zkAuthPreviousBaseStep" INTEGER,
  ADD COLUMN "zkAuthPreviousEpoch" INTEGER,
  ADD COLUMN "zkAuthPreviousValidUntil" TIMESTAMP(3),
  ADD COLUMN "zkAuthRotationTxHash" TEXT;

UPDATE "Factor"
SET
  "zkAuthEpoch" = 0,
  "zkAuthPayloadVersion" = 1
WHERE "type" = 'zk_totp'
  AND "merkleRoot" IS NOT NULL;
