ALTER TABLE "Factor"
  ADD COLUMN "zkAuthAnchorRoot" TEXT,
  DROP COLUMN "zkAuthRotationTxHash";

-- Under the per-epoch design every rotation registered the new root on-chain,
-- so for existing rows the CURRENT merkleRoot is the last root the chain knows.
-- That value therefore becomes the anchor; rows that rotate after this
-- migration keep it unchanged.
UPDATE "Factor"
SET "zkAuthAnchorRoot" = "merkleRoot"
WHERE "type" = 'zk_totp'
  AND "merkleRoot" IS NOT NULL;
