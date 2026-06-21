-- Deduplicate Factor rows: keep the newest (max createdAt) per (userId, type),
-- delete the older duplicates so the unique constraint can apply.
WITH ranked AS (
  SELECT id,
         ROW_NUMBER() OVER (
           PARTITION BY "userId", type
           ORDER BY "createdAt" DESC, "updatedAt" DESC
         ) AS rn
  FROM "Factor"
)
DELETE FROM "Factor"
WHERE id IN (SELECT id FROM ranked WHERE rn > 1);

-- Enforce one factor per (userId, type) from now on.
CREATE UNIQUE INDEX "Factor_userId_type_key"
  ON "Factor"("userId", "type");
