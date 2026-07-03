ALTER TABLE "AuthEvent"
ADD COLUMN "anchorAttempts" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN "lastAnchorAttemptAt" TIMESTAMP(3),
ADD COLUMN "nextAnchorAttemptAt" TIMESTAMP(3);

UPDATE "AuthEvent"
SET "nextAnchorAttemptAt" = "createdAt"
WHERE "anchorStatus" IN ('queued', 'failed');

CREATE INDEX "AuthEvent_anchorStatus_nextAnchorAttemptAt_idx"
ON "AuthEvent"("anchorStatus", "nextAnchorAttemptAt");
