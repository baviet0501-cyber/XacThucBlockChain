ALTER TABLE "WalletBinding"
ADD COLUMN "commitmentRevokeAttemptedAt" TIMESTAMP(3),
ADD COLUMN "rootRevokeAttemptedAt" TIMESTAMP(3),
ADD COLUMN "commitmentRevokeAttempts" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN "rootRevokeAttempts" INTEGER NOT NULL DEFAULT 0;
