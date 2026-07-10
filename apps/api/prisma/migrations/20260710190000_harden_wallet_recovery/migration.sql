ALTER TABLE "WalletBinding"
ADD COLUMN "recoveryCodesIssuedAt" TIMESTAMP(3),
ADD COLUMN "pendingAddress" TEXT,
ADD COLUMN "recoveryJti" TEXT,
ADD COLUMN "recoveryWalletProofJti" TEXT,
ADD COLUMN "commitmentRevokeTxHash" TEXT,
ADD COLUMN "rootRevokeTxHash" TEXT;
ALTER TABLE "WalletBinding" ADD COLUMN "recoveryChainConfirmedAt" TIMESTAMP(3);

CREATE UNIQUE INDEX "WalletBinding_pendingAddress_key" ON "WalletBinding"("pendingAddress");
CREATE UNIQUE INDEX "WalletBinding_recoveryJti_key" ON "WalletBinding"("recoveryJti");
CREATE UNIQUE INDEX "WalletBinding_recoveryWalletProofJti_key" ON "WalletBinding"("recoveryWalletProofJti");
