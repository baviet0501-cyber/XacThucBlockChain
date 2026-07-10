CREATE TYPE "WalletBindingStatus" AS ENUM ('pending', 'active', 'recovery_pending', 'revoked');

CREATE TABLE "WalletBinding" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "address" TEXT NOT NULL,
    "chainId" INTEGER NOT NULL DEFAULT 300,
    "status" "WalletBindingStatus" NOT NULL DEFAULT 'pending',
    "confirmedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "WalletBinding_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "WalletCredentialBundle" (
    "id" TEXT NOT NULL,
    "bindingId" TEXT NOT NULL,
    "ciphertext" TEXT NOT NULL,
    "scheme" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "WalletCredentialBundle_pkey" PRIMARY KEY ("id")
);

ALTER TABLE "Factor" ADD COLUMN "walletBindingId" TEXT;
ALTER TABLE "Factor" ADD COLUMN "chainTxHash" TEXT;

CREATE UNIQUE INDEX "WalletBinding_userId_key" ON "WalletBinding"("userId");
CREATE UNIQUE INDEX "WalletBinding_address_key" ON "WalletBinding"("address");
CREATE INDEX "WalletBinding_status_idx" ON "WalletBinding"("status");
CREATE UNIQUE INDEX "WalletCredentialBundle_bindingId_key" ON "WalletCredentialBundle"("bindingId");
CREATE INDEX "Factor_walletBindingId_idx" ON "Factor"("walletBindingId");

ALTER TABLE "WalletBinding" ADD CONSTRAINT "WalletBinding_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "WalletCredentialBundle" ADD CONSTRAINT "WalletCredentialBundle_bindingId_fkey" FOREIGN KEY ("bindingId") REFERENCES "WalletBinding"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "Factor" ADD CONSTRAINT "Factor_walletBindingId_fkey" FOREIGN KEY ("walletBindingId") REFERENCES "WalletBinding"("id") ON DELETE SET NULL ON UPDATE CASCADE;
