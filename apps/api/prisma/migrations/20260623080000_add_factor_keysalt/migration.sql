-- AlterTable
-- Adds a per-row scrypt salt (hex) for AES key derivation. Null = legacy row
-- encrypted with the historical fixed salt "salt" (decrypt falls back to it).
ALTER TABLE "Factor" ADD COLUMN "keySalt" TEXT;
