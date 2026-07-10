ALTER TYPE "FactorStatus" ADD VALUE IF NOT EXISTS 'pending_chain_confirm';
ALTER TYPE "FactorStatus" ADD VALUE IF NOT EXISTS 'pending_revoke';
ALTER TYPE "FactorStatus" ADD VALUE IF NOT EXISTS 'chain_failed';
