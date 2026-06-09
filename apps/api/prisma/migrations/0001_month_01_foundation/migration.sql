-- Month 1 foundation schema. Run with `npm run db:migrate -w apps/api`.
CREATE TYPE "UserRole" AS ENUM ('owner', 'admin', 'member', 'viewer');
CREATE TYPE "FactorType" AS ENUM ('totp');
CREATE TYPE "FactorStatus" AS ENUM ('pending', 'active', 'revoked');
CREATE TYPE "ChallengeStatus" AS ENUM ('pending', 'verified', 'failed', 'expired');
CREATE TYPE "AuthEventOutcome" AS ENUM ('success', 'failure');
CREATE TYPE "AuditAnchorStatus" AS ENUM ('queued', 'anchored', 'simulated', 'failed');

CREATE TABLE "User" (
  "id" TEXT NOT NULL,
  "email" TEXT NOT NULL,
  "displayName" TEXT NOT NULL,
  "roles" "UserRole"[] DEFAULT ARRAY['member']::"UserRole"[],
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  "lastLoginAt" TIMESTAMP(3),
  CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "Credential" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "type" TEXT NOT NULL,
  "passwordHash" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "Credential_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "Factor" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "type" "FactorType" NOT NULL,
  "status" "FactorStatus" NOT NULL DEFAULT 'pending',
  "label" TEXT,
  "secretCiphertext" TEXT NOT NULL,
  "secretIv" TEXT NOT NULL,
  "secretTag" TEXT NOT NULL,
  "confirmedAt" TIMESTAMP(3),
  "revokedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "Factor_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "RecoveryCode" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "codeHash" TEXT NOT NULL,
  "usedAt" TIMESTAMP(3),
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RecoveryCode_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "RefreshToken" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "tokenHash" TEXT NOT NULL,
  "sessionId" TEXT NOT NULL,
  "revokedAt" TIMESTAMP(3),
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "RefreshToken_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "MfaChallenge" (
  "id" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "requestId" TEXT NOT NULL,
  "status" "ChallengeStatus" NOT NULL DEFAULT 'pending',
  "attempts" INTEGER NOT NULL DEFAULT 0,
  "ipHash" TEXT NOT NULL,
  "userAgentHash" TEXT NOT NULL,
  "consumedAt" TIMESTAMP(3),
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "MfaChallenge_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AuthEvent" (
  "id" TEXT NOT NULL,
  "eventType" TEXT NOT NULL,
  "actorUserId" TEXT,
  "outcome" "AuthEventOutcome" NOT NULL,
  "reason" TEXT,
  "eventHash" TEXT NOT NULL,
  "userCommitment" TEXT NOT NULL,
  "factorCommitment" TEXT NOT NULL,
  "requestCommitment" TEXT NOT NULL,
  "requestId" TEXT NOT NULL,
  "ipHash" TEXT NOT NULL,
  "userAgentHash" TEXT NOT NULL,
  "anchorStatus" "AuditAnchorStatus" NOT NULL DEFAULT 'queued',
  "txHash" TEXT,
  "blockNumber" INTEGER,
  "anchorError" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AuthEvent_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "AuditAnchor" (
  "id" TEXT NOT NULL,
  "authEventId" TEXT NOT NULL,
  "mode" TEXT NOT NULL,
  "txHash" TEXT NOT NULL,
  "blockNumber" INTEGER,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AuditAnchor_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "User_email_key" ON "User"("email");
CREATE INDEX "Credential_userId_idx" ON "Credential"("userId");
CREATE INDEX "Factor_userId_type_status_idx" ON "Factor"("userId", "type", "status");
CREATE INDEX "RecoveryCode_userId_idx" ON "RecoveryCode"("userId");
CREATE UNIQUE INDEX "RefreshToken_tokenHash_key" ON "RefreshToken"("tokenHash");
CREATE INDEX "RefreshToken_userId_idx" ON "RefreshToken"("userId");
CREATE INDEX "RefreshToken_sessionId_idx" ON "RefreshToken"("sessionId");
CREATE UNIQUE INDEX "MfaChallenge_requestId_key" ON "MfaChallenge"("requestId");
CREATE INDEX "MfaChallenge_userId_status_idx" ON "MfaChallenge"("userId", "status");
CREATE INDEX "MfaChallenge_expiresAt_idx" ON "MfaChallenge"("expiresAt");
CREATE UNIQUE INDEX "AuthEvent_eventHash_key" ON "AuthEvent"("eventHash");
CREATE INDEX "AuthEvent_actorUserId_idx" ON "AuthEvent"("actorUserId");
CREATE INDEX "AuthEvent_createdAt_idx" ON "AuthEvent"("createdAt");
CREATE INDEX "AuthEvent_anchorStatus_idx" ON "AuthEvent"("anchorStatus");
CREATE UNIQUE INDEX "AuditAnchor_authEventId_key" ON "AuditAnchor"("authEventId");

ALTER TABLE "Credential" ADD CONSTRAINT "Credential_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "Factor" ADD CONSTRAINT "Factor_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "RecoveryCode" ADD CONSTRAINT "RecoveryCode_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "RefreshToken" ADD CONSTRAINT "RefreshToken_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "MfaChallenge" ADD CONSTRAINT "MfaChallenge_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "AuthEvent" ADD CONSTRAINT "AuthEvent_actorUserId_fkey" FOREIGN KEY ("actorUserId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "AuditAnchor" ADD CONSTRAINT "AuditAnchor_authEventId_fkey" FOREIGN KEY ("authEventId") REFERENCES "AuthEvent"("id") ON DELETE CASCADE ON UPDATE CASCADE;
