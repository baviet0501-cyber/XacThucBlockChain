-- Legacy TOTP and unbound ZK rows cannot satisfy the current wallet-scoped MFA policy.
UPDATE "Factor"
SET
  "status" = 'revoked',
  "revokedAt" = CURRENT_TIMESTAMP
WHERE "status" = 'active'
  AND (
    "type" = 'totp'
    OR (
      "type" IN ('zk_passwordless', 'zk_totp')
      AND "walletBindingId" IS NULL
    )
  );
