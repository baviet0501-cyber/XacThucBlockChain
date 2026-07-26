# Wallet-Bound MFA Main Reset Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `main` use the wallet-bound MFA implementation, reset the local PostgreSQL development database, and deploy new empty contracts to zkSync Era Sepolia.

**Architecture:** Fast-forward `main` to its remote tip, then merge the local tracking branch `codex/wallet-bound-mfa`. Reset only the database selected by `apps/api/.env` after confirming it is the intended development database. Deploy the three wallet-scoped contracts to zkSync Era Sepolia and transfer the generated address variables to the API environment without overwriting unrelated secrets.

**Tech Stack:** Git, Prisma/PostgreSQL, Hardhat, zkSync Era Sepolia, TypeScript.

---

### Task 1: Preflight the integration and runtime targets

**Files:**
- Modify: `docs/superpowers/plans/2026-07-11-wallet-bound-mfa-main-reset.md`
- Read: `apps/api/.env`, `apps/contracts/.env`, `apps/contracts/deploy/deploy.ts`, `apps/contracts/hardhat.config.ts`

- [ ] **Step 1: Confirm the current branch and preserve user-owned untracked files**

Run: `git status --short --branch`

Expected: `main` is checked out; untracked generated artifacts remain unmodified.

- [ ] **Step 2: Confirm the database host and database name without printing credentials**

Run a local parser for `DATABASE_URL` that reports only protocol, hostname, port, and database name.

Expected: target is the intended local development PostgreSQL database, not a production host.

- [ ] **Step 3: Confirm deployment prerequisites without revealing secrets**

Read `apps/contracts/.env` only to verify that `WALLET_PRIVATE_KEY` and the zkSync endpoint configuration are present.

Expected: the deployer key and RPC configuration are available; their values are never logged.

### Task 2: Put wallet-bound MFA on main

**Files:**
- Modify: Git ref `main`
- Read: Git ref `codex/wallet-bound-mfa`

- [ ] **Step 1: Update local main safely**

Run: `git pull --ff-only origin main`

Expected: `main` matches `origin/main` without a merge commit.

- [ ] **Step 2: Merge the wallet-bound MFA branch**

Run: `git merge --no-ff codex/wallet-bound-mfa -m "feat: make wallet-bound MFA the main flow"`

Expected: a merge commit advances `main`; if Git reports conflicts, stop before any database or deployment operation.

- [ ] **Step 3: Record the known test state before environment reset**

Run: `npm.cmd run test -w apps/api -- --reporter=verbose`

Expected: investigate any failures. The preflight run currently reports the registration setup-grant test exceeding Vitest's default five-second timeout under parallel load.

### Task 3: Recreate the development database

**Files:**
- Modify: PostgreSQL database identified by `apps/api/.env`
- Read: `apps/api/prisma/schema.prisma`, `apps/api/prisma/migrations/`

- [ ] **Step 1: Destroy and recreate the selected development schema**

Run: `npm.cmd exec -w apps/api -- prisma migrate reset --force`

Expected: Prisma drops the selected development database schema, reapplies all migrations, and runs the configured seed script if present.

- [ ] **Step 2: Generate the Prisma client**

Run: `npm.cmd run db:generate`

Expected: Prisma reports a generated client and the API can access the reset schema.

### Task 4: Deploy fresh wallet-bound MFA contracts

**Files:**
- Modify: `apps/contracts/deployments/zkSyncTestnet.json`
- Modify: `apps/contracts/deployments/zkSyncTestnet.api.env`
- Modify: `apps/api/.env`
- Read: `apps/contracts/deploy/deploy.ts`

- [ ] **Step 1: Compile the zkSync contracts**

Run: `npm.cmd run build -w apps/contracts`

Expected: `AuthAuditTrail`, `CommitmentRegistry`, and `MerkleRootRegistry` compile successfully.

- [ ] **Step 2: Deploy a new empty contract set to zkSync Era Sepolia**

Run: `npm.cmd run deploy:zksync`

Expected: the script creates new contract addresses and writes `apps/contracts/deployments/zkSyncTestnet.json` plus `apps/contracts/deployments/zkSyncTestnet.api.env`.

- [ ] **Step 3: Synchronize generated address variables into the API environment**

Copy only `CHAIN_ID`, `AUDIT_CONTRACT_ADDRESS`, `COMMITMENT_REGISTRY_ADDRESS`, `MERKLE_ROOT_REGISTRY_ADDRESS`, `BLOCKCHAIN_MODE`, and `ZKPASS_PROOF_MODE` from `apps/contracts/deployments/zkSyncTestnet.api.env` into `apps/api/.env`.

Expected: API strict-mode blockchain calls use exactly the newly deployed addresses while JWT, encryption, database, and Redis settings remain unchanged.

### Task 5: Verify the reset environment

**Files:**
- Read: `apps/contracts/deployments/zkSyncTestnet.json`, `apps/api/.env`

- [ ] **Step 1: Verify the generated deployment record contains all three addresses**

Run: inspect the deployment JSON and confirm all addresses are non-empty and the chain ID is `300`.

Expected: `AuthAuditTrail`, `CommitmentRegistry`, and `MerkleRootRegistry` are present.

- [ ] **Step 2: Run the contract and API checks appropriate to the known timeout issue**

Run: `npm.cmd run test:contracts`

Expected: contract tests pass. Record the API test timeout separately rather than masking it with a higher global timeout.

- [ ] **Step 3: Report main, database, and deployment status**

Run: `git status --short --branch`

Expected: report the merge commit, preserved user-generated files, reset database target, new deployment record, and any remaining test failure.
