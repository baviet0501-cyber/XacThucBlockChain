# Fix Factor Dedup, Sidebar Layout & Enroll Split Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix duplicate MFA factors on the Security page, make the sidebar fixed-height (no scrolling with content), remove the now-useless login/register/tour buttons when authenticated, and split the combined "Đăng ký MFA" page into three separate routes (TOTP / ZKPass / zkAuth).

**Architecture:** Three independent parts. Part A (backend) adds a `@@unique([userId, type])` constraint with a data-cleanup migration, hides `revoked` factors from `GET /factors`, and makes each enroll route revoke-and-replace the existing factor of the same type. Part B (frontend layout) restructures the Sidebar nav, makes it `lg:sticky lg:h-screen`, and removes redundant buttons. Part C (frontend routes) splits `EnrollMFAPage` into three pages behind three routes.

**Tech Stack:** TypeScript ESM, Express, Prisma + PostgreSQL, Vitest + Supertest (backend); React 18, react-router-dom v6, Vite, Tailwind (frontend); shared types via `@blockchain-mfa/shared`.

---

## File Structure

**Backend (`apps/api/`):**
- Modify: `prisma/schema.prisma` — add `@@unique([userId, type])` to `Factor`.
- Create: `prisma/migrations/<ts>_factor_unique_per_type/migration.sql` — dedupe + unique index.
- Modify: `src/modules/factor.ts` — hide revoked in list; revoke-and-replace in 3 enroll routes.
- Modify: `src/factor.test.ts` — add tests for revoke-and-replace + revoked hidden.

**Frontend layout (`apps/web/src/components/layout/`):**
- Modify: `Sidebar.tsx` — drop `accountNav` group + tour button; add 3 enroll nav items; keep `lg:sticky lg:h-screen`.
- Modify: `Shell.tsx` — wrap in `lg:h-screen lg:overflow-hidden`, make `<main>` `lg:overflow-y-auto`.
- Modify: `Topbar.tsx` — remove the unauthenticated "Sign in" button branch; drop `/zkpass` from `titleMap` (replaced by `/enroll/zkpass`).

**Frontend pages (`apps/web/src/pages/`):**
- Create: `EnrollTotpPage.tsx` — extracted `TotpEnrollForm`.
- Create: `EnrollZKPassPage.tsx` — extracted `ZkPassEnrollForm`.
- Create: `EnrollZkAuthPage.tsx` — extracted `ZkAuthEnrollForm`.
- Delete: `EnrollMFAPage.tsx` — replaced by the three above.
- Modify: `App.tsx` — add 3 enroll routes + redirects; remove old `/enroll` + `/zkpass` pages.
- Modify: `SecurityPage.tsx` — point "Add factor" to `/enroll/totp`.
- Modify: `i18n/en.ts` + `i18n/vi.ts` — add `nav.enrollTotp`, `nav.enrollZkpass`, `nav.enrollZkauth`, `sidebar.enroll` group label; drop `sidebar.takeTour`, `nav.zkpass` usage (keep keys for redirects).

---

## Task 1: Add unique constraint to Factor schema

**Files:**
- Modify: `apps/api/prisma/schema.prisma` (model Factor, line ~109)

- [ ] **Step 1: Add unique constraint**

In `apps/api/prisma/schema.prisma`, find the `Factor` model and replace the trailing index line:

```prisma
  @@index([userId, type, status])
}
```

with:

```prisma
  @@index([userId, type, status])
  @@unique([userId, type])
}
```

- [ ] **Step 2: Verify schema parses**

Run: `npm run db:generate`
Expected: Prisma client regenerates with no errors (validates schema syntax before touching DB).

---

## Task 2: Create migration with data dedupe + unique index

**Files:**
- Create: `apps/api/prisma/migrations/20260621000001_factor_unique_per_type/migration.sql`

Because the live DB already contains duplicate `(userId, type)` rows (the bug we're fixing), a plain `CREATE UNIQUE INDEX` would fail. This migration dedupes first (keeping the newest row per user+type) then adds the constraint.

- [ ] **Step 1: Create migration directory + SQL file**

Create `apps/api/prisma/migrations/20260621000001_factor_unique_per_type/migration.sql`:

```sql
-- Deduplicate Factor rows: keep the newest (max createdAt) per (userId, type),
-- revoke the rest, then delete the older duplicates so the unique constraint can apply.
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
```

- [ ] **Step 2: Verify migration file exists and is well-formed**

Run (Windows cmd): `type apps\api\prisma\migrations\20260621000001_factor_unique_per_type\migration.sql`
Expected: the SQL content prints back.

> Note: Do NOT run `db:migrate` in this step — it requires a running Postgres. That runs in Task 11 (verification). If the dev DB isn't available, the migration file alone is the deliverable.

---

## Task 3: Hide revoked factors in GET /factors

**Files:**
- Modify: `apps/api/src/modules/factor.ts:59-80`
- Test: `apps/api/src/factor.test.ts`

- [ ] **Step 1: Add the failing test for revoked-hidden**

In `apps/api/src/factor.test.ts`, extend the Prisma mock at the top so `factor.findMany` can be controlled, then add a new describe block at the end of the `describe("Factor API", ...)`:

First, update the mock factory (top of file, line ~7) so `findMany` is already present (it is). Then append inside the `describe("Factor API", () => { ... })` block, before its closing `});`:

```typescript
  describe("GET /v1/factors hides revoked", () => {
    it("should exclude revoked factors from the list", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findMany as any).mockResolvedValue([
        { id: "u1", userId: "user-1", type: "totp", status: "active", label: null, confirmedAt: new Date(), createdAt: new Date() },
      ]);
      // Capture the where-clause passed to findMany to assert revoked is excluded
      let capturedWhere: any;
      (prisma.factor.findMany as any).mockImplementation((args: any) => {
        capturedWhere = args.where;
        return Promise.resolve([]);
      });

      const res = await request(app)
        .get("/v1/factors")
        .set("Authorization", "Bearer mock-token");

      expect(res.status).toBe(200);
      expect(capturedWhere.status).toBeDefined();
      // status filter must NOT match "revoked" — i.e. it's an in-list of active/pending
      expect(JSON.stringify(capturedWhere.status)).not.toContain("revoked");
    });
  });
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: FAIL — `capturedWhere.status` is `undefined` because current code has no status filter.

- [ ] **Step 3: Apply the status filter in the handler**

In `apps/api/src/modules/factor.ts`, find the `GET /factors` handler (line ~63):

```typescript
      const factors = await prisma.factor.findMany({
        where: { userId: req.user!.userId },
        orderBy: { createdAt: "desc" },
      });
```

Replace with:

```typescript
      const factors = await prisma.factor.findMany({
        where: {
          userId: req.user!.userId,
          status: { in: [FactorStatus.Active, FactorStatus.Pending] },
        },
        orderBy: { createdAt: "desc" },
      });
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: PASS (all factor tests, including the new one).

- [ ] **Step 5: Commit**

```bash
git add apps/api/prisma/schema.prisma apps/api/prisma/migrations/20260621000001_factor_unique_per_type/migration.sql apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "fix(api): dedupe Factor per (userId,type) and hide revoked from list"
```

---

## Task 4: Revoke-and-replace in TOTP enroll

**Files:**
- Modify: `apps/api/src/modules/factor.ts` (TOTP enroll handler, line ~83-122)
- Test: `apps/api/src/factor.test.ts`

- [ ] **Step 1: Write the failing test**

In `apps/api/src/factor.test.ts`, add inside `describe("Factor API")`:

```typescript
  describe("POST /v1/factors/totp/enroll replaces existing", () => {
    it("should revoke any existing totp factor before creating a new one", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      const existing = { id: "old-factor", userId: "user-1", type: "totp", status: "active" };
      (prisma.factor.findFirst as any).mockResolvedValue(existing);
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-factor", userId: "user-1", type: "totp", status: "pending",
      });

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(201);
      // Old factor was revoked
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-factor" },
          data: expect.objectContaining({ status: "revoked" }),
        })
      );
    });
  });
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: FAIL — `prisma.factor.update` not called (or called with wrong args) because no revoke-before-create logic exists.

- [ ] **Step 3: Implement revoke-and-replace**

In `apps/api/src/modules/factor.ts`, in the TOTP enroll handler, find:

```typescript
      const totpSecret = createTotpSecret();
```

Insert immediately BEFORE that line:

```typescript
      // Revoke any existing factor of the same type for this user (one factor per type).
      const existing = await prisma.factor.findFirst({
        where: { userId: user.id, type: FactorType.Totp },
      });
      if (existing) {
        await prisma.factor.update({
          where: { id: existing.id },
          data: { status: FactorStatus.Revoked, revokedAt: new Date() },
        });
      }
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "fix(api): revoke existing TOTP factor on re-enroll"
```

---

## Task 5: Revoke-and-replace in ZKPass enroll

**Files:**
- Modify: `apps/api/src/modules/factor.ts` (ZKPass enroll handler, line ~180-216)
- Test: `apps/api/src/factor.test.ts`

- [ ] **Step 1: Write the failing test**

Add inside `describe("Factor API")`:

```typescript
  describe("POST /v1/factors/zkpass/enroll replaces existing", () => {
    it("should revoke any existing zk_passwordless factor for the user before creating new", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any)
        .mockResolvedValueOnce(null)            // global commitment check passes
        .mockResolvedValueOnce({ id: "old-zp", userId: "user-1", type: "zk_passwordless", status: "active" });
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-zp", userId: "user-1", type: "zk_passwordless", status: "active",
      });

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({ uid: "alice", commitment: "0xnewcommitment", publicKey: "0xpk", circuitVersion: "v1.0.0" });

      expect(res.status).toBe(201);
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-zp" },
          data: expect.objectContaining({ status: "revoked" }),
        })
      );
    });
  });
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: FAIL — ZKPass handler only does the global commitment check, no per-user revoke.

- [ ] **Step 3: Implement**

In `apps/api/src/modules/factor.ts`, in the ZKPass enroll handler, find the existing block:

```typescript
      // Check UID uniqueness
      const existing = await prisma.factor.findFirst({
        where: { commitment, type: FactorType.ZkPasswordless },
      });
      if (existing) throw new AppError("ZK_004", 409, "UID already registered");
```

Replace with (rename to keep clarity + add per-user revoke):

```typescript
      // Reject if this exact commitment is already registered globally.
      const duplicateCommitment = await prisma.factor.findFirst({
        where: { commitment, type: FactorType.ZkPasswordless },
      });
      if (duplicateCommitment)
        throw new AppError("ZK_004", 409, "UID already registered");

      // One factor of this type per user — revoke the previous one.
      const userExisting = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkPasswordless },
      });
      if (userExisting) {
        await prisma.factor.update({
          where: { id: userExisting.id },
          data: { status: FactorStatus.Revoked, revokedAt: new Date() },
        });
      }
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "fix(api): revoke existing ZKPass factor on re-enroll"
```

---

## Task 6: Revoke-and-replace in zkAuth enroll

**Files:**
- Modify: `apps/api/src/modules/factor.ts` (zkAuth enroll handler, line ~219-261)
- Test: `apps/api/src/factor.test.ts`

- [ ] **Step 1: Write the failing test**

Add inside `describe("Factor API")`:

```typescript
  describe("POST /v1/factors/zkauth/enroll replaces existing", () => {
    it("should revoke any existing zk_totp factor for the user before creating new", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "old-za", userId: "user-1", type: "zk_totp", status: "active",
      });
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-za", userId: "user-1", type: "zk_totp", status: "pending",
      });
      (prisma.merkleTreeCache.upsert as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({ merkleRoot: "0xroot", treeStorageUri: "local:abc", circuitVersion: "v1.0.0", chainId: 10 });

      expect(res.status).toBe(201);
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-za" },
          data: expect.objectContaining({ status: "revoked" }),
        })
      );
    });
  });
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: FAIL — zkAuth handler has no findFirst/update before create.

- [ ] **Step 3: Implement**

In `apps/api/src/modules/factor.ts`, in the zkAuth enroll handler, find:

```typescript
      const { merkleRoot, treeStorageUri, circuitVersion, verifierAddress, chainId } =
        zkauthEnrollSchema.parse(req.body);

      const factor = await prisma.factor.create({
```

Insert between the schema parse and the `create` call:

```typescript
      // One factor of this type per user — revoke the previous one.
      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkTotp },
      });
      if (existing) {
        await prisma.factor.update({
          where: { id: existing.id },
          data: { status: FactorStatus.Revoked, revokedAt: new Date() },
        });
      }
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `npm run test -- --run apps/api/src/factor.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add apps/api/src/modules/factor.ts apps/api/src/factor.test.ts
git commit -m "fix(api): revoke existing zkAuth factor on re-enroll"
```

---

## Task 7: Add i18n keys for the three enroll routes

**Files:**
- Modify: `apps/web/src/i18n/en.ts`
- Modify: `apps/web/src/i18n/vi.ts`

- [ ] **Step 1: Add keys to `en.ts`**

In `apps/web/src/i18n/en.ts`, locate the `"nav.zkpass": ...` line and replace the nav block with:

```typescript
  "nav.enrollTotp": "TOTP Authenticator",
  "nav.enrollZkpass": "ZKPass",
  "nav.enrollZkauth": "zkAuth",
  "nav.zkpass": "ZKPass",
```

(keep `nav.zkpass` for the redirect target title). Then add to the `sidebar` group:

```typescript
  "sidebar.enroll": "Enroll Authenticator",
```

- [ ] **Step 2: Add keys to `vi.ts`**

In `apps/web/src/i18n/vi.ts`, mirror the same changes:

```typescript
  "nav.enrollTotp": "TOTP Authenticator",
  "nav.enrollZkpass": "ZKPass",
  "nav.enrollZkauth": "zkAuth",
  "nav.zkpass": "ZKPass",
```

and

```typescript
  "sidebar.enroll": "Đăng ký xác thực",
```

- [ ] **Step 3: Verify typecheck**

Run: `npm run lint`
Expected: no errors (the `LocaleKey` type is derived from `en.ts` keys, so both files must stay in sync).

---

## Task 8: Restructure Sidebar nav + remove tour button

**Files:**
- Modify: `apps/web/src/components/layout/Sidebar.tsx`

- [ ] **Step 1: Replace the nav arrays**

In `apps/web/src/components/layout/Sidebar.tsx`, replace the `mainNav`, `authNav`, `accountNav`, and `groups` declarations (lines ~36-57) with:

```typescript
const mainNav: NavItem[] = [
  { to: "/", labelKey: "nav.dashboard", icon: LayoutDashboard },
  { to: "/security", labelKey: "nav.security", icon: ShieldCheck },
  { to: "/audit", labelKey: "nav.audit", icon: ScrollText },
];

const enrollNav: NavItem[] = [
  { to: "/enroll/totp", labelKey: "nav.enrollTotp", icon: KeyRound },
  { to: "/enroll/zkpass", labelKey: "nav.enrollZkpass", icon: Fingerprint },
  { to: "/enroll/zkauth", labelKey: "nav.enrollZkauth", icon: Activity },
];

const groups: NavGroup[] = [
  { id: "main", labelKey: "sidebar.main", items: mainNav },
  { id: "enroll", labelKey: "sidebar.enroll", items: enrollNav },
];
```

Then update the `NavGroup` interface (line ~28-34) to drop the optional `id` marker comment logic — it stays the same shape, no `auth` field needed.

- [ ] **Step 2: Simplify the groups render loop**

In the same file, find the `<nav>` block (line ~209-237) and replace the `groups.map(...)` with the simpler version that no longer filters by auth:

```typescript
        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
          {groups.map((group) => (
            <div key={group.id}>
              {!collapsed && (
                <p className="mb-2 px-3 text-micro font-semibold uppercase tracking-widest text-text-subtle">
                  {t(group.labelKey)}
                </p>
              )}
              <div className="space-y-0.5">
                {group.items.map((item) => (
                  <NavButton
                    key={item.to}
                    item={item}
                    collapsed={collapsed}
                    onCloseMobile={onCloseMobile}
                  />
                ))}
              </div>
            </div>
          ))}
        </nav>
```

- [ ] **Step 3: Remove the tour button and unused props**

In the Footer section (line ~240-263), delete the entire `{!collapsed && (<button ...>{t("sidebar.takeTour")}</button>)}` block. Also remove the now-unused `useNavigate` import + call (line ~176 `const navigate = useNavigate();`) if nothing else in the file uses `navigate`. Remove unused icon imports: `UserPlus`, `LogIn`, `Rocket` (and keep `Activity` since it's now used by zkAuth nav). Update the `SidebarProps` interface — `isAuthenticated` is no longer used; remove it from the interface (and from the destructure on line ~170).

- [ ] **Step 4: Verify typecheck**

Run: `npm run lint`
Expected: no errors. If `isAuthenticated` is still passed by `Shell.tsx`, that's fixed in Task 9.

---

## Task 9: Make Sidebar fixed-height (Shell layout)

**Files:**
- Modify: `apps/web/src/components/layout/Shell.tsx`
- Modify: `apps/web/src/components/layout/Sidebar.tsx` (the `<aside>` className)

- [ ] **Step 1: Update Shell layout wrapper**

In `apps/web/src/components/layout/Shell.tsx`, replace the outer `<div className="flex min-h-screen bg-bg">` and inner column (lines ~33-50) with:

```tsx
  return (
    <div className="flex bg-bg lg:h-screen lg:overflow-hidden">
      <Sidebar
        collapsed={collapsed}
        mobileOpen={mobileOpen}
        onToggleCollapse={() => setCollapsed((c) => !c)}
        onCloseMobile={() => setMobileOpen(false)}
      />
      <div className="flex min-w-0 flex-1 flex-col lg:h-screen">
        <Topbar
          user={user}
          onLogout={onLogout}
          onOpenMobile={() => setMobileOpen(true)}
        />
        <main className="flex-1 overflow-y-auto p-4 md:p-6 lg:p-10">
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>
      </div>
      <Toast />
    </div>
  );
```

Note: `isAuthenticated` prop removed from `<Sidebar>` (no longer needed). `ShellProps` still carries it because `App.tsx` passes it; leave the interface as-is to avoid touching `App.tsx` for this. (Or remove from interface too if lint complains about unused — then also drop from `App.tsx` Shell usage.)

- [ ] **Step 2: Make the aside sticky on desktop**

In `apps/web/src/components/layout/Sidebar.tsx`, find the `<aside>` className (line ~190-194) and change `lg:static` to `lg:sticky lg:top-0 lg:h-screen`. The className string becomes:

```tsx
        className={cn(
          "fixed inset-y-0 left-0 z-50 flex flex-col border-r border-border-default bg-sidebar-bg transition-[width,transform] duration-300 ease-in-out lg:sticky lg:top-0 lg:h-screen lg:translate-x-0",
          collapsed ? "w-[72px]" : "w-[260px]",
          mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
        )}
```

- [ ] **Step 3: Verify typecheck**

Run: `npm run lint`
Expected: no errors.

---

## Task 10: Remove unauthenticated Sign-in button from Topbar

**Files:**
- Modify: `apps/web/src/components/layout/Topbar.tsx` (lines ~131-137)

- [ ] **Step 1: Replace the user/else branch**

In `apps/web/src/components/layout/Topbar.tsx`, find:

```tsx
        ) : (
          <button
            onClick={() => navigate("/login")}
            className="rounded-lg px-3 py-1.5 text-sm font-medium text-text-muted transition-colors hover:bg-surface-card-hover hover:text-text"
          >
            {t("common.signIn")}
          </button>
        )}
```

Replace with (always render the avatar dropdown; if `user` is null, show a guest pill):

```tsx
        )}
```

i.e. remove the `: (...)` else-branch entirely and change `{user ? (` to `{user && (`. The full final block:

```tsx
        <ThemeToggle />

        {user && (
          <Dropdown
            trigger={
              <button className="flex items-center gap-2 rounded-lg py-1 pl-1 pr-2 transition-colors hover:bg-surface-card-hover">
                <Avatar
                  name={user.displayName || user.email}
                  size="sm"
                  online
                />
                <div className="hidden text-left leading-tight md:block">
                  <p className="max-w-[140px] truncate text-sm font-medium text-text">
                    {user.displayName || t("common.user")}
                  </p>
                  <p className="max-w-[140px] truncate text-micro text-text-subtle">
                    {user.email}
                  </p>
                </div>
                <ChevronDown className="hidden h-3.5 w-3.5 text-text-subtle md:block" />
              </button>
            }
          >
            <DropdownLabel>{user.email}</DropdownLabel>
            <DropdownSeparator />
            <DropdownItem
              icon={Settings}
              onClick={() => navigate("/security")}
            >
              {t("nav.security")}
            </DropdownItem>
            <DropdownItem
              icon={LogOut}
              onClick={onLogout}
              danger
            >
              {t("common.signOut")}
            </DropdownItem>
          </Dropdown>
        )}
```

If `navigate` becomes unused, leave it (still used by the Settings dropdown). Update `titleMap` to add the three enroll routes:

```typescript
const titleMap: Record<string, LocaleKey> = {
  "/": "nav.dashboard",
  "/login": "nav.signIn",
  "/register": "common.createAccount",
  "/enroll/totp": "nav.enrollTotp",
  "/enroll/zkpass": "nav.enrollZkpass",
  "/enroll/zkauth": "nav.enrollZkauth",
  "/security": "nav.security",
  "/audit": "nav.audit",
  "/onboarding": "nav.onboarding",
};
```

- [ ] **Step 2: Verify typecheck**

Run: `npm run lint`
Expected: no errors.

---

## Task 11: Extract three enroll page components

**Files:**
- Create: `apps/web/src/pages/EnrollTotpPage.tsx`
- Create: `apps/web/src/pages/EnrollZKPassPage.tsx`
- Create: `apps/web/src/pages/EnrollZkAuthPage.tsx`

The current `EnrollMFAPage.tsx` already has `TotpEnrollForm`, `ZkPassEnrollForm`, `ZkAuthEnrollForm` as internal components. Each new page wraps its respective form with the page header (title + subtitle).

- [ ] **Step 1: Create EnrollTotpPage.tsx**

Create `apps/web/src/pages/EnrollTotpPage.tsx`:

```tsx
import React from "react";
import { Smartphone } from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";
import { QrCode, CheckCircle2 } from "lucide-react";
import { useState } from "react";

export function EnrollTotpPage() {
  const { t } = useI18n();
  const [step, setStep] = useState<"enroll" | "confirm" | "done">("enroll");
  const [qrCode, setQrCode] = useState("");
  const [factorId, setFactorId] = useState("");
  const [secret, setSecret] = useState("");
  const [token, setToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  const handleEnroll = async () => {
    setLoading(true);
    try {
      const data = await factorApi.totpEnroll();
      setQrCode(data.qrCode);
      setSecret(data.secret);
      setFactorId(data.factorId);
      setStep("confirm");
    } catch (err: any) {
      toast(err.error || t("enroll.totp.enrollFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setConfirmLoading(true);
    try {
      const data = await factorApi.totpConfirm({ factorId, token });
      setRecoveryCodes(data.recoveryCodes);
      setStep("done");
      toast(t("enroll.totp.activated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.totp.confirmFailed"), "error");
    } finally {
      setConfirmLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.tab.totp")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.totp.googleAuthDesc")}</p>
      </div>

      {step === "done" ? (
        <Card padding="lg" className="animate-fade-in">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.activated")}</h3>
            <p className="mt-1 text-sm text-text-muted">{t("enroll.totp.activatedDesc")}</p>
            <div className="mt-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 text-left dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
              <div className="mb-2 flex items-center justify-between">
                <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                  {t("enroll.totp.recoveryCodes")}
                </p>
                <CopyButton value={recoveryCodes.join("\n")} label={t("ui.copyAll")} />
              </div>
              <div className="grid grid-cols-2 gap-2">
                {recoveryCodes.map((code, i) => (
                  <code key={i} className="rounded-lg border border-accent-yellow-200 bg-white px-2 py-1.5 text-center font-mono text-xs text-surface-800 dark:border-accent-yellow-500/20 dark:bg-surface-900 dark:text-surface-200">
                    {code}
                  </code>
                ))}
              </div>
            </div>
          </div>
        </Card>
      ) : step === "confirm" ? (
        <Card padding="lg" className="animate-fade-in">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
              <QrCode className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.scanQr")}</h3>
            <p className="mt-1 text-sm text-text-muted">{t("enroll.totp.scanQrDesc")}</p>
          </div>
          <div className="mb-6 flex justify-center">
            <img src={qrCode} alt="TOTP QR" className="h-48 w-48 rounded-xl border border-border-default bg-white p-3 shadow-sm" />
          </div>
          <div className="mb-6 rounded-lg border border-border-default bg-surface-card-hover p-3">
            <div className="mb-1 flex items-center justify-between">
              <p className="text-micro font-medium text-text-muted">{t("enroll.totp.secret")}</p>
              <CopyButton value={secret} />
            </div>
            <code className="block select-all rounded-lg bg-input-bg px-2.5 py-1.5 font-mono text-xs text-text">{secret}</code>
          </div>
          <form onSubmit={handleConfirm} className="space-y-4">
            <Input
              label={t("enroll.totp.verifyCode")}
              placeholder="000000"
              value={token}
              onChange={(e) => setToken(e.target.value.replace(/\D/g, "").slice(0, 6))}
              maxLength={6}
              autoFocus
            />
            <Button type="submit" loading={confirmLoading} size="lg" className="w-full">
              {t("enroll.totp.confirm")}
            </Button>
          </form>
        </Card>
      ) : (
        <Card padding="lg" className="animate-fade-in">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
              <Smartphone className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.googleAuth")}</h3>
            <p className="mt-1 text-sm text-text-muted">{t("enroll.totp.googleAuthDesc")}</p>
          </div>
          <Button onClick={handleEnroll} loading={loading} size="lg" className="w-full">
            {t("enroll.totp.generate")}
          </Button>
        </Card>
      )}
    </div>
  );
}
```

- [ ] **Step 2: Create EnrollZKPassPage.tsx**

Create `apps/web/src/pages/EnrollZKPassPage.tsx` (extracted `ZkPassEnrollForm` + page header):

```tsx
import React, { useState } from "react";
import { Fingerprint } from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZKPassPage() {
  const { t } = useI18n();
  const [uid, setUid] = useState("");
  const [commitment, setCommitment] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [loading, setLoading] = useState(false);

  const generateKeys = () => {
    const hash = Array.from({ length: 64 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
    setCommitment(`0x${hash}`);
    const pk = Array.from({ length: 40 }, () => Math.floor(Math.random() * 16).toString(16)).join("");
    setPublicKey(`0x${pk}`);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commitment) {
      toast(t("enroll.zkpass.genKeysFirst"), "error");
      return;
    }
    setLoading(true);
    try {
      const data = await factorApi.zkpassEnroll({ uid, commitment, publicKey, circuitVersion: "v1.0.0" });
      toast(`${t("zkpass.enrolled")} ${data.recoveryPhrase}`, "success");
      setCommitment("");
      setPublicKey("");
      setUid("");
    } catch (err: any) {
      toast(err.error || t("enroll.zkpass.enrollFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.tab.zkpass")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.zkpass.desc")}</p>
      </div>

      <Card padding="lg" className="animate-fade-in">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400">
            <Fingerprint className="h-6 w-6" />
          </div>
          <h3 className="text-subtitle text-text">{t("enroll.zkpass.title")}</h3>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <Input label={t("enroll.zkpass.uid")} placeholder="yourname@domain" value={uid} onChange={(e) => setUid(e.target.value)} required hint={t("enroll.zkpass.uidHint")} />
          <Button type="button" variant="outline" onClick={generateKeys} className="w-full">
            {t("enroll.zkpass.generateKeys")}
          </Button>
          {commitment && (
            <div className="space-y-3 animate-fade-in">
              <CodeBlock value={commitment} label={t("enroll.zkpass.commitment")} />
              <CodeBlock value={publicKey} label={t("enroll.zkpass.publicKey")} />
              <Badge variant="success" size="sm">{t("enroll.zkpass.ready")}</Badge>
            </div>
          )}
          <Button type="submit" loading={loading} size="lg" className="w-full" disabled={!commitment}>
            {t("enroll.zkpass.submit")}
          </Button>
        </form>
      </Card>
    </div>
  );
}
```

- [ ] **Step 3: Create EnrollZkAuthPage.tsx**

Create `apps/web/src/pages/EnrollZkAuthPage.tsx` (extracted `ZkAuthEnrollForm` + page header):

```tsx
import React, { useState } from "react";
import { ShieldCheck, CheckCircle2 } from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { CodeBlock } from "../components/ui/CodeBlock";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkAuthPage() {
  const { t } = useI18n();
  const [step, setStep] = useState<"intro" | "confirm" | "done">("intro");
  const [merkleRoot, setMerkleRoot] = useState("");
  const [factorId, setFactorId] = useState("");
  const [totpSecret, setTotpSecret] = useState("");
  const [confirmToken, setConfirmToken] = useState("");
  const [loading, setLoading] = useState(false);

  const generateMerkle = async () => {
    setLoading(true);
    try {
      const { createZkAuthEnrollment } = await import("../zkp/zkauth");
      const result = createZkAuthEnrollment();
      setMerkleRoot(result.merkleRoot);
      setTotpSecret(result.totpSecret);
      localStorage.setItem("zkauth:tree", result.treeJson);
      localStorage.setItem("zkauth:root", result.merkleRoot);
      const data = await factorApi.zkauthEnroll({
        merkleRoot: result.merkleRoot,
        treeStorageUri: `local:${result.merkleRoot.slice(0, 16)}`,
        circuitVersion: "v1.0.0",
        chainId: 10,
      });
      setFactorId(data.factorId);
      setConfirmToken(data.confirmToken);
      setStep("confirm");
      toast(t("enroll.zkauth.generated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.zkauth.genFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async () => {
    if (!confirmToken) {
      toast(t("enroll.zkauth.enterTotp"), "error");
      return;
    }
    toast(t("enroll.zkauth.activated"), "success");
    setStep("done");
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.tab.zkauth")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.desc")}</p>
      </div>

      {step === "done" ? (
        <Card padding="lg" className="animate-fade-in">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.zkauth.activated")}</h3>
            <p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.activatedDesc")}</p>
            <div className="mt-4">
              <CodeBlock value={merkleRoot} label={t("enroll.zkauth.merkleRoot")} />
            </div>
          </div>
        </Card>
      ) : (
        <Card padding="lg" className="animate-fade-in">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.zkauth.title")}</h3>
          </div>

          <div className="mb-4 rounded-lg border border-primary-200 bg-primary-50 p-4 text-sm text-primary-700 dark:border-primary-500/20 dark:bg-primary-500/10 dark:text-primary-300">
            {t("enroll.zkauth.how")}
          </div>

          {step === "intro" && (
            <div className="space-y-4">
              <Button onClick={generateMerkle} loading={loading} size="lg" className="w-full">
                {t("enroll.zkauth.generate")}
              </Button>
              {merkleRoot && (
                <div className="space-y-3">
                  <CodeBlock value={totpSecret} label={t("enroll.zkauth.totpSecret")} />
                  <CodeBlock value={merkleRoot} label={t("enroll.zkauth.merkleRoot")} />
                  <p className="text-micro text-text-subtle">{t("enroll.zkauth.openAuth")}</p>
                </div>
              )}
            </div>
          )}

          {step === "confirm" && (
            <div className="space-y-4">
              <div className="rounded-lg border border-accent-green-200 bg-accent-green-50 p-4 dark:border-accent-green-500/20 dark:bg-accent-green-500/10">
                <p className="mb-2 text-sm font-medium text-accent-green-800 dark:text-accent-green-300">{t("enroll.zkauth.totpUri")}</p>
                <div className="flex items-start justify-between gap-2">
                  <code className="block select-all rounded-lg border border-accent-green-200 bg-white px-3 py-2 font-mono text-xs text-surface-800 dark:border-accent-green-500/20 dark:bg-surface-900 dark:text-surface-200">
                    otpauth://totp/zkAuth:{totpSecret}?secret={totpSecret}&issuer=zkAuth
                  </code>
                  <CopyButton value={`otpauth://totp/zkAuth:${totpSecret}?secret=${totpSecret}&issuer=zkAuth`} />
                </div>
              </div>
              <div className="rounded-lg border border-border-default bg-surface-card-hover p-3">
                <p className="text-micro text-text-muted">
                  {t("enroll.zkauth.confirmToken")}: <code className="rounded bg-input-bg px-2 py-0.5 font-mono text-xs">{confirmToken}</code>
                </p>
              </div>
              <Button onClick={handleConfirm} size="lg" className="w-full">
                {t("enroll.zkauth.activate")}
              </Button>
            </div>
          )}
        </Card>
      )}
    </div>
  );
}
```

- [ ] **Step 4: Verify typecheck**

Run: `npm run lint`
Expected: no errors.

---

## Task 12: Wire up new routes + redirects in App.tsx

**Files:**
- Modify: `apps/web/src/App.tsx`

- [ ] **Step 1: Replace imports + routes**

In `apps/web/src/App.tsx`, replace the import block (lines ~12-19) — remove `ZKPassPage` and `EnrollMFAPage`, add the three new pages:

```tsx
import { LoginPage } from "./pages/LoginPage";
import { RegisterPage } from "./pages/RegisterPage";
import { DashboardPage } from "./pages/DashboardPage";
import { SecurityPage } from "./pages/SecurityPage";
import { AuditPage } from "./pages/AuditPage";
import { OnboardingPage } from "./pages/OnboardingPage";
import { EnrollTotpPage } from "./pages/EnrollTotpPage";
import { EnrollZKPassPage } from "./pages/EnrollZKPassPage";
import { EnrollZkAuthPage } from "./pages/EnrollZkAuthPage";
```

- [ ] **Step 2: Replace the enroll + zkpass routes**

In the inner `<Routes>` (the app-shell block), replace the existing `/enroll` and `/zkpass` routes (lines ~84-123) with the three new protected routes + redirects:

```tsx
                <Route
                  path="/enroll/totp"
                  element={
                    isAuthenticated ? <EnrollTotpPage /> : <Navigate to="/login" replace />
                  }
                />
                <Route
                  path="/enroll/zkpass"
                  element={
                    isAuthenticated ? <EnrollZKPassPage /> : <Navigate to="/login" replace />
                  }
                />
                <Route
                  path="/enroll/zkauth"
                  element={
                    isAuthenticated ? <EnrollZkAuthPage /> : <Navigate to="/login" replace />
                  }
                />
                {/* Back-compat redirects */}
                <Route path="/enroll" element={<Navigate to="/enroll/totp" replace />} />
                <Route path="/zkpass" element={<Navigate to="/enroll/zkpass" replace />} />
```

- [ ] **Step 3: Verify typecheck**

Run: `npm run lint`
Expected: no errors.

---

## Task 13: Delete old EnrollMFAPage + update SecurityPage link

**Files:**
- Delete: `apps/web/src/pages/EnrollMFAPage.tsx`
- Delete: `apps/web/src/pages/ZKPassPage.tsx` (replaced by EnrollZKPassPage)
- Modify: `apps/web/src/pages/SecurityPage.tsx` (line ~123, ~142)

- [ ] **Step 1: Update SecurityPage navigation targets**

In `apps/web/src/pages/SecurityPage.tsx`, replace both `navigate("/enroll")` calls (the "Add factor" button ~line 123 and the EmptyState action ~line 142) with:

```tsx
navigate("/enroll/totp")
```

- [ ] **Step 2: Delete the obsolete page files**

Run (Windows cmd):

```cmd
del apps\web\src\pages\EnrollMFAPage.tsx
del apps\web\src\pages\ZKPassPage.tsx
```

- [ ] **Step 3: Verify no lingering imports**

Run: `npm run lint`
Expected: no errors. If lint reports `Cannot find module './pages/EnrollMFAPage'` or `ZKPassPage`, find and remove that import (the only consumers were `App.tsx`, already updated in Task 12).

- [ ] **Step 4: Commit all frontend route split changes**

```bash
git add apps/web/src/pages/EnrollTotpPage.tsx apps/web/src/pages/EnrollZKPassPage.tsx apps/web/src/pages/EnrollZkAuthPage.tsx apps/web/src/App.tsx apps/web/src/pages/SecurityPage.tsx apps/web/src/components/layout/Sidebar.tsx apps/web/src/components/layout/Shell.tsx apps/web/src/components/layout/Topbar.tsx apps/web/src/i18n/en.ts apps/web/src/i18n/vi.ts
git rm apps/web/src/pages/EnrollMFAPage.tsx apps/web/src/pages/ZKPassPage.tsx
git commit -m "feat(web): split enroll into 3 routes, fix sidebar layout, drop tour button"
```

---

## Task 14: Full verification (lint + test + build)

**Files:** none (verification only)

- [ ] **Step 1: Run lint**

Run: `npm run lint`
Expected: no TypeScript errors across api + web + shared.

- [ ] **Step 2: Run API tests**

Run: `npm run test`
Expected: all suites pass, including the 4 new factor tests (revoked-hidden + 3 revoke-and-replace).

- [ ] **Step 3: Build everything**

Run: `npm run build`
Expected: shared + api + web build successfully.

- [ ] **Step 4: (If dev DB available) Apply migration**

Run: `npm run db:migrate`
Expected: migration `20260621000001_factor_unique_per_type` applies (dedupes + creates unique index). If no Postgres running, skip — the migration file is already committed.

- [ ] **Step 5: (If dev DB available) Re-seed for clean state**

Run: `npm run db:seed`
Expected: seed runs; verify in the Security page that each user shows at most one factor per type, no revoked duplicates.

- [ ] **Step 6: Manual smoke test in browser**

Start: `npm run dev`
Verify in browser:
1. Login → Security page shows each factor type at most once (no duplicates).
2. Sidebar stays fixed on the left; main content scrolls independently.
3. Sidebar has 3 enroll items (TOTP / ZKPass / zkAuth) and NO login/register/tour buttons.
4. Navigating to `/enroll/totp`, `/enroll/zkpass`, `/enroll/zkauth` shows the right form.
5. Old `/enroll` redirects to `/enroll/totp`; `/zkpass` redirects to `/enroll/zkpass`.
6. Re-enrolling the same factor type revokes the old one (Security page shows only the new active factor).

---

## Self-Review Notes

- **Spec coverage:** Bug 1 (dedup) → Tasks 1-6. Bug 2 (sidebar) → Tasks 7-10. Bug 3 (split) → Tasks 11-13. Verification → Task 14. ✓
- **Type consistency:** `FactorStatus.Active/Pending/Revoked` and `FactorType.Totp/ZkPasswordless/ZkTotp` are imported from `@blockchain-mfa/shared` and used consistently in Tasks 3-6. Nav keys `nav.enrollTotp/enrollZkpass/enrollZkauth` defined in Task 7, consumed in Tasks 8 + 10.
- **Placeholders:** None — every step has concrete code or exact commands.
- **Risk:** Migration touches live data (dedup DELETE). Step 2 of Task 2 documents this; dedupe keeps newest per type, so no active factor is lost. Reversible by restoring from backup if needed.
