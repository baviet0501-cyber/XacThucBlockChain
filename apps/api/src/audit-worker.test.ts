import { afterEach, describe, expect, it, vi } from "vitest";

const { reconcileAuditAnchors, reconcileWalletMfaEnrollments } = vi.hoisted(() => ({
  reconcileAuditAnchors: vi.fn().mockResolvedValue({ retried: 0, anchored: 0, simulated: 0, failed: 0 }),
  reconcileWalletMfaEnrollments: vi.fn().mockResolvedValue({ scanned: 0, activated: 0, pending: 0, recoveriesReady: 0 }),
}));

vi.mock("./config.js", () => ({ config: { auditReconcileIntervalMs: 60_000 } }));
vi.mock("./modules/audit-anchor.js", () => ({ reconcileAuditAnchors }));
vi.mock("./modules/wallet-mfa.js", () => ({ reconcileWalletMfaEnrollments }));

import { startAuditReconcileWorker } from "./modules/audit-worker.js";

describe("chain reconciliation worker", () => {
  afterEach(() => vi.restoreAllMocks());

  it("reconciles pending wallet MFA writes on the shared interval", async () => {
    const stop = startAuditReconcileWorker();
    await vi.waitFor(() => expect(reconcileWalletMfaEnrollments).toHaveBeenCalledWith(25));
    stop();
  });
});
