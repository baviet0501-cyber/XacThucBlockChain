import { afterEach, describe, expect, it, vi } from "vitest";

const { reconcileAuditAnchors } = vi.hoisted(() => ({
  reconcileAuditAnchors: vi.fn().mockResolvedValue({ retried: 0, anchored: 0, simulated: 0, failed: 0 }),
}));

vi.mock("./config.js", () => ({ config: { auditReconcileIntervalMs: 60_000 } }));
vi.mock("./modules/audit-anchor.js", () => ({ reconcileAuditAnchors }));

import { startAuditReconcileWorker } from "./modules/audit-worker.js";

describe("chain reconciliation worker", () => {
  afterEach(() => vi.restoreAllMocks());

  it("reconciles pending audit anchors on the shared interval", async () => {
    const stop = startAuditReconcileWorker();
    await vi.waitFor(() => expect(reconcileAuditAnchors).toHaveBeenCalledWith(25));
    stop();
  });
});
