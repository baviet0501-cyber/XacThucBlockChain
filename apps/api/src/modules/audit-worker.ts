import { config } from "../config.js";
import { reconcileAuditAnchors } from "./audit-anchor.js";

export function startAuditReconcileWorker() {
  if (config.auditReconcileIntervalMs <= 0) {
    return () => {};
  }

  let running = false;

  const tick = async () => {
    if (running) return;
    running = true;
    try {
      const summary = await reconcileAuditAnchors(25);
      if (summary.retried > 0) {
        console.log(
          `[audit] reconcile retried=${summary.retried} anchored=${summary.anchored} simulated=${summary.simulated} failed=${summary.failed}`
        );
      }
    } catch (err) {
      console.warn("[reconcile] audit/wallet worker failed:", err);
    } finally {
      running = false;
    }
  };

  const timer = setInterval(() => {
    void tick();
  }, config.auditReconcileIntervalMs);

  void tick();

  return () => clearInterval(timer);
}
