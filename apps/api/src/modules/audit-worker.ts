import { config } from "../config.js";
import { reconcileAuditAnchors } from "./audit-anchor.js";
import { reconcileWalletMfaEnrollments } from "./wallet-mfa.js";

export function startAuditReconcileWorker() {
  if (config.auditReconcileIntervalMs <= 0) {
    return () => {};
  }

  let running = false;

  const tick = async () => {
    if (running) return;
    running = true;
    try {
      const [summary, walletSummary] = await Promise.all([
        reconcileAuditAnchors(25),
        reconcileWalletMfaEnrollments(25),
      ]);
      if (summary.retried > 0) {
        console.log(
          `[audit] reconcile retried=${summary.retried} anchored=${summary.anchored} simulated=${summary.simulated} failed=${summary.failed}`
        );
      }
      if (walletSummary.scanned > 0 || walletSummary.recoveriesReady > 0) {
        console.log(
          `[wallet-mfa] reconcile scanned=${walletSummary.scanned} activated=${walletSummary.activated} pending=${walletSummary.pending} recoveriesReady=${walletSummary.recoveriesReady}`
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
