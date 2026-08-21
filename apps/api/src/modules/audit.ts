import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { reconcileAuditAnchors } from "./audit-anchor.js";
import {
  AppError,
} from "@blockchain-mfa/shared";

const eventsQuerySchema = z.object({
  page: z.coerce.number().int().positive().default(1),
  limit: z.coerce.number().int().positive().max(100).default(20),
  type: z.string().optional(),
  outcome: z.string().optional(),
  from: z.string().optional(),
  to: z.string().optional(),
  anchorStatus: z.string().optional(),
});

export function registerAuditRoutes(router: Router): Router {
  const isAdminRequest = (req: { user?: { roles?: string[] } }) =>
    req.user?.roles?.includes("admin") || req.user?.roles?.includes("owner");

  // ── Latest events (paginated) ────────────────────
  router.get(
    "/audit/events",
    authGuard,
    wrap(async (req, res) => {
      const { page, limit, type, outcome, from, to, anchorStatus } =
        eventsQuerySchema.parse(req.query as any);

      const where: any = {};

      if (type) where.eventType = { contains: type };
      if (outcome) where.outcome = outcome;
      if (anchorStatus) where.anchorStatus = anchorStatus;
      if (from || to) {
        where.createdAt = {};
        if (from) where.createdAt.gte = new Date(from);
        if (to) where.createdAt.lte = new Date(to);
      }

      // Admin can see all events, regular users see only their own
      const isAdmin = isAdminRequest(req);
      if (!isAdmin) {
        where.actorUserId = req.user!.userId;
      }

      const events = await prisma.authEvent.findMany({
        where,
        include: {
          actor: { select: { id: true, email: true } },
        } as any,
        orderBy: { createdAt: "desc" },
        skip: (page - 1) * limit,
        take: limit,
      });
      const total = await prisma.authEvent.count({ where });

      res.json({
        events: events.map((e: any) => ({
          id: e.id,
          eventType: e.eventType,
          actor: e.actor ?? null,
          outcome: e.outcome,
          reason: e.reason,
          anchorStatus: e.anchorStatus,
          txHash: e.txHash,
          proofHash: e.proofHash,
          merkleRoot: e.merkleRoot,
          createdAt: e.createdAt.toISOString(),
        })),
        pagination: {
          page,
          limit,
          total,
          totalPages: Math.ceil(total / limit),
        },
      });
    })
  );

  // ── Event detail ─────────────────────────────────
  router.get(
    "/audit/events/:id",
    authGuard,
    wrap(async (req, res) => {
      const eventId = req.params.id as string;
      const event = await prisma.authEvent.findUnique({
        where: { id: eventId },
        include: {
          actor: { select: { id: true, email: true } },
          anchor: true,
        } as any,
      }) as any;

      if (!event) {
        throw new AppError("AUTH_001", 404, "Event not found");
      }

      const isAdmin = isAdminRequest(req);
      if (!isAdmin && event.actorUserId !== req.user!.userId) {
        throw new AppError("AUTH_001", 404, "Event not found");
      }

      res.json({
        event: {
          id: event.id,
          eventType: event.eventType,
          actor: event.actor ?? null,
          outcome: event.outcome,
          reason: event.reason,
          eventHash: event.eventHash,
          userCommitment: event.userCommitment,
          factorCommitment: event.factorCommitment,
          requestCommitment: event.requestCommitment,
          proofHash: event.proofHash,
          merkleRoot: event.merkleRoot,
          anchorStatus: event.anchorStatus,
          anchor: event.anchor
            ? {
                mode: event.anchor.mode,
                txHash: event.anchor.txHash,
                blockNumber: event.anchor.blockNumber,
                chainId: event.anchor.chainId,
                contractAddress: event.anchor.contractAddress,
                createdAt: event.anchor.createdAt.toISOString(),
              }
            : null,
          createdAt: event.createdAt.toISOString(),
        },
      });
    })
  );

  // ── Audit stats ──────────────────────────────────
  router.get(
    "/audit/stats",
    authGuard,
    wrap(async (req, res) => {
      const isAdmin = isAdminRequest(req);
      const userFilter = isAdmin ? {} : { actorUserId: req.user!.userId };
      const now = new Date();

      const [totalEvents, successCount, failureCount, anchoredCount, simulatedCount, failedAnchor, retryDueCount, retryScheduledCount, queuedCount] =
        await Promise.all([
          prisma.authEvent.count({ where: userFilter }),
          prisma.authEvent.count({
            where: { ...userFilter, outcome: "success" },
          }),
          prisma.authEvent.count({
            where: { ...userFilter, outcome: "failure" },
          }),
          prisma.authEvent.count({
            where: { ...userFilter, anchorStatus: "anchored", outcome: "success" },
          }),
          prisma.authEvent.count({
            where: { ...userFilter, anchorStatus: "simulated" },
          }),
          prisma.authEvent.count({
            where: { ...userFilter, anchorStatus: "failed" },
          }),
          prisma.authEvent.count({
            where: {
              ...userFilter,
              anchorStatus: { in: ["queued", "failed"] },
              OR: [
                { nextAnchorAttemptAt: null },
                { nextAnchorAttemptAt: { lte: now } },
              ],
            },
          }),
          prisma.authEvent.count({
            where: {
              ...userFilter,
              anchorStatus: { in: ["queued", "failed"] },
              nextAnchorAttemptAt: { gt: now },
            },
          }),
          prisma.authEvent.count({
            where: { ...userFilter, anchorStatus: "queued" },
          }),
        ]);

      // Get event type distribution
      const eventsByTypeRaw = await prisma.authEvent.groupBy({
        by: ["eventType"],
        where: userFilter,
        _count: true,
        orderBy: { _count: { eventType: "desc" } },
      });

      const eventsByType: Record<string, number> = {};
      eventsByTypeRaw.forEach((e) => {
        eventsByType[e.eventType] = e._count;
      });

      // Get daily stats (last 30 days)
      const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000);
      const eventsByDayRaw = await prisma.authEvent.groupBy({
        by: ["createdAt"],
        where: { ...userFilter, createdAt: { gte: thirtyDaysAgo } },
        _count: true,
      });

      // Aggregate by day
      const dayMap = new Map<string, number>();
      eventsByDayRaw.forEach((e) => {
        const day = e.createdAt.toISOString().slice(0, 10);
        dayMap.set(day, (dayMap.get(day) || 0) + e._count);
      });

      const eventsByDay = Array.from(dayMap.entries())
        .map(([date, count]) => ({ date, count }))
        .sort((a, b) => a.date.localeCompare(b.date));

      res.json({
        totalEvents,
        successRate: totalEvents > 0 ? (successCount / totalEvents) * 100 : 0,
        anchoredCount,
        simulatedCount,
        // `failedCount` is the authentication outcome metric shown in the UI.
        // Anchor failures remain part of the retry metrics below.
        failedCount: failureCount,
        retryDueCount,
        retryScheduledCount,
        queuedCount,
        eventsByType,
        eventsByDay,
      });
    })
  );

  router.post(
    "/audit/reconcile",
    authGuard,
    wrap(async (req, res) => {
      if (!isAdminRequest(req)) {
        throw new AppError("AUTH_001", 403, "Admin access required");
      }

      const limit = Math.min(
        Math.max(Number((req.body as { limit?: number } | undefined)?.limit ?? 25), 1),
        100
      );
      const summary = await reconcileAuditAnchors(limit);
      res.json({ status: "ok", ...summary });
    })
  );

  return router;
}
