import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  listTrustAnchors,
  listTrustLeases,
  revokeTrustAnchor,
  revokeTrustLease,
} from "../lib/trust";
import { actorName, getAppById } from "./helpers";

export const trustRouter = router({
  get: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(200).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const [anchors, leases] = await Promise.all([
        listTrustAnchors(input.appId, input.limit ?? 50),
        listTrustLeases(input.appId, input.limit ?? 50),
      ]);
      const summary = anchors.reduce(
        (acc, anchor) => {
          acc.total += 1;
          if (anchor.status === "active") acc.active += 1;
          if (anchor.status === "revoked") acc.revoked += 1;
          if (anchor.securityLevel === "strongbox") acc.strongbox += 1;
          if (anchor.trustLevel === "attested") acc.attested += 1;
          return acc;
        },
        { total: 0, active: 0, revoked: 0, strongbox: 0, attested: 0 }
      );
      return { anchors, leases, summary };
    }),

  revokeAnchor: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        anchorId: z.string().min(8).max(64),
        reason: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await revokeTrustAnchor(input);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "trust.anchor.revoke",
        entity: "trustAnchor",
        entityId: input.anchorId,
        meta: { reason: input.reason ?? null, revokedLeases: result.revokedLeases },
      });
      return result;
    }),

  revokeLease: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        leaseId: z.string().min(8).max(64),
        reason: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await revokeTrustLease(input);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "trust.lease.revoke",
        entity: "trustLease",
        entityId: input.leaseId,
        meta: { reason: input.reason ?? null },
      });
      return result;
    }),
});
