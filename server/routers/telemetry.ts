import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import { clearErrors, errorStats, listErrors, resolveError } from "../lib/telemetry";
import { actorName, getAppById } from "./helpers";

export const telemetryRouter = router({
  stats: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => errorStats(input.appId)),

  list: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(200).default(50),
        offset: z.number().int().min(0).default(0),
        q: z.string().max(120).optional(),
        level: z.enum(["warn", "error", "fatal"]).optional(),
        resolved: z.boolean().optional(),
      })
    )
    .query(async ({ input }) => listErrors(input)),

  resolve: adminProcedure
    .input(z.object({ id: z.number().int().positive(), resolved: z.boolean().default(true) }))
    .mutation(async ({ input }) => {
      await resolveError(input.id, input.resolved);
      return { ok: true };
    }),

  clear: adminProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await clearErrors(input.appId);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "telemetry.clear",
        entity: "app",
        entityId: app.slug,
      });
      return { ok: true };
    }),
});
