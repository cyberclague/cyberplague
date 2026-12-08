import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  cancelSchedule,
  createSchedule,
  listSchedules,
  runScheduleNow,
} from "../lib/schedules";
import { actorName, getAppById } from "./helpers";

export const schedulesRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => listSchedules(input.appId)),

  create: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        name: z.string().min(1).max(160),
        action: z.enum(["config.set", "flag.set", "status.set", "announcement.create"]),
        payload: z.record(z.string(), z.unknown()),
        runAt: z.date(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const created = await createSchedule({
        ...input,
        createdBy: actorName(ctx),
      });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "schedule.create",
        entity: "schedule",
        entityId: created.id,
        meta: { name: created.name, action: created.action, runAt: created.runAt.toISOString() },
      });
      return created;
    }),

  cancel: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      await cancelSchedule(input.id);
      await logActivity({
        actor: actorName(ctx),
        action: "schedule.cancel",
        entity: "schedule",
        entityId: input.id,
      });
      return { ok: true };
    }),

  runNow: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const result = await runScheduleNow(input.id);
      await logActivity({
        actor: actorName(ctx),
        action: "schedule.run",
        entity: "schedule",
        entityId: input.id,
        meta: result,
      });
      return result;
    }),
});
