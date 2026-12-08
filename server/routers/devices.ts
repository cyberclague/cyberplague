import { TRPCError } from "@trpc/server";
import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { clearDevices, deviceStats, listDevices } from "../lib/devices";
import { logActivity } from "../lib/audit";
import { actorName, getAppById } from "./helpers";

export const devicesRouter = router({
  stats: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => deviceStats(input.appId)),

  list: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(200).default(50),
        offset: z.number().int().min(0).default(0),
        q: z.string().max(80).optional(),
        model: z.string().max(120).optional(),
        osVersion: z.string().max(40).optional(),
      })
    )
    .query(async ({ input }) => listDevices(input.appId, input)),

  clear: adminProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await clearDevices(input.appId);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "device.clear",
        entity: "app",
        entityId: app.slug,
      });
      return { ok: true };
    }),
});
