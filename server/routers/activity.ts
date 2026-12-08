import { TRPCError } from "@trpc/server";
import { and, desc, eq, inArray } from "drizzle-orm";
import { z } from "zod";
import { activity, apps } from "../../drizzle/schema";
import { protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";

export const activityRouter = router({
  list: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive().optional(),
        action: z.string().max(80).optional(),
        limit: z.number().int().min(1).max(200).default(50),
        offset: z.number().int().min(0).default(0),
      })
    )
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const conditions = [];
      if (input.appId) conditions.push(eq(activity.appId, input.appId));
      if (input.action && input.action !== "all") conditions.push(eq(activity.action, input.action));

      const rows = await db
        .select()
        .from(activity)
        .where(conditions.length > 0 ? and(...conditions) : undefined)
        .orderBy(desc(activity.createdAt))
        .limit(input.limit)
        .offset(input.offset);

      const appIds = Array.from(new Set(rows.map(row => row.appId).filter((id): id is number => id !== null)));
      const appRows =
        appIds.length > 0
          ? await db
              .select({ id: apps.id, slug: apps.slug, name: apps.name })
              .from(apps)
              .where(inArray(apps.id, appIds))
          : [];
      const appMap = new Map(appRows.map(row => [row.id, row]));

      return rows.map(row => ({
        ...row,
        app: row.appId ? appMap.get(row.appId) ?? null : null,
      }));
    }),

  actions: protectedProcedure.query(async () => {
    const db = await getDb();
    if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

    const rows = await db
      .select({ action: activity.action })
      .from(activity)
      .groupBy(activity.action)
      .orderBy(activity.action);

    return rows.map(row => row.action);
  }),
});
