import { TRPCError } from "@trpc/server";
import { and, desc, eq } from "drizzle-orm";
import { z } from "zod";
import { releases } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { normalizeChannel } from "../lib/audiences";
import { publishRelease, rollbackRelease } from "../lib/releases";
import { actorName, getAppById } from "./helpers";

const environmentSchema = z.enum(["development", "staging", "production"]);

export const releasesRouter = router({
  list: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        environment: environmentSchema.optional(),
        channel: z.string().max(32).optional(),
      })
    )
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const filters = [eq(releases.appId, input.appId)];
      if (input.environment) filters.push(eq(releases.environment, input.environment));
      if (input.channel) filters.push(eq(releases.channel, normalizeChannel(input.channel)));

      const rows = await db
        .select({
          id: releases.id,
          version: releases.version,
          environment: releases.environment,
          channel: releases.channel,
          note: releases.note,
          createdBy: releases.createdBy,
          createdAt: releases.createdAt,
        })
        .from(releases)
        .where(and(...filters))
        .orderBy(desc(releases.version))
        .limit(100);

      return rows;
    }),

  get: protectedProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(releases).where(eq(releases.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Release not found" });

      return {
        ...rows[0],
        bundle: JSON.parse(rows[0].bundleJson) as unknown,
      };
    }),

  publish: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        environment: environmentSchema.default("production"),
        channel: z.string().max(32).optional(),
        note: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const release = await publishRelease(
        app,
        input.environment,
        input.note ?? null,
        actorName(ctx),
        input.channel ?? "stable"
      );

      return {
        id: release.id,
        version: release.version,
        environment: release.environment,
        channel: release.channel,
        createdAt: release.createdAt,
      };
    }),

  rollback: adminProcedure
    .input(z.object({ releaseId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const release = await rollbackRelease(input.releaseId, actorName(ctx));
      return {
        id: release.id,
        version: release.version,
        environment: release.environment,
        channel: release.channel,
        createdAt: release.createdAt,
      };
    }),
});
