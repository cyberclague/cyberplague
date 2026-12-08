import { TRPCError } from "@trpc/server";
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import { assetEndpoints } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { listAssetEndpoints, testAssetEndpoint, validateAssetEndpointUrl } from "../lib/endpoints";
import { logActivity } from "../lib/audit";
import { actorName, getAppById } from "./helpers";

export const endpointsRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => listAssetEndpoints(input.appId, true)),

  create: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        name: z.string().min(1).max(80),
        baseUrl: z.string().min(1).max(512),
        priority: z.number().int().min(0).max(1000).default(100),
        enabled: z.boolean().default(true),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      await getAppById(input.appId);
      const baseUrl = validateAssetEndpointUrl(input.baseUrl);

      const existing = await db
        .select({ id: assetEndpoints.id })
        .from(assetEndpoints)
        .where(and(eq(assetEndpoints.appId, input.appId), eq(assetEndpoints.name, input.name)))
        .limit(1);
      if (existing.length > 0) {
        throw new TRPCError({ code: "CONFLICT", message: "Já existe um endpoint com este nome" });
      }

      const result = await db.insert(assetEndpoints).values({
        appId: input.appId,
        name: input.name,
        baseUrl,
        priority: input.priority,
        enabled: input.enabled,
      });

      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "endpoint.create",
        entity: "endpoint",
        entityId: input.name,
        meta: { baseUrl, priority: input.priority },
      });

      return { id: Number(result[0].insertId) };
    }),

  update: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        name: z.string().min(1).max(80).optional(),
        baseUrl: z.string().min(1).max(512).optional(),
        priority: z.number().int().min(0).max(1000).optional(),
        enabled: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(assetEndpoints).where(eq(assetEndpoints.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Endpoint não encontrado" });

      const baseUrl = input.baseUrl !== undefined ? validateAssetEndpointUrl(input.baseUrl) : undefined;

      await db
        .update(assetEndpoints)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(baseUrl !== undefined ? { baseUrl } : {}),
          ...(input.priority !== undefined ? { priority: input.priority } : {}),
          ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
        })
        .where(eq(assetEndpoints.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "endpoint.update",
        entity: "endpoint",
        entityId: rows[0].name,
        meta: { enabled: input.enabled ?? rows[0].enabled, baseUrl: baseUrl ?? rows[0].baseUrl },
      });

      return { ok: true };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(assetEndpoints).where(eq(assetEndpoints.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Endpoint não encontrado" });
      await db.delete(assetEndpoints).where(eq(assetEndpoints.id, input.id));
      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "endpoint.delete",
        entity: "endpoint",
        entityId: rows[0].name,
      });
      return { ok: true };
    }),

  test: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(assetEndpoints).where(eq(assetEndpoints.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Endpoint não encontrado" });
      return testAssetEndpoint(rows[0]);
    }),
});
