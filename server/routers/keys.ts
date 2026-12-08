import { TRPCError } from "@trpc/server";
import { and, desc, eq, isNull } from "drizzle-orm";
import { z } from "zod";
import { apiKeys } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { API_SCOPES, generateApiKey, type ApiScope } from "../lib/api-keys";
import { logActivity } from "../lib/audit";
import { actorName, getAppById } from "./helpers";

export const keysRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db
        .select({
          id: apiKeys.id,
          name: apiKeys.name,
          prefix: apiKeys.prefix,
          scopesJson: apiKeys.scopesJson,
          lastUsedAt: apiKeys.lastUsedAt,
          revokedAt: apiKeys.revokedAt,
          createdAt: apiKeys.createdAt,
        })
        .from(apiKeys)
        .where(eq(apiKeys.appId, input.appId))
        .orderBy(desc(apiKeys.createdAt));

      return rows.map(row => ({
        ...row,
        scopes: (row.scopesJson ?? []) as ApiScope[],
        active: row.revokedAt === null,
      }));
    }),

  create: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        name: z.string().min(1).max(120),
        scopes: z.array(z.enum(["read", "write", "preview"])).min(1).max(3),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      await getAppById(input.appId);
      const scopes = Array.from(new Set(input.scopes)) as ApiScope[];
      if (scopes.some(scope => !API_SCOPES.includes(scope))) {
        throw new TRPCError({ code: "BAD_REQUEST", message: "Escopo inválido" });
      }

      const generated = generateApiKey("live");
      const result = await db.insert(apiKeys).values({
        appId: input.appId,
        name: input.name,
        prefix: generated.prefix,
        hash: generated.hash,
        scopesJson: scopes,
      });

      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "key.create",
        entity: "apiKey",
        entityId: input.name,
        meta: { scopes },
      });

      return {
        id: Number(result[0].insertId),
        token: generated.token,
        prefix: generated.prefix,
        scopes,
      };
    }),

  revoke: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(apiKeys).where(eq(apiKeys.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Key not found" });

      await db.update(apiKeys).set({ revokedAt: new Date() }).where(eq(apiKeys.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "key.revoke",
        entity: "apiKey",
        entityId: rows[0].name,
      });

      return { ok: true };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(apiKeys).where(eq(apiKeys.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Key not found" });

      await db.delete(apiKeys).where(eq(apiKeys.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "key.delete",
        entity: "apiKey",
        entityId: rows[0].name,
      });

      return { ok: true };
    }),

  activeCount: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db
        .select({ id: apiKeys.id })
        .from(apiKeys)
        .where(and(eq(apiKeys.appId, input.appId), isNull(apiKeys.revokedAt)));

      return rows.length;
    }),
});
