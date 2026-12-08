import { TRPCError } from "@trpc/server";
import { and, asc, eq, inArray, sql } from "drizzle-orm";
import { z } from "zod";
import { collections, items } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { logActivity } from "../lib/audit";
import { serializeAdminItem, upsertItem } from "../lib/content";
import { assertValidSchema } from "../lib/validate";
import { actorName, getAppById } from "./helpers";

const slugSchema = z
  .string()
  .min(2)
  .max(63)
  .regex(/^[a-z0-9][a-z0-9_-]*$/, "Use letras minúsculas, números, hífen ou underline");

const itemKeySchema = z.string().min(1).max(120);

const schemaInput = z.record(z.string(), z.unknown()).nullable().optional();

export const collectionsRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db
        .select()
        .from(collections)
        .where(eq(collections.appId, input.appId))
        .orderBy(asc(collections.name));

      if (rows.length === 0) return [];

      const counts = await db
        .select({
          collectionId: items.collectionId,
          status: items.status,
          count: sql<number>`count(*)`,
        })
        .from(items)
        .where(
          inArray(
            items.collectionId,
            rows.map(row => row.id)
          )
        )
        .groupBy(items.collectionId, items.status);

      const total = new Map<number, number>();
      const published = new Map<number, number>();
      for (const row of counts) {
        const value = Number(row.count);
        total.set(row.collectionId, (total.get(row.collectionId) ?? 0) + value);
        if (row.status === "published") published.set(row.collectionId, value);
      }

      return rows.map(row => ({
        ...row,
        itemCount: total.get(row.id) ?? 0,
        publishedCount: published.get(row.id) ?? 0,
      }));
    }),

  get: protectedProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(collections).where(eq(collections.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Collection not found" });

      return rows[0];
    }),

  create: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        slug: slugSchema,
        name: z.string().min(1).max(120),
        description: z.string().max(1000).optional(),
        schema: schemaInput,
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      await getAppById(input.appId);
      assertValidSchema(input.schema ?? null);

      const existing = await db
        .select({ id: collections.id })
        .from(collections)
        .where(and(eq(collections.appId, input.appId), eq(collections.slug, input.slug)))
        .limit(1);
      if (existing.length > 0) {
        throw new TRPCError({ code: "CONFLICT", message: "Já existe uma coleção com este slug" });
      }

      const result = await db.insert(collections).values({
        appId: input.appId,
        slug: input.slug,
        name: input.name,
        description: input.description ?? null,
        schemaJson: input.schema ?? null,
      });

      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "collection.create",
        entity: "collection",
        entityId: input.slug,
      });

      return { id: Number(result[0].insertId) };
    }),

  update: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        name: z.string().min(1).max(120).optional(),
        description: z.string().max(1000).nullable().optional(),
        schema: schemaInput,
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(collections).where(eq(collections.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Collection not found" });

      if (input.schema !== undefined) assertValidSchema(input.schema ?? null);

      await db
        .update(collections)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(input.description !== undefined ? { description: input.description } : {}),
          ...(input.schema !== undefined ? { schemaJson: input.schema ?? null } : {}),
        })
        .where(eq(collections.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "collection.update",
        entity: "collection",
        entityId: rows[0].slug,
      });

      return { ok: true };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive(), confirm: z.string() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(collections).where(eq(collections.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Collection not found" });
      if (input.confirm !== rows[0].slug) {
        throw new TRPCError({ code: "BAD_REQUEST", message: "Confirmação inválida" });
      }

      await db.delete(items).where(eq(items.collectionId, input.id));
      await db.delete(collections).where(eq(collections.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "collection.delete",
        entity: "collection",
        entityId: rows[0].slug,
      });

      return { ok: true };
    }),

  items: protectedProcedure
    .input(
      z.object({
        collectionId: z.number().int().positive(),
        status: z.enum(["draft", "published", "all"]).default("all"),
        q: z.string().max(120).optional(),
      })
    )
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const conditions = [eq(items.collectionId, input.collectionId)];
      if (input.status !== "all") conditions.push(eq(items.status, input.status));

      const rows = await db
        .select()
        .from(items)
        .where(and(...conditions))
        .orderBy(asc(items.itemKey))
        .limit(500);

      const search = input.q?.trim().toLowerCase();
      const filtered = search
        ? rows.filter(
            row =>
              row.itemKey.toLowerCase().includes(search) ||
              JSON.stringify(row.dataJson ?? {}).toLowerCase().includes(search)
          )
        : rows;

      return filtered.map(serializeAdminItem);
    }),

  item: protectedProcedure
    .input(z.object({ collectionId: z.number().int().positive(), itemKey: z.string() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db
        .select()
        .from(items)
        .where(and(eq(items.collectionId, input.collectionId), eq(items.itemKey, input.itemKey)))
        .limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Item not found" });

      return { ...rows[0], data: rows[0].dataJson ?? {} };
    }),

  upsertItem: adminProcedure
    .input(
      z.object({
        collectionId: z.number().int().positive(),
        itemKey: itemKeySchema,
        data: z.record(z.string(), z.unknown()),
        status: z.enum(["draft", "published"]).default("draft"),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const collectionRows = await db
        .select()
        .from(collections)
        .where(eq(collections.id, input.collectionId))
        .limit(1);
      if (collectionRows.length === 0) {
        throw new TRPCError({ code: "NOT_FOUND", message: "Collection not found" });
      }
      const collection = collectionRows[0];

      let result;
      try {
        result = await upsertItem({
          collectionId: collection.id,
          itemKey: input.itemKey,
          data: input.data,
          status: input.status,
          schema: collection.schemaJson,
        });
      } catch (error) {
        throw new TRPCError({
          code: "BAD_REQUEST",
          message: (error as Error).message,
          cause: error,
        });
      }

      await logActivity({
        appId: collection.appId,
        actor: actorName(ctx),
        action: result.created ? "item.create" : "item.update",
        entity: "item",
        entityId: `${collection.slug}/${input.itemKey}`,
        meta: { status: input.status },
      });

      return { created: result.created, item: serializeAdminItem(result.item) };
    }),

  setStatus: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        status: z.enum(["draft", "published"]),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(items).where(eq(items.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Item not found" });

      const collectionRows = await db
        .select()
        .from(collections)
        .where(eq(collections.id, rows[0].collectionId))
        .limit(1);

      await db.update(items).set({ status: input.status }).where(eq(items.id, input.id));

      await logActivity({
        appId: collectionRows[0]?.appId,
        actor: actorName(ctx),
        action: input.status === "published" ? "item.publish" : "item.unpublish",
        entity: "item",
        entityId: `${collectionRows[0]?.slug ?? ""}/${rows[0].itemKey}`,
      });

      return { ok: true };
    }),

  removeItem: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(items).where(eq(items.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Item not found" });

      const collectionRows = await db
        .select()
        .from(collections)
        .where(eq(collections.id, rows[0].collectionId))
        .limit(1);

      await db.delete(items).where(eq(items.id, input.id));

      await logActivity({
        appId: collectionRows[0]?.appId,
        actor: actorName(ctx),
        action: "item.delete",
        entity: "item",
        entityId: `${collectionRows[0]?.slug ?? ""}/${rows[0].itemKey}`,
      });

      return { ok: true };
    }),
});
