import { TRPCError } from "@trpc/server";
import { and, desc, eq, inArray, isNull, sql } from "drizzle-orm";
import { z } from "zod";
import {
  activity,
  apiKeys,
  apps,
  assets,
  capabilityEvents,
  collections,
  configs,
  configVersions,
  items,
  libraries,
  libraryVersions,
  releases,
  runtimeCapabilities,
} from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { logActivity } from "../lib/audit";
import { actorName, getAppBySlug } from "./helpers";

const slugSchema = z
  .string()
  .min(2)
  .max(63)
  .regex(/^[a-z0-9][a-z0-9-]*$/, "Use apenas letras minúsculas, números e hífens")
  .refine(
    value => !["api", "admin", "docs", "demo", "settings", "apps", "activity", "sdk"].includes(value),
    "Este slug é reservado"
  );

async function collectCounts(appIds: number[]) {
  if (appIds.length === 0) {
    return {
      configCount: new Map<number, number>(),
      collectionCount: new Map<number, number>(),
      assetCount: new Map<number, number>(),
      storageBytes: new Map<number, number>(),
      releaseVersion: new Map<number, number>(),
      keyCount: new Map<number, number>(),
    };
  }

  const db = await getDb();
  if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

  const [configRows, collectionRows, assetRows, releaseRows, keyRows] = await Promise.all([
    db
      .select({ appId: configs.appId, count: sql<number>`count(*)` })
      .from(configs)
      .where(inArray(configs.appId, appIds))
      .groupBy(configs.appId),
    db
      .select({ appId: collections.appId, count: sql<number>`count(*)` })
      .from(collections)
      .where(inArray(collections.appId, appIds))
      .groupBy(collections.appId),
    db
      .select({
        appId: assets.appId,
        count: sql<number>`count(*)`,
        bytes: sql<number>`coalesce(sum(${assets.size}), 0)`,
      })
      .from(assets)
      .where(inArray(assets.appId, appIds))
      .groupBy(assets.appId),
    db
      .select({ appId: releases.appId, version: sql<number>`max(${releases.version})` })
      .from(releases)
      .where(and(inArray(releases.appId, appIds), eq(releases.channel, "stable")))
      .groupBy(releases.appId),
    db
      .select({ appId: apiKeys.appId, count: sql<number>`count(*)` })
      .from(apiKeys)
      .where(and(inArray(apiKeys.appId, appIds), isNull(apiKeys.revokedAt)))
      .groupBy(apiKeys.appId),
  ]);

  return {
    configCount: new Map(configRows.map(row => [row.appId, Number(row.count)])),
    collectionCount: new Map(collectionRows.map(row => [row.appId, Number(row.count)])),
    assetCount: new Map(assetRows.map(row => [row.appId, Number(row.count)])),
    storageBytes: new Map(assetRows.map(row => [row.appId, Number(row.bytes)])),
    releaseVersion: new Map(releaseRows.map(row => [row.appId, Number(row.version)])),
    keyCount: new Map(keyRows.map(row => [row.appId, Number(row.count)])),
  };
}

export const appsRouter = router({
  list: protectedProcedure.query(async () => {
    const db = await getDb();
    if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

    const rows = await db.select().from(apps).orderBy(desc(apps.updatedAt));
    const counts = await collectCounts(rows.map(row => row.id));

    return rows.map(app => ({
      ...app,
      configs: counts.configCount.get(app.id) ?? 0,
      collections: counts.collectionCount.get(app.id) ?? 0,
      assets: counts.assetCount.get(app.id) ?? 0,
      storageBytes: counts.storageBytes.get(app.id) ?? 0,
      releaseVersion: counts.releaseVersion.get(app.id) ?? null,
      keys: counts.keyCount.get(app.id) ?? 0,
    }));
  }),

  get: protectedProcedure
    .input(z.object({ slug: z.string() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const app = await getAppBySlug(input.slug);
      const counts = await collectCounts([app.id]);
      const latestRelease = await db
        .select({
          id: releases.id,
          version: releases.version,
          environment: releases.environment,
          note: releases.note,
          createdAt: releases.createdAt,
        })
        .from(releases)
        .where(and(eq(releases.appId, app.id), eq(releases.channel, "stable")))
        .orderBy(desc(releases.version))
        .limit(1);

      const recent = await db
        .select()
        .from(activity)
        .where(eq(activity.appId, app.id))
        .orderBy(desc(activity.createdAt))
        .limit(10);

      return {
        ...app,
        configs: counts.configCount.get(app.id) ?? 0,
        collections: counts.collectionCount.get(app.id) ?? 0,
        assets: counts.assetCount.get(app.id) ?? 0,
        storageBytes: counts.storageBytes.get(app.id) ?? 0,
        keys: counts.keyCount.get(app.id) ?? 0,
        releaseVersion: counts.releaseVersion.get(app.id) ?? null,
        latestRelease: latestRelease[0] ?? null,
        recentActivity: recent,
      };
    }),

  create: adminProcedure
    .input(
      z.object({
        slug: slugSchema,
        name: z.string().min(2).max(120),
        description: z.string().max(1000).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const existing = await db.select({ id: apps.id }).from(apps).where(eq(apps.slug, input.slug)).limit(1);
      if (existing.length > 0) {
        throw new TRPCError({ code: "CONFLICT", message: "Já existe um app com este slug" });
      }

      const result = await db.insert(apps).values({
        slug: input.slug,
        name: input.name,
        description: input.description ?? null,
        publicRead: false,
      });

      await logActivity({
        appId: Number(result[0].insertId),
        actor: actorName(ctx),
        action: "app.create",
        entity: "app",
        entityId: input.slug,
        meta: { name: input.name },
      });

      return { id: Number(result[0].insertId), slug: input.slug };
    }),

  update: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        name: z.string().min(2).max(120).optional(),
        description: z.string().max(1000).nullable().optional(),
        publicRead: z.boolean().optional(),
        allowedOrigins: z.array(z.string().url()).max(20).nullable().optional(),
        status: z.enum(["active", "archived"]).optional(),
        systemStatus: z.enum(["operational", "maintenance", "degraded"]).optional(),
        statusMessage: z.string().max(255).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const { id, ...patch } = input;
      if (Object.keys(patch).length === 0) return { ok: true };

      const statusChanged = input.systemStatus !== undefined || input.statusMessage !== undefined;
      await db
        .update(apps)
        .set({ ...patch, ...(statusChanged ? { statusUpdatedAt: new Date() } : {}) })
        .where(eq(apps.id, id));

      await logActivity({
        appId: id,
        actor: actorName(ctx),
        action: "app.update",
        entity: "app",
        entityId: id,
        meta: patch as Record<string, unknown>,
      });

      return { ok: true };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive(), confirm: z.string() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(apps).where(eq(apps.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "App not found" });
      if (input.confirm !== rows[0].slug) {
        throw new TRPCError({ code: "BAD_REQUEST", message: "Confirmação inválida" });
      }

      const appId = input.id;
      const configRows = await db.select({ id: configs.id }).from(configs).where(eq(configs.appId, appId));
      const collectionRows = await db
        .select({ id: collections.id })
        .from(collections)
        .where(eq(collections.appId, appId));
      const libraryRows = await db
        .select({ id: libraries.id })
        .from(libraries)
        .where(eq(libraries.appId, appId));

      if (configRows.length > 0) {
        const ids = configRows.map(row => row.id);
        await db.delete(configVersions).where(inArray(configVersions.configId, ids));
      }
      if (collectionRows.length > 0) {
        await db.delete(items).where(inArray(items.collectionId, collectionRows.map(row => row.id)));
      }
      if (libraryRows.length > 0) {
        await db.delete(libraryVersions).where(inArray(libraryVersions.libraryId, libraryRows.map(row => row.id)));
      }

      await db.delete(configs).where(eq(configs.appId, appId));
      await db.delete(collections).where(eq(collections.appId, appId));
      await db.delete(assets).where(eq(assets.appId, appId));
      await db.delete(libraries).where(eq(libraries.appId, appId));
      await db.delete(releases).where(eq(releases.appId, appId));
      await db.delete(capabilityEvents).where(eq(capabilityEvents.appId, appId));
      await db
        .delete(runtimeCapabilities)
        .where(eq(runtimeCapabilities.appId, appId));
      await db.delete(apiKeys).where(eq(apiKeys.appId, appId));
      await db.delete(activity).where(eq(activity.appId, appId));
      await db.delete(apps).where(eq(apps.id, appId));

      await logActivity({
        appId: null,
        actor: actorName(ctx),
        action: "app.delete",
        entity: "app",
        entityId: rows[0].slug,
      });

      return { ok: true };
    }),
});
