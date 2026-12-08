import { TRPCError } from "@trpc/server";
import { and, asc, eq } from "drizzle-orm";
import { z } from "zod";
import { assets } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { updateAsset, uploadAsset } from "../lib/assets";
import { logActivity } from "../lib/audit";
import { serializeAsset } from "../lib/content";
import {
  createAssetLink,
  listAssetLinks,
  revokeAssetLink,
  validateLinkParams,
} from "../lib/links";
import { actorName, getAppById } from "./helpers";

export const assetsRouter = router({
  list: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        kind: z.string().optional(),
        q: z.string().max(120).optional(),
      })
    )
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const conditions = [eq(assets.appId, input.appId)];
      if (input.kind && input.kind !== "all") conditions.push(eq(assets.kind, input.kind));

      const rows = await db
        .select()
        .from(assets)
        .where(and(...conditions))
        .orderBy(asc(assets.key));

      const search = input.q?.trim().toLowerCase();
      const filtered = search
        ? rows.filter(
            row =>
              row.key.toLowerCase().includes(search) ||
              row.name.toLowerCase().includes(search) ||
              (row.path ?? "").toLowerCase().includes(search) ||
              (row.tagsJson ?? []).some(tag => tag.toLowerCase().includes(search))
          )
        : rows;

      return filtered.map(serializeAsset);
    }),

  upload: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        filename: z.string().min(1).max(255),
        mime: z.string().max(128).optional(),
        base64: z.string().min(1),
        key: z.string().max(120).optional(),
        folder: z.string().max(120).optional(),
        targetFilename: z.string().max(255).optional(),
        path: z.string().max(512).optional(),
        metadata: z.record(z.string(), z.unknown()).nullable().optional(),
        tags: z.array(z.string().max(40)).max(30).optional(),
        requiredTags: z.array(z.string().max(40)).max(20).optional(),
        protected: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);

      try {
        const result = await uploadAsset({
          app,
          filename: input.filename,
          base64: input.base64,
          mime: input.mime ?? null,
          key: input.key ?? null,
          folder: input.folder ?? null,
          targetFilename: input.targetFilename ?? null,
          path: input.path ?? null,
          metadata: input.metadata ?? null,
          tags: input.tags ?? null,
          requiredTags: input.requiredTags ?? null,
          protectedPayload: input.protected ?? null,
          actor: actorName(ctx),
        });

        return { created: result.created, asset: serializeAsset(result.asset) };
      } catch (error) {
        throw new TRPCError({ code: "BAD_REQUEST", message: (error as Error).message, cause: error });
      }
    }),

  update: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        name: z.string().min(1).max(255).optional(),
        folder: z.string().max(120).optional(),
        filename: z.string().min(1).max(255).optional(),
        path: z.string().max(512).optional(),
        metadata: z.record(z.string(), z.unknown()).nullable().optional(),
        tags: z.array(z.string().max(40)).max(30).optional(),
        requiredTags: z.array(z.string().max(40)).max(20).optional(),
        protected: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const updated = await updateAsset({
        id: input.id,
        name: input.name,
        folder: input.folder,
        filename: input.filename,
        path: input.path,
        metadata: input.metadata,
        tags: input.tags,
        requiredTags: input.requiredTags,
        protectedPayload: input.protected,
        actor: actorName(ctx),
      });
      return serializeAsset(updated);
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(assets).where(eq(assets.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Asset not found" });

      await db.delete(assets).where(eq(assets.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "asset.delete",
        entity: "asset",
        entityId: rows[0].key,
        meta: { size: rows[0].size, storageKey: rows[0].storageKey },
      });

      return { ok: true };
    }),

  createLink: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        expiresMinutes: z.number().int().min(1).max(43200).default(60),
        maxDownloads: z.number().int().min(1).max(1_000_000).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(assets).where(eq(assets.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Asset não encontrado" });
      const app = await getAppById(rows[0].appId);
      const expiresMinutes = await validateLinkParams(input.expiresMinutes);
      const result = await createAssetLink({
        app,
        asset: rows[0],
        expiresMinutes,
        maxDownloads: input.maxDownloads ?? null,
        actor: actorName(ctx),
      });
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "asset.link",
        entity: "asset",
        entityId: rows[0].key,
        meta: { expiresAt: result.expiresAt, maxDownloads: result.maxDownloads },
      });
      return result;
    }),

  links: protectedProcedure
    .input(z.object({ assetId: z.number().int().positive() }))
    .query(async ({ input }) => listAssetLinks(input.assetId)),

  revokeLink: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ input }) => {
      await revokeAssetLink(input.id);
      return { ok: true };
    }),
});
