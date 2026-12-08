import { TRPCError } from "@trpc/server";
import { and, asc, desc, eq, isNull, or } from "drizzle-orm";
import { z } from "zod";
import { libraries, libraryVersions } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { logActivity } from "../lib/audit";
import { actorName } from "./helpers";

const slugSchema = z
  .string()
  .min(2)
  .max(63)
  .regex(/^[a-z0-9][a-z0-9-]*$/, "Use letras minúsculas, números e hífens");

const versionSchema = z.string().min(1).max(32);

export const librariesRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive().optional() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const where = input.appId
        ? or(isNull(libraries.appId), eq(libraries.appId, input.appId))
        : isNull(libraries.appId);

      const rows = await db.select().from(libraries).where(where).orderBy(asc(libraries.slug));

      return rows.map(row => ({
        ...row,
        scope: row.appId ? ("app" as const) : ("global" as const),
      }));
    }),

  get: protectedProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(libraries).where(eq(libraries.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Library not found" });

      const versions = await db
        .select()
        .from(libraryVersions)
        .where(eq(libraryVersions.libraryId, input.id))
        .orderBy(desc(libraryVersions.createdAt))
        .limit(30);

      return { ...rows[0], versions };
    }),

  create: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive().nullable().optional(),
        slug: slugSchema,
        name: z.string().min(1).max(120),
        description: z.string().max(1000).optional(),
        version: versionSchema.default("0.1.0"),
        entryUrl: z.string().max(512).optional(),
        manifest: z.record(z.string(), z.unknown()).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const appId = input.appId ?? null;
      const existing = await db
        .select({ id: libraries.id })
        .from(libraries)
        .where(
          appId
            ? and(eq(libraries.appId, appId), eq(libraries.slug, input.slug))
            : and(isNull(libraries.appId), eq(libraries.slug, input.slug))
        )
        .limit(1);

      if (existing.length > 0) {
        throw new TRPCError({ code: "CONFLICT", message: "Já existe uma biblioteca com este slug neste escopo" });
      }

      const result = await db.insert(libraries).values({
        appId,
        slug: input.slug,
        name: input.name,
        description: input.description ?? null,
        version: input.version,
        entryUrl: input.entryUrl ?? null,
        manifestJson: input.manifest ?? null,
      });

      const id = Number(result[0].insertId);

      await db.insert(libraryVersions).values({
        libraryId: id,
        version: input.version,
        entryUrl: input.entryUrl ?? null,
        manifestJson: input.manifest ?? null,
        note: "Versão inicial",
        createdBy: actorName(ctx),
      });

      await logActivity({
        appId,
        actor: actorName(ctx),
        action: "library.create",
        entity: "library",
        entityId: input.slug,
      });

      return { id };
    }),

  update: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        name: z.string().min(1).max(120).optional(),
        description: z.string().max(1000).nullable().optional(),
        version: versionSchema.optional(),
        entryUrl: z.string().max(512).nullable().optional(),
        manifest: z.record(z.string(), z.unknown()).nullable().optional(),
        note: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(libraries).where(eq(libraries.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Library not found" });

      const nextVersion = input.version ?? rows[0].version;
      const nextEntry = input.entryUrl !== undefined ? input.entryUrl : rows[0].entryUrl;
      const nextManifest = input.manifest !== undefined ? input.manifest : rows[0].manifestJson;

      await db
        .update(libraries)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(input.description !== undefined ? { description: input.description } : {}),
          version: nextVersion,
          entryUrl: nextEntry,
          manifestJson: nextManifest,
        })
        .where(eq(libraries.id, input.id));

      const changed =
        nextVersion !== rows[0].version ||
        nextEntry !== rows[0].entryUrl ||
        JSON.stringify(nextManifest) !== JSON.stringify(rows[0].manifestJson);

      if (changed) {
        await db.insert(libraryVersions).values({
          libraryId: input.id,
          version: nextVersion,
          entryUrl: nextEntry,
          manifestJson: nextManifest,
          note: input.note ?? null,
          createdBy: actorName(ctx),
        });
      }

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "library.update",
        entity: "library",
        entityId: rows[0].slug,
        meta: { version: nextVersion },
      });

      return { ok: true, version: nextVersion, changed };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(libraries).where(eq(libraries.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Library not found" });

      await db.delete(libraryVersions).where(eq(libraryVersions.libraryId, input.id));
      await db.delete(libraries).where(eq(libraries.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "library.delete",
        entity: "library",
        entityId: rows[0].slug,
      });

      return { ok: true };
    }),
});
