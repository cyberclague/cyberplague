import { TRPCError } from "@trpc/server";
import { and, desc, eq } from "drizzle-orm";
import { z } from "zod";
import { configVersions, configs } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { logActivity } from "../lib/audit";
import { actorName, getAppById } from "./helpers";

const environmentSchema = z.enum(["development", "staging", "production"]);
const configKeySchema = z
  .string()
  .min(1)
  .max(80)
  .regex(/^[a-z0-9][a-z0-9._-]*$/, "Use letras minúsculas, números, ponto, hífen ou underline");

export const configsRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive(), environment: environmentSchema }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db
        .select()
        .from(configs)
        .where(and(eq(configs.appId, input.appId), eq(configs.environment, input.environment)))
        .orderBy(configs.key);

      return rows.map(row => ({
        ...row,
        hasDraft: JSON.stringify(row.draftJson ?? null) !== JSON.stringify(row.valueJson ?? null),
        isPublished: row.valueJson !== null,
      }));
    }),

  get: protectedProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(configs).where(eq(configs.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Config not found" });

      const versions = await db
        .select({
          id: configVersions.id,
          version: configVersions.version,
          note: configVersions.note,
          createdBy: configVersions.createdBy,
          createdAt: configVersions.createdAt,
        })
        .from(configVersions)
        .where(eq(configVersions.configId, input.id))
        .orderBy(desc(configVersions.version))
        .limit(30);

      return { ...rows[0], versions };
    }),

  upsertDraft: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        environment: environmentSchema,
        key: configKeySchema,
        value: z.unknown(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      if (input.value === undefined) throw new TRPCError({ code: "BAD_REQUEST", message: "JSON inválido" });

      await getAppById(input.appId);

      const existing = await db
        .select()
        .from(configs)
        .where(
          and(
            eq(configs.appId, input.appId),
            eq(configs.environment, input.environment),
            eq(configs.key, input.key)
          )
        )
        .limit(1);

      let id: number;
      if (existing.length > 0) {
        id = existing[0].id;
        await db
          .update(configs)
          .set({ draftJson: input.value, updatedBy: actorName(ctx) })
          .where(eq(configs.id, id));
      } else {
        const result = await db.insert(configs).values({
          appId: input.appId,
          environment: input.environment,
          key: input.key,
          draftJson: input.value,
          valueJson: null,
          version: 0,
          updatedBy: actorName(ctx),
        });
        id = Number(result[0].insertId);
      }

      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "config.draft",
        entity: "config",
        entityId: `${input.environment}/${input.key}`,
      });

      return { id };
    }),

  publish: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        note: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(configs).where(eq(configs.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Config not found" });
      const config = rows[0];

      if (config.draftJson === null || config.draftJson === undefined) {
        throw new TRPCError({ code: "BAD_REQUEST", message: "Não há draft para publicar" });
      }

      const nextVersion = config.version + 1;
      await db.insert(configVersions).values({
        configId: config.id,
        version: nextVersion,
        valueJson: config.draftJson,
        note: input.note ?? null,
        createdBy: actorName(ctx),
      });

      await db
        .update(configs)
        .set({ valueJson: config.draftJson, version: nextVersion, updatedBy: actorName(ctx) })
        .where(eq(configs.id, config.id));

      await logActivity({
        appId: config.appId,
        actor: actorName(ctx),
        action: "config.publish",
        entity: "config",
        entityId: `${config.environment}/${config.key}`,
        meta: { version: nextVersion },
      });

      return { version: nextVersion };
    }),

  versions: protectedProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      return db
        .select()
        .from(configVersions)
        .where(eq(configVersions.configId, input.id))
        .orderBy(desc(configVersions.version))
        .limit(50);
    }),

  restoreDraft: adminProcedure
    .input(z.object({ versionId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const versionRows = await db
        .select()
        .from(configVersions)
        .where(eq(configVersions.id, input.versionId))
        .limit(1);
      if (versionRows.length === 0) {
        throw new TRPCError({ code: "NOT_FOUND", message: "Version not found" });
      }

      const configRows = await db
        .select()
        .from(configs)
        .where(eq(configs.id, versionRows[0].configId))
        .limit(1);
      if (configRows.length === 0) {
        throw new TRPCError({ code: "NOT_FOUND", message: "Config not found" });
      }

      await db
        .update(configs)
        .set({ draftJson: versionRows[0].valueJson, updatedBy: actorName(ctx) })
        .where(eq(configs.id, configRows[0].id));

      await logActivity({
        appId: configRows[0].appId,
        actor: actorName(ctx),
        action: "config.restore",
        entity: "config",
        entityId: `${configRows[0].environment}/${configRows[0].key}`,
        meta: { version: versionRows[0].version },
      });

      return { configId: configRows[0].id, value: versionRows[0].valueJson };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      const rows = await db.select().from(configs).where(eq(configs.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Config not found" });

      await db.delete(configVersions).where(eq(configVersions.configId, input.id));
      await db.delete(configs).where(eq(configs.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "config.delete",
        entity: "config",
        entityId: `${rows[0].environment}/${rows[0].key}`,
      });

      return { ok: true };
    }),
});
