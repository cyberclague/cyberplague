import { TRPCError } from "@trpc/server";
import { and, asc, eq, ne } from "drizzle-orm";
import { z } from "zod";
import { audienceGroups, audienceMembers } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { listAudienceGroups, normalizeChannel, normalizeMemberKey } from "../lib/audiences";
import { logActivity } from "../lib/audit";
import { normalizeTags } from "../lib/security";
import { actorName, getAppById } from "./helpers";

const slugSchema = z
  .string()
  .min(2)
  .max(63)
  .regex(/^[a-z0-9][a-z0-9-]*$/, "Use letras minúsculas, números e hífens");

export const audiencesRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => listAudienceGroups(input.appId)),

  create: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        slug: slugSchema,
        name: z.string().min(1).max(120),
        description: z.string().max(500).optional(),
        channel: z.string().max(32).default("stable"),
        priority: z.number().int().min(0).max(1000).default(0),
        isDefault: z.boolean().default(false),
        tags: z.array(z.string().max(40)).max(20).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      await getAppById(input.appId);

      const existing = await db
        .select({ id: audienceGroups.id })
        .from(audienceGroups)
        .where(and(eq(audienceGroups.appId, input.appId), eq(audienceGroups.slug, input.slug)))
        .limit(1);
      if (existing.length > 0) {
        throw new TRPCError({ code: "CONFLICT", message: "Já existe um grupo com este slug" });
      }

      if (input.isDefault) {
        await db
          .update(audienceGroups)
          .set({ isDefault: false })
          .where(eq(audienceGroups.appId, input.appId));
      }

      const result = await db.insert(audienceGroups).values({
        appId: input.appId,
        slug: input.slug,
        name: input.name,
        description: input.description ?? null,
        channel: normalizeChannel(input.channel),
        priority: input.priority,
        isDefault: input.isDefault,
        tagsJson: normalizeTags(input.tags ?? []),
      });

      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "group.create",
        entity: "group",
        entityId: input.slug,
        meta: { name: input.name, channel: normalizeChannel(input.channel) },
      });

      return { id: Number(result[0].insertId), slug: input.slug };
    }),

  update: adminProcedure
    .input(
      z.object({
        id: z.number().int().positive(),
        name: z.string().min(1).max(120).optional(),
        description: z.string().max(500).nullable().optional(),
        channel: z.string().max(32).optional(),
        priority: z.number().int().min(0).max(1000).optional(),
        isDefault: z.boolean().optional(),
        tags: z.array(z.string().max(40)).max(20).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(audienceGroups).where(eq(audienceGroups.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Grupo não encontrado" });

      if (input.isDefault) {
        await db
          .update(audienceGroups)
          .set({ isDefault: false })
          .where(and(eq(audienceGroups.appId, rows[0].appId), ne(audienceGroups.id, input.id)));
      }

      await db
        .update(audienceGroups)
        .set({
          ...(input.name !== undefined ? { name: input.name } : {}),
          ...(input.description !== undefined ? { description: input.description } : {}),
          ...(input.channel !== undefined ? { channel: normalizeChannel(input.channel) } : {}),
          ...(input.priority !== undefined ? { priority: input.priority } : {}),
          ...(input.isDefault !== undefined ? { isDefault: input.isDefault } : {}),
          ...(input.tags !== undefined ? { tagsJson: normalizeTags(input.tags) } : {}),
        })
        .where(eq(audienceGroups.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "group.update",
        entity: "group",
        entityId: rows[0].slug,
        meta: { channel: input.channel ?? rows[0].channel },
      });

      return { ok: true };
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(audienceGroups).where(eq(audienceGroups.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Grupo não encontrado" });

      await db.delete(audienceMembers).where(eq(audienceMembers.groupId, input.id));
      await db.delete(audienceGroups).where(eq(audienceGroups.id, input.id));

      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "group.delete",
        entity: "group",
        entityId: rows[0].slug,
      });

      return { ok: true };
    }),

  members: protectedProcedure
    .input(z.object({ groupId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      return db
        .select()
        .from(audienceMembers)
        .where(eq(audienceMembers.groupId, input.groupId))
        .orderBy(asc(audienceMembers.memberKey))
        .limit(500);
    }),

  addMember: adminProcedure
    .input(
      z.object({
        groupId: z.number().int().positive(),
        memberKey: z.string().min(1).max(120),
        label: z.string().max(120).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const groups = await db
        .select()
        .from(audienceGroups)
        .where(eq(audienceGroups.id, input.groupId))
        .limit(1);
      if (groups.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Grupo não encontrado" });

      const memberKey = normalizeMemberKey(input.memberKey);
      if (!memberKey) throw new TRPCError({ code: "BAD_REQUEST", message: "memberKey é obrigatório" });

      await db
        .insert(audienceMembers)
        .values({ groupId: input.groupId, memberKey, label: input.label?.trim() || null })
        .onDuplicateKeyUpdate({ set: { label: input.label?.trim() || null } });

      await logActivity({
        appId: groups[0].appId,
        actor: actorName(ctx),
        action: "group.member.add",
        entity: "group",
        entityId: `${groups[0].slug}:${memberKey}`,
      });

      return { ok: true, memberKey };
    }),

  removeMember: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db
        .select()
        .from(audienceMembers)
        .where(eq(audienceMembers.id, input.id))
        .limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Membro não encontrado" });

      const groups = await db
        .select()
        .from(audienceGroups)
        .where(eq(audienceGroups.id, rows[0].groupId))
        .limit(1);

      await db.delete(audienceMembers).where(eq(audienceMembers.id, input.id));

      await logActivity({
        appId: groups[0]?.appId ?? null,
        actor: actorName(ctx),
        action: "group.member.remove",
        entity: "group",
        entityId: `${groups[0]?.slug ?? rows[0].groupId}:${rows[0].memberKey}`,
      });

      return { ok: true };
    }),
});
