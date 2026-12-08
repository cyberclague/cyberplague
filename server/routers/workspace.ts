import { TRPCError } from "@trpc/server";
import { desc, eq, sql } from "drizzle-orm";
import { z } from "zod";
import { users, workspace } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { logActivity } from "../lib/audit";
import { invalidateJumpLinkCache, normalizeJumpLinkUrl } from "../lib/jump-link";
import { getPlatformState, setKillSwitch } from "../lib/platform";
import { actorName } from "./helpers";

async function ensureWorkspace() {
  const db = await getDb();
  if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

  const rows = await db.select().from(workspace).where(eq(workspace.id, 1)).limit(1);
  if (rows.length > 0) return rows[0];

  await db.insert(workspace).values({ id: 1, name: "CyberPlague" });
  const created = await db.select().from(workspace).where(eq(workspace.id, 1)).limit(1);
  return created[0];
}

export const workspaceRouter = router({
  get: protectedProcedure.query(async () => {
    return ensureWorkspace();
  }),

  update: adminProcedure
    .input(
      z.object({
        name: z.string().min(1).max(120),
        logoUrl: z.string().max(512).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      await ensureWorkspace();
      await db
        .update(workspace)
        .set({ name: input.name, ...(input.logoUrl !== undefined ? { logoUrl: input.logoUrl } : {}) })
        .where(eq(workspace.id, 1));

      await logActivity({
        appId: null,
        actor: actorName(ctx),
        action: "workspace.update",
        entity: "workspace",
        entityId: 1,
      });

      return { ok: true };
    }),

  updateJumpLink: adminProcedure
    .input(
      z.object({
        apiBaseUrl: z.string().max(512).nullable(),
        ttlSeconds: z.number().int().min(5).max(300).default(30),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      await ensureWorkspace();
      const normalized = input.apiBaseUrl?.trim() ? normalizeJumpLinkUrl(input.apiBaseUrl) : null;

      await db
        .update(workspace)
        .set({
          apiBaseUrl: normalized?.url ?? null,
          jumpLinkTtlSeconds: input.ttlSeconds,
          jumpLinkVersion: sql`${workspace.jumpLinkVersion} + 1`,
          jumpLinkUpdatedAt: new Date(),
          jumpLinkUpdatedBy: actorName(ctx),
        })
        .where(eq(workspace.id, 1));

      invalidateJumpLinkCache();
      await logActivity({
        appId: null,
        actor: actorName(ctx),
        action: "workspace.jump_link.update",
        entity: "workspace",
        entityId: 1,
        meta: { apiBaseUrl: normalized?.url ?? null, ttlSeconds: input.ttlSeconds },
      });

      return { ok: true, apiBaseUrl: normalized?.url ?? null, ttlSeconds: input.ttlSeconds };
    }),

  setKillSwitch: adminProcedure
    .input(
      z.object({
        enabled: z.boolean(),
        message: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await ensureWorkspace();
      const current = await getPlatformState();
      await setKillSwitch(
        input.enabled,
        input.message?.trim() || current.message || "Manutenção Emergencial",
        actorName(ctx)
      );

      await logActivity({
        appId: null,
        actor: actorName(ctx),
        action: input.enabled ? "platform.kill_switch.on" : "platform.kill_switch.off",
        entity: "workspace",
        entityId: 1,
        meta: { message: input.message ?? current.message },
      });

      return getPlatformState();
    }),

  members: protectedProcedure.query(async () => {
    const db = await getDb();
    if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

    return db
      .select({
        id: users.id,
        name: users.name,
        email: users.email,
        role: users.role,
        lastSignedIn: users.lastSignedIn,
        createdAt: users.createdAt,
      })
      .from(users)
      .orderBy(desc(users.lastSignedIn));
  }),

  setRole: adminProcedure
    .input(z.object({ userId: z.number().int().positive(), role: z.enum(["user", "admin"]) }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

      if (input.userId === ctx.user?.id && input.role === "user") {
        throw new TRPCError({ code: "BAD_REQUEST", message: "Você não pode remover seu próprio acesso" });
      }

      if (input.role === "user") {
        const [admins] = await db
          .select({ count: sql<number>`count(*)` })
          .from(users)
          .where(eq(users.role, "admin"));
        if (Number(admins?.count ?? 0) <= 1) {
          throw new TRPCError({ code: "BAD_REQUEST", message: "O workspace precisa de ao menos um admin" });
        }
      }

      const target = await db.select().from(users).where(eq(users.id, input.userId)).limit(1);
      if (target.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "User not found" });

      await db.update(users).set({ role: input.role }).where(eq(users.id, input.userId));

      await logActivity({
        appId: null,
        actor: actorName(ctx),
        action: "member.role",
        entity: "user",
        entityId: input.userId,
        meta: { role: input.role, email: target[0].email },
      });

      return { ok: true };
    }),
});
