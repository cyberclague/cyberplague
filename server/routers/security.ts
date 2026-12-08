import { TRPCError } from "@trpc/server";
import { and, desc, eq } from "drizzle-orm";
import { z } from "zod";
import { hwidBans, securityIncidents } from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import { logActivity } from "../lib/audit";
import { listIpBlocks, unblockIp as unblockIpAddress } from "../lib/ip-blocklist";
import {
  getSecurity,
  normalizeHwid,
  publicSecurity,
  updateSecurity,
} from "../lib/security";
import {
  listVersionBlocks,
  removeVersionBlock,
  upsertVersionBlock,
} from "../lib/version-guard";
import {
  listPackagePins,
  removePackagePin,
  upsertPackagePin,
} from "../lib/package-pins";
import { playIntegrityPublicConfig } from "../lib/play-integrity";
import { actorName, getAppById } from "./helpers";

export const securityRouter = router({
  get: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const security = await getSecurity(input.appId);
      return publicSecurity(security);
    }),

  update: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        heartbeatEnabled: z.boolean().optional(),
        heartbeatIntervalSec: z.number().int().min(30).max(86400).optional(),
        heartbeatGraceSec: z.number().int().min(0).max(3600).optional(),
        payloadProtection: z.boolean().optional(),
        forceUpdate: z.boolean().optional(),
        minAppVersion: z.string().max(40).nullable().optional(),
        forceUpdateMessage: z.string().max(255).optional(),
        latestAppVersion: z.string().max(40).nullable().optional(),
        updateUrl: z.string().max(1024).nullable().optional(),
        updateTitle: z.string().max(160).optional(),
        updateMessage: z.string().max(255).optional(),
        updateButtonLabel: z.string().max(64).optional(),
        updateSplashImageUrl: z.string().max(1024).nullable().optional(),
        licenseRequired: z.boolean().optional(),
        hwidEnforcement: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const { appId, ...patch } = input;
      const updated = await updateSecurity(input.appId, patch);
      await logActivity({
        appId,
        actor: actorName(ctx),
        action: "security.update",
        entity: "app",
        entityId: app.slug,
        meta: {
          heartbeatEnabled: updated.heartbeatEnabled,
          payloadProtection: updated.payloadProtection,
          forceUpdate: updated.forceUpdate,
        },
      });
      return publicSecurity(updated);
    }),

  bans: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      return db
        .select()
        .from(hwidBans)
        .where(eq(hwidBans.appId, input.appId))
        .orderBy(desc(hwidBans.createdAt))
        .limit(500);
    }),

  ban: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        hwid: z.string().min(4).max(128),
        reason: z.string().max(255).optional(),
        expiresAt: z.date().nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const app = await getAppById(input.appId);
      const hwid = normalizeHwid(input.hwid);
      if (!hwid) throw new TRPCError({ code: "BAD_REQUEST", message: "HWID inválido" });

      await db
        .insert(hwidBans)
        .values({
          appId: input.appId,
          hwid,
          reason: input.reason?.trim().slice(0, 255) || null,
          expiresAt: input.expiresAt ?? null,
          createdBy: actorName(ctx),
        })
        .onDuplicateKeyUpdate({
          set: {
            active: true,
            reason: input.reason?.trim().slice(0, 255) || null,
            expiresAt: input.expiresAt ?? null,
          },
        });

      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "hwid.ban",
        entity: "hwid",
        entityId: hwid,
        meta: { reason: input.reason ?? null },
      });
      return { ok: true, hwid };
    }),

  unban: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(hwidBans).where(eq(hwidBans.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Ban não encontrado" });
      await db.update(hwidBans).set({ active: false }).where(eq(hwidBans.id, input.id));
      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "hwid.unban",
        entity: "hwid",
        entityId: rows[0].hwid,
      });
      return { ok: true };
    }),

  removeBan: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const db = await getDb();
      if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      const rows = await db.select().from(hwidBans).where(eq(hwidBans.id, input.id)).limit(1);
      if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "Ban não encontrado" });
      await db.delete(hwidBans).where(eq(hwidBans.id, input.id));
      await logActivity({
        appId: rows[0].appId,
        actor: actorName(ctx),
        action: "hwid.remove",
        entity: "hwid",
        entityId: rows[0].hwid,
      });
      return { ok: true };
    }),

  versionBlocks: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => listVersionBlocks(input.appId)),

  upsertVersionBlock: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        version: z.string().min(1).max(64),
        platform: z.string().max(32).optional(),
        channel: z.string().max(32).optional(),
        status: z.enum(["obsolete", "blocked"]).optional(),
        active: z.boolean().optional(),
        blockEngine: z.boolean().optional(),
        title: z.string().max(160).optional(),
        message: z.string().max(255).optional(),
        buttonLabel: z.string().max(64).optional(),
        updateUrl: z.string().max(1024).nullable().optional(),
        splashImageUrl: z.string().max(1024).nullable().optional(),
        reason: z.string().max(255).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const block = await upsertVersionBlock({ ...input, createdBy: actorName(ctx) });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "version.block",
        entity: "version",
        entityId: `${input.platform ?? "android"}:${input.channel ?? "stable"}:${input.version}`,
        meta: { status: block?.status ?? input.status, reason: input.reason ?? null },
      });
      return block;
    }),

  removeVersionBlock: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      await removeVersionBlock(input.appId, input.id);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "version.unblock",
        entity: "version",
        entityId: String(input.id),
      });
      return { ok: true };
    }),

  integrityStatus: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return playIntegrityPublicConfig();
    }),

  packagePins: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listPackagePins(input.appId);
    }),

  upsertPackagePin: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        packageName: z.string().min(3).max(255),
        apkCertSha256: z.string().min(64).max(95),
        platform: z.string().max(32).optional(),
        active: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const pin = await upsertPackagePin({ ...input, createdBy: actorName(ctx) });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "package.pin",
        entity: "package",
        entityId: `${input.platform ?? "android"}:${input.packageName}`,
        meta: { apkCertSha256: pin?.apkCertSha256 ?? null },
      });
      return pin;
    }),

  removePackagePin: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      await removePackagePin(input.appId, input.id);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "package.unpin",
        entity: "package",
        entityId: String(input.id),
      });
      return { ok: true };
    }),

  /**
   * Detection-to-action audit trail. Newest first; filters are optional so the
   * panel can show a global feed or a single app.
   */
  incidents: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive().optional(),
        status: z.enum(["open", "contained", "resolved"]).optional(),
        limit: z.number().int().min(1).max(200).default(50),
      })
    )
    .query(async ({ input }) => {
      const db = await getDb();
      if (!db) {
        throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
      }
      const filters = [];
      if (input.appId) filters.push(eq(securityIncidents.appId, input.appId));
      if (input.status) filters.push(eq(securityIncidents.status, input.status));

      return db
        .select()
        .from(securityIncidents)
        .where(filters.length > 0 ? and(...filters) : undefined)
        .orderBy(desc(securityIncidents.createdAt))
        .limit(input.limit);
    }),

  ipBlocks: adminProcedure
    .input(z.object({ limit: z.number().int().min(1).max(500).default(100) }).optional())
    .query(async ({ input }) => listIpBlocks(input?.limit ?? 100)),

  unblockIp: adminProcedure
    .input(
      z.object({
        ip: z.string().trim().min(2).max(64),
        appId: z.number().int().positive().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      if (input.appId) await getAppById(input.appId);
      const result = await unblockIpAddress(input.ip);
      if (!result.ok) {
        throw new TRPCError({
          code: result.code === "persistence_failed" ? "INTERNAL_SERVER_ERROR" : "BAD_REQUEST",
          message:
            result.code === "persistence_failed"
              ? "Falha ao persistir o desbloqueio; o bloqueio foi preservado."
              : "IP inválido",
        });
      }
      await logActivity({
        appId: input.appId ?? null,
        actor: actorName(ctx),
        action: "security.unblock",
        entity: "ip",
        entityId: result.ip,
        meta: { removedFromCache: result.removed },
      });
      return result;
    }),
});
