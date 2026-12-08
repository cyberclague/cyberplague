import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  CAPABILITY_EVENT_STATUSES,
  CAPABILITY_STATUSES,
  buildCapabilityManifest,
  capabilityStats,
  clearCapabilityEvents,
  listCapabilities,
  listCapabilityEvents,
  normalizeCapabilityKey,
  removeCapability,
  setCapabilityStatus,
  upsertCapability,
} from "../lib/capabilities";
import { actorName, getAppById } from "./helpers";

const jsonObject = z.record(z.string(), z.unknown()).nullable().optional();

export const capabilitiesRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listCapabilities(input.appId);
    }),

  stats: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return capabilityStats(input.appId);
    }),

  events: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(200).default(50),
        offset: z.number().int().min(0).default(0),
        status: z.enum(CAPABILITY_EVENT_STATUSES).optional(),
        capability: z.string().max(80).optional(),
        q: z.string().max(120).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listCapabilityEvents(input);
    }),

  upsert: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
        name: z.string().max(160).optional(),
        description: z.string().max(255).nullable().optional(),
        category: z.string().max(40).optional(),
        abiVersion: z.string().max(32).optional(),
        status: z.enum(CAPABILITY_STATUSES).optional(),
        platforms: z.array(z.string().max(20)).max(8).nullable().optional(),
        minAppVersion: z.string().max(40).nullable().optional(),
        maxAppVersion: z.string().max(40).nullable().optional(),
        paramsSchema: jsonObject,
        fallback: z.unknown().optional(),
        metadata: jsonObject,
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const capability = await upsertCapability({
        ...input,
        key: normalizeCapabilityKey(input.key),
        actor: actorName(ctx),
      });
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "capability.upsert",
        entity: "runtimeCapability",
        entityId: capability.key,
        meta: {
          version: capability.version,
          abiVersion: capability.abiVersion,
          status: capability.status,
        },
      });
      return capability;
    }),

  status: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
        status: z.enum(CAPABILITY_STATUSES),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const capability = await setCapabilityStatus(
        input.appId,
        input.key,
        input.status
      );
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "capability.status",
        entity: "runtimeCapability",
        entityId: capability.key,
        meta: { status: capability.status, version: capability.version },
      });
      return capability;
    }),

  remove: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const key = normalizeCapabilityKey(input.key);
      await removeCapability(input.appId, key);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "capability.delete",
        entity: "runtimeCapability",
        entityId: key,
      });
      return { ok: true };
    }),

  preview: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        platform: z.string().max(20).optional(),
        appVersion: z.string().max(40).optional(),
        buildId: z.string().max(80).optional(),
        abiVersion: z.string().max(32).optional(),
      })
    )
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      return buildCapabilityManifest(app, {
        platform: input.platform,
        appVersion: input.appVersion,
        buildId: input.buildId,
        abiVersion: input.abiVersion,
      });
    }),

  clearEvents: adminProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await clearCapabilityEvents(input.appId);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "capability.events.clear",
        entity: "app",
        entityId: app.slug,
      });
      return { ok: true };
    }),
});
