import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import { badRequest } from "../lib/http-error";
import {
  archiveHotfixBundle,
  hotfixEtag,
  listHotfixBundles,
  listHotfixEvents,
  listRuntimeMaps,
  normalizeHotfixPayload,
  publishHotfixBundle,
  removeHotfixBundle,
  removeRuntimeMap,
  resolveHotfixValues,
  selectHotfixBundle,
  toggleRuntimeMap,
  upsertHotfixBundle,
  upsertRuntimeMap,
} from "../lib/hotfix";
import { normalizeEngineHooks } from "../lib/engine-hooks";
import { actorName, getAppById } from "./helpers";

const appInput = z.object({ appId: z.number().int().positive() });

const bundleInput = appInput.extend({
  id: z.number().int().positive().optional(),
  channel: z.string().min(1).max(40).optional(),
  platform: z.string().min(1).max(20).optional(),
  version: z.number().int().min(1).max(1_000_000).optional(),
  minAppVersion: z.string().max(40).nullable().optional(),
  maxAppVersion: z.string().max(40).nullable().optional(),
  payload: z.unknown(),
  programKey: z.string().max(80).nullable().optional(),
  notes: z.string().max(255).nullable().optional(),
});

const mapInput = appInput.extend({
  id: z.number().int().positive().optional(),
  map: z.unknown(),
  active: z.boolean().optional(),
});

export const hotfixRouter = router({
  get: protectedProcedure
    .input(
      appInput.extend({
        bundleId: z.number().int().positive().optional(),
        limit: z.number().int().min(1).max(200).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const [bundles, events, maps] = await Promise.all([
        listHotfixBundles(input.appId),
        listHotfixEvents(input.appId, input.bundleId ?? null, input.limit ?? 50),
        listRuntimeMaps(input.appId),
      ]);
      return {
        bundles,
        events,
        maps,
        summary: {
          total: bundles.length,
          published: bundles.filter(bundle => bundle.status === "published").length,
          drafts: bundles.filter(bundle => bundle.status === "draft").length,
          maps: maps.filter(map => map.active).length,
          applied: events.filter(event => event.status === "applied").length,
          failed: events.filter(event => event.status !== "applied").length,
        },
      };
    }),

  preview: protectedProcedure
    .input(
      appInput.extend({
        bundleId: z.number().int().positive().optional(),
        platform: z.string().max(20).optional(),
        channel: z.string().max(40).optional(),
        appVersion: z.string().max(40).optional(),
      })
    )
    .mutation(async ({ input }) => {
      await getAppById(input.appId);
      const bundle = await selectHotfixBundle(input.appId, {
        platform: input.platform,
        channel: input.channel,
        appVersion: input.appVersion,
        bundleId: input.bundleId,
      });
      const resolved = await resolveHotfixValues(input.appId, bundle, {
        appVersion: input.appVersion,
        platform: bundle.platform,
        channel: bundle.channel,
      });
      return {
        bundle: {
          id: bundle.id,
          version: bundle.version,
          channel: bundle.channel,
          platform: bundle.platform,
          status: bundle.status,
          sha256: bundle.sha256,
          minAppVersion: bundle.minAppVersion,
          maxAppVersion: bundle.maxAppVersion,
          publishedAt: bundle.publishedAt,
        },
        values: resolved.values,
        program: resolved.program ?? null,
        etag: hotfixEtag({
          bundle,
          appVersion: input.appVersion,
          programDigest: resolved.program?.digest,
        }),
      };
    }),

  upsertBundle: adminProcedure.input(bundleInput).mutation(async ({ ctx, input }) => {
    const app = await getAppById(input.appId);
    if ((input.channel ?? "stable").startsWith("engine-")) {
      if (input.programKey) {
        throw badRequest("Engine hook bundles cannot use a server-side VM program");
      }
      const payload = normalizeHotfixPayload(input.payload);
      normalizeEngineHooks(payload.values);
    }
    const bundle = await upsertHotfixBundle({
      appId: app.id,
      id: input.id,
      channel: input.channel,
      platform: input.platform,
      version: input.version,
      minAppVersion: input.minAppVersion,
      maxAppVersion: input.maxAppVersion,
      payload: input.payload,
      programKey: input.programKey,
      notes: input.notes,
      createdBy: actorName(ctx),
    });
    await logActivity({
      appId: app.id,
      actor: actorName(ctx),
      action: input.id ? "hotfix.bundle.update" : "hotfix.bundle.create",
      entity: "hotfixBundle",
      entityId: String(bundle.id),
      meta: { version: bundle.version, channel: bundle.channel, platform: bundle.platform },
    });
    return bundle;
  }),

  publishBundle: adminProcedure
    .input(appInput.extend({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await publishHotfixBundle(app.id, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "hotfix.bundle.publish",
        entity: "hotfixBundle",
        entityId: String(input.id),
        meta: { version: result.version },
      });
      return result;
    }),

  archiveBundle: adminProcedure
    .input(appInput.extend({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await archiveHotfixBundle(app.id, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "hotfix.bundle.archive",
        entity: "hotfixBundle",
        entityId: String(input.id),
      });
      return result;
    }),

  removeBundle: adminProcedure
    .input(appInput.extend({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await removeHotfixBundle(app.id, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "hotfix.bundle.delete",
        entity: "hotfixBundle",
        entityId: String(input.id),
      });
      return result;
    }),

  validatePayload: protectedProcedure
    .input(
      z.object({
        payload: z.unknown(),
        profile: z.enum(["hotfix", "engine-hooks"]).optional(),
      })
    )
    .mutation(({ input }) => {
      const payload = normalizeHotfixPayload(input.payload);
      if (input.profile === "engine-hooks") {
        const hooks = normalizeEngineHooks(payload.values);
        return {
          ok: true,
          profile: "engine-hooks",
          version: payload.version,
          keys: Object.keys(hooks),
          values: hooks,
        };
      }
      return {
        ok: true,
        profile: "hotfix",
        version: payload.version,
        keys: Object.keys(payload.values),
        values: payload.values,
      };
    }),

  upsertMap: adminProcedure.input(mapInput).mutation(async ({ ctx, input }) => {
    const app = await getAppById(input.appId);
    const map = await upsertRuntimeMap({
      appId: app.id,
      id: input.id,
      map: input.map,
      active: input.active,
      createdBy: actorName(ctx),
    });
    await logActivity({
      appId: app.id,
      actor: actorName(ctx),
      action: input.id ? "hotfix.map.update" : "hotfix.map.create",
      entity: "runtimeMap",
      entityId: String(map.id),
      meta: { key: map.key, platform: map.platform, appVersion: map.appVersion },
    });
    return map;
  }),

  toggleMap: adminProcedure
    .input(appInput.extend({ id: z.number().int().positive(), active: z.boolean() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await toggleRuntimeMap(app.id, input.id, input.active);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "hotfix.map.toggle",
        entity: "runtimeMap",
        entityId: String(input.id),
        meta: { active: input.active },
      });
      return result;
    }),

  removeMap: adminProcedure
    .input(appInput.extend({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const result = await removeRuntimeMap(app.id, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "hotfix.map.delete",
        entity: "runtimeMap",
        entityId: String(input.id),
      });
      return result;
    }),
});
