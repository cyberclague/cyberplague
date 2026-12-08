import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  getBaselineSnapshot,
  getShadowConfig,
  listShadowSnapshots,
  removeShadowSnapshot,
  setShadowBaseline,
  snapshotMeta,
  updateShadowConfig,
  validateShadowState,
} from "../lib/shadow";
import { actorName, getAppById } from "./helpers";

const regionSchema = z.object({
  name: z.string().min(1).max(80),
  size: z.number().int().positive().max(8 * 1024 * 1024),
  sha256: z.string().length(64),
});

export const shadowRouter = router({
  get: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const [config, baseline, snapshots] = await Promise.all([
        getShadowConfig(input.appId),
        getBaselineSnapshot(input.appId),
        listShadowSnapshots(input.appId, 50),
      ]);
      return {
        config,
        baseline: baseline ? snapshotMeta(baseline) : null,
        snapshots,
      };
    }),

  update: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        enabled: z.boolean().optional(),
        autoSnapshot: z.boolean().optional(),
        captureOnOpen: z.boolean().optional(),
        intervalSec: z.number().int().min(60).max(86_400).optional(),
        maxRegions: z.number().int().min(1).max(64).optional(),
        maxBytes: z.number().int().min(1024).max(8 * 1024 * 1024).optional(),
        restoreMode: z.enum(["manual", "auto", "safe"]).optional(),
        conflictPolicy: z.enum(["prefer_baseline", "prefer_current", "manual"]).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const { appId, ...patch } = input;
      const config = await updateShadowConfig(appId, patch);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shadow.config",
        entity: "shadow",
        entityId: String(appId),
        meta: patch,
      });
      return config;
    }),

  snapshots: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listShadowSnapshots(input.appId, 100);
    }),

  setBaseline: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const snapshot = await setShadowBaseline(input.appId, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shadow.baseline",
        entity: "shadowSnapshot",
        entityId: String(input.id),
        meta: { revision: snapshot.revision },
      });
      return snapshot;
    }),

  remove: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await removeShadowSnapshot(input.appId, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shadow.delete",
        entity: "shadowSnapshot",
        entityId: String(input.id),
      });
      return { ok: true };
    }),

  validate: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        regions: z.array(regionSchema).min(1).max(64),
      })
    )
    .mutation(async ({ input }) => {
      await getAppById(input.appId);
      return validateShadowState(input.appId, input.regions);
    }),
});
