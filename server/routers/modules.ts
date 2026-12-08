import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  listRuntimeModules,
  normalizeModuleKey,
  removeRuntimeModule,
  setRuntimeModuleEnabled,
  upsertRuntimeModule,
} from "../lib/polymorphic";
import { actorName, getAppById } from "./helpers";

export const modulesRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listRuntimeModules(input.appId);
    }),

  upsert: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
        name: z.string().max(160).optional(),
        description: z.string().max(255).nullable().optional(),
        sourceBase64: z.string().min(1).max(12_000_000),
        loader: z.enum(["js", "wasm", "native", "data"]).optional(),
        mime: z.string().max(120).optional(),
        obfuscation: z.enum(["standard", "aggressive"]).optional(),
        enabled: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const module = await upsertRuntimeModule({
        ...input,
        key: normalizeModuleKey(input.key),
        actor: actorName(ctx),
      });
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "module.upsert",
        entity: "runtimeModule",
        entityId: module.key,
        meta: { version: module.version, size: module.size, loader: module.loader },
      });
      return module;
    }),

  remove: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), key: z.string().min(1).max(80) }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const key = normalizeModuleKey(input.key);
      await removeRuntimeModule(input.appId, key);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "module.delete",
        entity: "runtimeModule",
        entityId: key,
      });
      return { ok: true };
    }),

  toggle: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
        enabled: z.boolean(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const module = await setRuntimeModuleEnabled(input.appId, input.key, input.enabled);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "module.toggle",
        entity: "runtimeModule",
        entityId: module.key,
        meta: { enabled: module.enabled },
      });
      return module;
    }),
});
