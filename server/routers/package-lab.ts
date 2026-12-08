import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  addPackageLabEntry,
  listPackageLabEntries,
  packageLabStatus,
  publishPackageTarget,
  removePackageLabEntry,
} from "../lib/package-lab";
import { actorName, getAppById, toTrpcError } from "./helpers";

const appIdInput = z.object({ appId: z.number().int().positive() });

export const packageLabRouter = router({
  status: protectedProcedure.input(appIdInput).query(async ({ input }) => {
    await getAppById(input.appId);
    try {
      return await packageLabStatus({ id: input.appId });
    } catch (error) {
      return toTrpcError(error);
    }
  }),

  list: protectedProcedure.input(appIdInput).query(async ({ input }) => {
    await getAppById(input.appId);
    try {
      return await listPackageLabEntries(input.appId);
    } catch (error) {
      return toTrpcError(error);
    }
  }),

  add: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        packageName: z.string().min(3).max(255),
        label: z.string().min(2).max(80),
        ownershipConfirmed: z.boolean().optional(),
        ownershipNote: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const entry = await addPackageLabEntry({
          appId: app.id,
          packageName: input.packageName,
          label: input.label,
          ownershipConfirmed: input.ownershipConfirmed,
          ownershipNote: input.ownershipNote,
          actor: actorName(ctx),
        });
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "package_lab.add",
          entity: "targetPackage",
          entityId: entry.packageName,
          meta: { label: entry.label, origin: entry.origin },
        });
        return entry;
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  remove: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        id: z.number().int().positive(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const result = await removePackageLabEntry({
          appId: app.id,
          id: input.id,
        });
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "package_lab.remove",
          entity: "targetPackage",
          entityId: result.packageName,
        });
        return result;
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  publish: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        packageName: z.string().min(3).max(255),
        confirm: z.literal(true),
        note: z.string().max(240).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const result = await publishPackageTarget({
          app,
          packageName: input.packageName,
          note: input.note,
          actor: actorName(ctx),
        });
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "package_lab.publish",
          entity: "appShell",
          entityId: String(result.version),
          meta: {
            targetPackage: result.targetPackage,
            sha256: result.sha256,
            keyId: result.keyId,
          },
        });
        return result;
      } catch (error) {
        return toTrpcError(error);
      }
    }),
});
