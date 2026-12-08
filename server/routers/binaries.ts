import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import { inspectApk, ApkInspectionError } from "../lib/apk-inspect";
import {
  activateBinary,
  listBinaries,
  migratePinToBinary,
  registerBinary,
  revokeBinary,
} from "../lib/binaries";
import { ApiError } from "../lib/http-error";
import { resolvePackagePin } from "../lib/package-pins";
import { actorName, getAppById } from "./helpers";

export const binariesRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listBinaries(input.appId);
    }),

  register: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        filename: z.string().max(255).optional(),
        apkBase64: z.string().min(100).max(45_000_000),
        notes: z.string().max(512).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      let inspection;
      try {
        inspection = await inspectApk(input.apkBase64);
      } catch (error) {
        if (error instanceof ApkInspectionError) {
          throw new ApiError(400, error.code, error.message);
        }
        throw error;
      }
      const binary = await registerBinary({
        appId: input.appId,
        packageName: inspection.packageName,
        apkCertSha256: inspection.apkCertSha256,
        apkSha256: inspection.apkSha256,
        versionCode: inspection.versionCode,
        versionName: inspection.versionName,
        sizeBytes: inspection.sizeBytes,
        source: "upload",
        registeredBy: actorName(ctx),
        notes: input.notes ?? input.filename ?? null,
      });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "binary.register",
        entity: "appBinary",
        entityId: String(binary.id),
        meta: {
          packageName: inspection.packageName,
          versionCode: inspection.versionCode,
          versionName: inspection.versionName,
          apkCertSha256: inspection.apkCertSha256,
          apkSha256: inspection.apkSha256,
          sizeBytes: inspection.sizeBytes,
        },
      });
      return { binary, inspection };
    }),

  revoke: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        binaryId: z.number().int().positive(),
        reason: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const result = await revokeBinary(input);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "binary.revoke",
        entity: "appBinary",
        entityId: String(input.binaryId),
        meta: { reason: input.reason ?? null, revokedLeases: result.revokedLeases },
      });
      return result;
    }),

  activate: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), binaryId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const binary = await activateBinary(input);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "binary.activate",
        entity: "appBinary",
        entityId: String(input.binaryId),
        meta: { packageName: binary.packageName, versionCode: binary.versionCode },
      });
      return binary;
    }),

  migratePin: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        packageName: z.string().min(3).max(255),
        versionCode: z.number().int().nonnegative().optional(),
        versionName: z.string().max(64).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const pin = await resolvePackagePin(input.appId, input.packageName);
      if (!pin) throw new ApiError(404, "pin_not_found", "No active package pin was found");
      const binary = await migratePinToBinary({
        appId: input.appId,
        packageName: pin.packageName,
        apkCertSha256: pin.apkCertSha256,
        versionCode: input.versionCode ?? null,
        versionName: input.versionName ?? null,
        registeredBy: actorName(ctx),
      });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "binary.migrate_pin",
        entity: "appBinary",
        entityId: String(binary.id),
        meta: { packageName: pin.packageName, apkCertSha256: pin.apkCertSha256 },
      });
      return binary;
    }),
});
