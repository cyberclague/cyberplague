import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import {
  createLicenses,
  decryptLicenseKey,
  getLicense,
  licenseStats,
  listLicenseDevices,
  listLicenses,
  removeLicenseDevice,
  setLicenseDeviceStatus,
  updateLicense,
} from "../lib/licensing";
import { actorName, getAppById, toTrpcError } from "./helpers";

const appId = z.number().int().positive();
const licenseId = z.number().int().positive();

function withKey<T extends { keyCiphertext: string }>(license: T) {
  try {
    return { ...license, key: decryptLicenseKey(license.keyCiphertext) };
  } catch {
    return { ...license, key: null };
  }
}

function withKeyFor<T extends { keyCiphertext: string }>(license: T, reveal: boolean) {
  if (reveal) return withKey(license);
  const { keyCiphertext: _ciphertext, ...safe } = license;
  return { ...safe, key: null };
}

export const licensesRouter = router({
  stats: protectedProcedure.input(z.object({ appId })).query(async ({ input }) => {
    try {
      return await licenseStats(input.appId);
    } catch (error) {
      return toTrpcError(error);
    }
  }),

  list: protectedProcedure
    .input(
      z.object({
        appId,
        status: z.enum(["all", "active", "expired", "blocked", "revoked"]).optional(),
        q: z.string().max(160).optional(),
        limit: z.number().int().min(1).max(200).optional(),
        offset: z.number().int().min(0).optional(),
      })
    )
    .query(async ({ input, ctx }) => {
      try {
        const result = await listLicenses(input.appId, input);
        const reveal = ctx.user?.role === "admin";
        return { ...result, items: result.items.map(item => withKeyFor(item, reveal)) };
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  get: protectedProcedure
    .input(z.object({ appId, id: licenseId }))
    .query(async ({ input, ctx }) => {
      try {
        const license = await getLicense(input.appId, input.id);
        return withKeyFor(license, ctx.user?.role === "admin");
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  create: adminProcedure
    .input(
      z.object({
        appId,
        label: z.string().min(1).max(160),
        plan: z.string().max(40).optional(),
        durationDays: z.number().int().min(1).max(3650).nullable().optional(),
        maxDevices: z.number().int().min(1).max(10_000).optional(),
        quantity: z.number().int().min(1).max(500).optional(),
        notes: z.string().max(255).nullable().optional(),
        metadata: z.record(z.string(), z.unknown()).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      try {
        const created = await createLicenses({
          ...input,
          createdBy: actorName(ctx),
        });
        return {
          created: created.length,
          keys: created.map(withKey),
        };
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  update: adminProcedure
    .input(
      z.object({
        appId,
        id: licenseId,
        status: z.enum(["active", "blocked", "revoked"]).optional(),
        label: z.string().min(1).max(160).optional(),
        plan: z.string().max(40).optional(),
        maxDevices: z.number().int().min(1).max(10_000).optional(),
        expiresAt: z.date().nullable().optional(),
        notes: z.string().max(255).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const { appId: app, id, ...patch } = input;
      try {
        return withKey(await updateLicense(app, id, patch, actorName(ctx)));
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  devices: protectedProcedure
    .input(z.object({ appId, licenseId }))
    .query(async ({ input }) => {
      try {
        return await listLicenseDevices(input.appId, input.licenseId);
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  setDeviceStatus: adminProcedure
    .input(
      z.object({
        appId,
        licenseId,
        deviceId: z.number().int().positive(),
        status: z.enum(["active", "blocked", "revoked"]),
      })
    )
    .mutation(async ({ ctx, input }) => {
      try {
        return await setLicenseDeviceStatus(
          input.appId,
          input.licenseId,
          input.deviceId,
          input.status,
          actorName(ctx)
        );
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  removeDevice: adminProcedure
    .input(z.object({ appId, licenseId, deviceId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      try {
        return await removeLicenseDevice(input.appId, input.licenseId, input.deviceId, actorName(ctx));
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  appSummary: protectedProcedure.input(z.object({ appId })).query(async ({ input }) => {
    try {
      const app = await getAppById(input.appId);
      return { appId: app.id, slug: app.slug, name: app.name };
    } catch (error) {
      return toTrpcError(error);
    }
  }),
});
