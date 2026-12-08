import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  getAppIdentity,
  identityUpdatePolicy,
  publicIdentityKey,
  signAppIdentity,
  updateAppIdentity,
  type IdentityPatch,
} from "../lib/identity";
import { getSecurity } from "../lib/security";
import { actorName, getAppById, toTrpcError } from "./helpers";

const url = z.string().max(1024).nullable().optional();
const patchSchema = z.object({
  displayName: z.string().min(1).max(120).optional(),
  tagline: z.string().max(180).nullable().optional(),
  description: z.string().max(4000).nullable().optional(),
  logoUrl: url,
  splashImageUrl: url,
  splashBackgroundColor: z
    .string()
    .regex(/^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$/)
    .optional(),
  splashTitle: z.string().max(120).nullable().optional(),
  splashSubtitle: z.string().max(255).nullable().optional(),
  supportUrl: url,
  websiteUrl: url,
  termsUrl: url,
  privacyUrl: url,
});

export const identityRouter = router({
  get: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      try {
        const identity = await getAppIdentity(app);
        const security = await getSecurity(app.id);
        return signAppIdentity(app, identity, identityUpdatePolicy(security));
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  update: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), patch: patchSchema }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const updated = await updateAppIdentity(app, input.patch as IdentityPatch, actorName(ctx));
        const security = await getSecurity(app.id);
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "identity.update",
          entity: "app_identity",
          entityId: app.slug,
          meta: { version: updated.version, displayName: updated.displayName },
        });
        return signAppIdentity(app, updated, identityUpdatePolicy(security));
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  key: protectedProcedure.query(async () => {
    try {
      return publicIdentityKey();
    } catch (error) {
      return toTrpcError(error);
    }
  }),
});
