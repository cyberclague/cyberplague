import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import { getSecurity } from "../lib/security";
import { listSecrets, normalizeSecretKey, removeSecret, upsertSecret } from "../lib/vault";
import { actorName, getAppById } from "./helpers";

export const vaultRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      return listSecrets(input.appId, true);
    }),

  upsert: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
        name: z.string().max(160).optional(),
        description: z.string().max(255).nullable().optional(),
        value: z.string().max(65_536).optional(),
        enabled: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const security = await getSecurity(app.id);
      const secret = await upsertSecret(app, security, {
        ...input,
        key: normalizeSecretKey(input.key),
        actor: actorName(ctx),
      });
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "vault.upsert",
        entity: "vault",
        entityId: secret.key,
        meta: { version: secret.version, enabled: secret.enabled },
      });
      return secret;
    }),

  remove: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), key: z.string().min(1).max(80) }))
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const key = normalizeSecretKey(input.key);
      await removeSecret(input.appId, key);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "vault.delete",
        entity: "vault",
        entityId: key,
      });
      return { ok: true };
    }),
});
