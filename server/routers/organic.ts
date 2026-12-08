import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import { normalizeMemberKey } from "../lib/audiences";
import {
  getOrganicSnapshot,
  listOrganicVariables,
  normalizeOrganicKey,
  removeOrganicVariable,
  upsertOrganicVariable,
} from "../lib/organic";
import { normalizeHwid } from "../lib/security";
import { actorName, getAppById } from "./helpers";

const organicFields = {
  name: z.string().max(160).optional(),
  description: z.string().max(255).nullable().optional(),
  baseValue: z.number().finite(),
  minValue: z.number().finite(),
  maxValue: z.number().finite(),
  intensity: z.number().min(0).max(100).optional(),
  distribution: z.enum(["uniform", "normal"]).optional(),
  smoothing: z.number().min(0).max(100).optional(),
  precision: z.number().int().min(0).max(4).optional(),
  refreshSec: z.number().int().min(30).max(86_400).optional(),
  enabled: z.boolean().optional(),
};

export const organicRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const rows = await listOrganicVariables(input.appId, true);
      return rows.map(row => ({
        ...row,
        createdAt: row.createdAt.toISOString(),
        updatedAt: row.updatedAt.toISOString(),
      }));
    }),

  upsert: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(1).max(80),
        ...organicFields,
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const row = await upsertOrganicVariable({
        ...input,
        key: normalizeOrganicKey(input.key),
        actor: actorName(ctx),
      });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "organic.upsert",
        entity: "organic",
        entityId: row.key,
        meta: { version: row.version, intensity: row.intensity },
      });
      return row;
    }),

  remove: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), key: z.string().min(1).max(80) }))
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const key = normalizeOrganicKey(input.key);
      await removeOrganicVariable(input.appId, key);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "organic.delete",
        entity: "organic",
        entityId: key,
      });
      return { ok: true };
    }),

  simulate: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        hwid: z.string().max(128).optional(),
        member: z.string().max(120).optional(),
        at: z.string().datetime().optional(),
      })
    )
    .query(async ({ input }) => {
      const identity =
        normalizeHwid(input.hwid) ||
        (input.member ? normalizeMemberKey(input.member) : "") ||
        "preview-device-01";
      const at = input.at ? new Date(input.at) : new Date();
      const snapshot = await getOrganicSnapshot(input.appId, identity, at);
      return {
        ...snapshot,
        identity: identity.length > 8 ? `${identity.slice(0, 4)}…${identity.slice(-4)}` : identity,
      };
    }),
});
