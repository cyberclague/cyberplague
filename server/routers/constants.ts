import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  listConstants,
  normalizeConstantKey,
  removeConstant,
  upsertConstant,
} from "../lib/constants";
import { actorName, getAppById } from "./helpers";

const environmentSchema = z.enum(["development", "staging", "production"]);
const typeSchema = z.enum(["string", "number", "boolean", "json"]);

export const constantsRouter = router({
  list: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        environment: environmentSchema.default("production"),
      })
    )
    .query(async ({ input }) => {
      const rows = await listConstants(input.appId, input.environment, true);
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
        environment: environmentSchema.default("production"),
        key: z.string().min(1).max(80),
        value: z.unknown(),
        valueType: typeSchema.optional(),
        description: z.string().max(255).nullable().optional(),
        enabled: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      const row = await upsertConstant({
        ...input,
        key: normalizeConstantKey(input.key),
        actor: actorName(ctx),
      });
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "constant.upsert",
        entity: "constant",
        entityId: `${input.environment}/${row.key}`,
        meta: { version: row.version, type: row.valueType },
      });
      return row;
    }),

  remove: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        environment: environmentSchema.default("production"),
        key: z.string().min(1).max(80),
      })
    )
    .mutation(async ({ ctx, input }) => {
      await getAppById(input.appId);
      await removeConstant(input.appId, input.environment, input.key);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "constant.delete",
        entity: "constant",
        entityId: `${input.environment}/${normalizeConstantKey(input.key)}`,
      });
      return { ok: true };
    }),
});
