import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  createVariant,
  listVariants,
  removeVariant,
  updateVariant,
} from "../lib/variants";
import { actorName, getAppById } from "./helpers";

const variantSchema = z.object({
  name: z.string().min(1).max(120),
  groupSlug: z.string().max(64).nullable().optional(),
  devicePattern: z.string().max(120).nullable().optional(),
  payload: z.record(z.string(), z.unknown()),
  priority: z.number().int().min(0).max(1000).optional(),
  enabled: z.boolean().optional(),
});

export const variantsRouter = router({
  list: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => listVariants(input.appId)),

  create: adminProcedure
    .input(variantSchema.extend({ appId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const created = await createVariant(input);
      await logActivity({
        appId: input.appId,
        actor: actorName(ctx),
        action: "variant.create",
        entity: "variant",
        entityId: created.id,
        meta: { name: created.name, group: created.groupSlug, device: created.devicePattern },
      });
      return created;
    }),

  update: adminProcedure
    .input(variantSchema.partial().extend({ id: z.number().int().positive() }))
    .mutation(async ({ input }) => {
      const { id, ...patch } = input;
      return updateVariant(id, patch);
    }),

  remove: adminProcedure
    .input(z.object({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      await removeVariant(input.id);
      await logActivity({
        actor: actorName(ctx),
        action: "variant.delete",
        entity: "variant",
        entityId: input.id,
      });
      return { ok: true };
    }),
});
