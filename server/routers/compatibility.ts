import { TRPCError } from "@trpc/server";
import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  buildContractPatchEnvelope,
  contractPatchAdminView,
  contractPatchSummary,
  createContractPatch,
  deleteContractPatch,
  listContractPatchEvents,
  listContractPatches,
  normalizeContractPatchOperations,
  selectContractPatch,
  updateContractPatch,
} from "../lib/contract-patches";
import { actorName, getAppById } from "./helpers";

const appInput = z.object({ appId: z.number().int().positive() });

const patchFields = {
  id: z.number().int().positive().optional(),
  name: z.string().min(1).max(80),
  version: z.number().int().min(1).max(1_000_000).optional(),
  sourceContract: z.number().int().min(1).max(100).optional(),
  targetContract: z.number().int().min(1).max(100).optional(),
  platform: z.string().max(20).optional(),
  channel: z.string().max(40).optional(),
  minAppVersion: z.string().max(40).nullable().optional(),
  maxAppVersion: z.string().max(40).nullable().optional(),
  priority: z.number().int().min(-10_000).max(10_000).optional(),
  status: z.enum(["draft", "published", "archived"]).optional(),
  operations: z.array(z.unknown()).min(1).max(64).optional(),
  notes: z.string().max(255).nullable().optional(),
};

const saveInput = appInput.extend(patchFields);

export const compatibilityRouter = router({
  list: protectedProcedure
    .input(
      appInput.extend({
        patchId: z.number().int().positive().optional(),
        limit: z.number().int().min(1).max(200).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const [patches, events] = await Promise.all([
        listContractPatches(input.appId),
        listContractPatchEvents(input.appId, input.patchId ?? null, input.limit ?? 50),
      ]);
      return {
        patches: patches.map(contractPatchAdminView),
        events,
        summary: {
          total: patches.length,
          published: patches.filter(patch => patch.status === "published").length,
          drafts: patches.filter(patch => patch.status === "draft").length,
          archived: patches.filter(patch => patch.status === "archived").length,
          applied: events.filter(event => event.status === "applied").length,
          failed: events.filter(event => event.status !== "applied").length,
        },
      };
    }),

  save: adminProcedure.input(saveInput).mutation(async ({ ctx, input }) => {
    const app = await getAppById(input.appId);
    if (input.id) {
      const updated = await updateContractPatch(app.id, input.id, {
        name: input.name,
        version: input.version,
        sourceContract: input.sourceContract,
        targetContract: input.targetContract,
        platform: input.platform,
        channel: input.channel,
        minAppVersion: input.minAppVersion,
        maxAppVersion: input.maxAppVersion,
        priority: input.priority,
        status: input.status,
        operations: input.operations,
        notes: input.notes,
      });
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "compatibility.patch.update",
        entity: "contractPatch",
        entityId: String(updated.id),
        meta: { status: updated.status, version: updated.version },
      });
      return contractPatchAdminView(updated);
    }
    if (!input.operations) {
      throw new TRPCError({
        code: "BAD_REQUEST",
        message: "operations are required when creating a compatibility patch",
      });
    }
    const created = await createContractPatch(
      app.id,
      {
        name: input.name,
        version: input.version ?? 1,
        sourceContract: input.sourceContract ?? 1,
        targetContract: input.targetContract ?? 3,
        platform: input.platform,
        channel: input.channel,
        minAppVersion: input.minAppVersion,
        maxAppVersion: input.maxAppVersion,
        priority: input.priority,
        status: input.status,
        operations: input.operations,
        notes: input.notes,
      },
      actorName(ctx)
    );
    await logActivity({
      appId: app.id,
      actor: actorName(ctx),
      action: "compatibility.patch.create",
      entity: "contractPatch",
      entityId: String(created.id),
      meta: { status: created.status, version: created.version },
    });
    return contractPatchAdminView(created);
  }),

  remove: adminProcedure
    .input(appInput.extend({ id: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await deleteContractPatch(app.id, input.id);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "compatibility.patch.delete",
        entity: "contractPatch",
        entityId: String(input.id),
      });
      return { ok: true };
    }),

  validate: adminProcedure
    .input(z.object({ operations: z.array(z.unknown()).min(1).max(64) }))
    .mutation(async ({ input }) => {
      const operations = normalizeContractPatchOperations(input.operations);
      return { valid: true, operations, count: operations.length };
    }),

  preview: protectedProcedure
    .input(
      appInput.extend({
        appVersion: z.string().max(40).optional(),
        contractVersion: z.number().int().min(1).max(100).optional(),
        platform: z.string().max(20).optional(),
        channel: z.string().max(40).optional(),
      })
    )
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      const patch = await selectContractPatch({
        appId: app.id,
        appVersion: input.appVersion,
        contractVersion: input.contractVersion,
        platform: input.platform,
        channel: input.channel,
      });
      if (!patch) return { patch: null, envelope: null };
      const built = buildContractPatchEnvelope({
        appSlug: app.slug,
        patch,
        appVersion: input.appVersion,
      });
      return {
        patch: contractPatchSummary(patch),
        envelope: built ? built.envelope : null,
        expiresAt: built ? built.expiresAt : null,
      };
    }),
});
