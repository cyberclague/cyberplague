import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  APP_SHELL_MAX_BYTES,
  APP_SHELL_MAX_DEPTH,
  APP_SHELL_MAX_NODES,
  APP_SHELL_SCHEMA,
  SHELL_ACTION_TYPES,
  SHELL_COMPONENT_TYPES,
  SHELL_EVENT_STATUSES,
  SHELL_EVENT_TYPES,
  buildShellPreview,
  clearShellEvents,
  defaultShellDocument,
  getPublishedShellRow,
  getShellVersion,
  listShellEvents,
  listShellVersions,
  normalizeShellDocument,
  publishShellVersion,
  rollbackShellVersion,
  saveShellDraft,
  shellKeyInfo,
  shellRowMeta,
  shellSha256,
  shellStats,
} from "../lib/app-shell";
import { assertPackageAllowed } from "../lib/package-lab";
import { actorName, getAppById, toTrpcError } from "./helpers";

const documentInput = z.unknown();

export const shellRouter = router({
  status: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      try {
        const [published, versions] = await Promise.all([
          getPublishedShellRow(input.appId),
          listShellVersions(input.appId),
        ]);
        return {
          schema: APP_SHELL_SCHEMA,
          limits: {
            bytes: APP_SHELL_MAX_BYTES,
            nodes: APP_SHELL_MAX_NODES,
            depth: APP_SHELL_MAX_DEPTH,
          },
          components: SHELL_COMPONENT_TYPES,
          actions: SHELL_ACTION_TYPES,
          key: shellKeyInfo(),
          published: published ? shellRowMeta(published) : null,
          versions,
        };
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  template: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      return defaultShellDocument(app);
    }),
  version: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        version: z.number().int().min(0),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      try {
        const row = await getShellVersion(input.appId, input.version);
        return { ...shellRowMeta(row), document: row.schemaJson };
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  validate: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        document: documentInput,
      })
    )
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      try {
        const document = normalizeShellDocument(input.document, {
          appSlug: app.slug,
          appName: app.name,
          revision: 0,
        });
        return {
          valid: true as const,
          document,
          sha256: shellSha256(document),
          bytes: Buffer.byteLength(JSON.stringify(document), "utf8"),
        };
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  preview: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        document: documentInput,
      })
    )
    .query(async ({ input }) => {
      const app = await getAppById(input.appId);
      try {
        return await buildShellPreview({ app, document: input.document });
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  saveDraft: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        document: documentInput,
        note: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const document = normalizeShellDocument(input.document, {
          appSlug: app.slug,
          appName: app.name,
          revision: 0,
        });
        if (document.targetPackage) {
          await assertPackageAllowed(app.id, document.targetPackage);
        }
        const row = await saveShellDraft({
          app,
          document,
          actor: actorName(ctx),
          note: input.note ?? null,
        });
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "shell.draft.save",
          entity: "appShell",
          entityId: String(row.version),
          meta: { sha256: row.sha256 },
        });
        return shellRowMeta(row);
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  publish: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        version: z.number().int().min(1),
        note: z.string().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const source = await getShellVersion(app.id, input.version);
        const document = normalizeShellDocument(source.schemaJson, {
          appSlug: app.slug,
          appName: app.name,
          revision: source.version,
        });
        if (document.targetPackage) {
          await assertPackageAllowed(app.id, document.targetPackage);
        }
        const row = await publishShellVersion({
          app,
          version: input.version,
          actor: actorName(ctx),
          note: input.note ?? null,
        });
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "shell.publish",
          entity: "appShell",
          entityId: String(row.version),
          meta: { sha256: row.sha256, keyId: row.keyId },
        });
        return shellRowMeta(row);
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  rollback: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        version: z.number().int().min(1),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const row = await rollbackShellVersion({
          app,
          version: input.version,
          actor: actorName(ctx),
        });
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "shell.rollback",
          entity: "appShell",
          entityId: String(row.version),
          meta: { sourceVersion: input.version, sha256: row.sha256 },
        });
        return shellRowMeta(row);
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  events: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(200).default(50),
        offset: z.number().int().min(0).default(0),
        eventType: z.enum(SHELL_EVENT_TYPES).optional(),
        status: z.enum(SHELL_EVENT_STATUSES).optional(),
        q: z.string().max(120).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      try {
        return await listShellEvents(input);
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  stats: protectedProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      try {
        return await shellStats(input.appId);
      } catch (error) {
        return toTrpcError(error);
      }
    }),
  clearEvents: adminProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        await clearShellEvents(input.appId);
        await logActivity({
          appId: app.id,
          actor: actorName(ctx),
          action: "shell.events.clear",
          entity: "app",
          entityId: app.slug,
        });
        return { ok: true };
      } catch (error) {
        return toTrpcError(error);
      }
    }),
});
