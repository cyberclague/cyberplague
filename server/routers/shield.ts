import { z } from "zod";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { logActivity } from "../lib/audit";
import {
  getBehaviorProfile,
  getShieldConfig,
  listBehaviorSamples,
  listShieldSessions,
  publicShieldConfig,
  revokeShieldSession,
  shieldHalPolicy,
  updateShieldConfig,
} from "../lib/shield";
import {
  executeRuntimeProgram,
  listRuntimePrograms,
  removeRuntimeProgram,
  setRuntimeProgramEnabled,
  upsertRuntimeProgram,
} from "../lib/programs";
import { listHardwareAttestations } from "../lib/hardware-attestation";
import { listRuntimeJobs } from "../lib/runtime-jobs";
import { actorName, getAppById } from "./helpers";

const shieldPatch = z.object({
  enabled: z.boolean().optional(),
  sessionTtlSec: z.number().int().min(60).max(3600).optional(),
  challengeEnabled: z.boolean().optional(),
  challengeIntervalSec: z.number().int().min(30).max(3600).optional(),
  challengeTtlSec: z.number().int().min(5).max(120).optional(),
  maxChallengeFailures: z.number().int().min(1).max(10).optional(),
  blockOnDebugger: z.boolean().optional(),
  blockOnHook: z.boolean().optional(),
  blockOnEmulator: z.boolean().optional(),
  riskThreshold: z.number().int().min(0).max(100).optional(),
  responseEncryption: z.boolean().optional(),
  keepaliveSec: z.number().int().min(15).max(300).optional(),
  assetGrantRequired: z.boolean().optional(),
  grantTtlSec: z.number().int().min(30).max(900).optional(),
  vmEnabled: z.boolean().optional(),
  halEnabled: z.boolean().optional(),
  behaviorSync: z.boolean().optional(),
  offProcessEnabled: z.boolean().optional(),
});

export const shieldRouter = router({
  get: protectedProcedure
    .input(z.object({ appId: z.number().int().positive(), subject: z.string().optional() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const [config, sessions, programs, jobs, samples] = await Promise.all([
        getShieldConfig(input.appId),
        listShieldSessions(input.appId, 40),
        listRuntimePrograms(input.appId),
        listRuntimeJobs(input.appId, 30),
        listBehaviorSamples(input.appId, 30),
      ]);
      const profile = input.subject
        ? await getBehaviorProfile(input.appId, input.subject)
        : null;
      return {
        config,
        publicConfig: publicShieldConfig(config),
        hal: shieldHalPolicy(config),
        sessions,
        programs,
        jobs,
        samples,
        profile,
      };
    }),

  update: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), patch: shieldPatch }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const config = await updateShieldConfig(input.appId, input.patch);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shield.config",
        entity: "shield",
        entityId: String(app.id),
        meta: input.patch,
      });
      return config;
    }),

  revokeSession: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), sessionId: z.string().min(8).max(64) }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await revokeShieldSession(input.appId, input.sessionId);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shield.revoke",
        entity: "shieldSession",
        entityId: input.sessionId,
      });
      return { ok: true };
    }),

  upsertProgram: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(2).max(80),
        name: z.string().max(160).optional(),
        description: z.string().max(255).nullable().optional(),
        bytecode: z.unknown(),
        inputSchema: z.record(z.string(), z.unknown()).nullable().optional(),
        enabled: z.boolean().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      const program = await upsertRuntimeProgram({
        appId: input.appId,
        key: input.key,
        name: input.name,
        description: input.description,
        bytecode: input.bytecode,
        inputSchema: input.inputSchema,
        enabled: input.enabled,
        actor: actorName(ctx),
      });
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shield.program.upsert",
        entity: "runtimeProgram",
        entityId: program.key,
        meta: { version: program.version },
      });
      return program;
    }),

  toggleProgram: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(2).max(80),
        enabled: z.boolean(),
      })
    )
    .mutation(async ({ input }) => {
      await getAppById(input.appId);
      return setRuntimeProgramEnabled(input.appId, input.key, input.enabled);
    }),

  removeProgram: adminProcedure
    .input(z.object({ appId: z.number().int().positive(), key: z.string().min(2).max(80) }))
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      await removeRuntimeProgram(input.appId, input.key);
      await logActivity({
        appId: app.id,
        actor: actorName(ctx),
        action: "shield.program.delete",
        entity: "runtimeProgram",
        entityId: input.key,
      });
      return { ok: true };
    }),

  testProgram: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        key: z.string().min(2).max(80),
        input: z.unknown(),
      })
    )
    .mutation(async ({ input }) => {
      await getAppById(input.appId);
      return executeRuntimeProgram(input.appId, input.key, input.input);
    }),

  behavior: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        subject: z.string().min(1).max(64).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const samples = await listBehaviorSamples(input.appId, 80);
      const profile = input.subject
        ? await getBehaviorProfile(input.appId, input.subject)
        : null;
      return { samples, profile };
    }),
  attestations: protectedProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(100).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      const rows = await listHardwareAttestations(input.appId, input.limit ?? 40);
      const summary = rows.reduce(
        (acc, row) => {
          acc.total += 1;
          if (row.trustLevel === "strongbox") acc.strongbox += 1;
          else if (row.trustLevel === "tee") acc.tee += 1;
          else if (row.trustLevel === "software") acc.software += 1;
          if (row.verdict === "trusted") acc.trusted += 1;
          if (row.accepted) acc.accepted += 1;
          if (row.applicationProofVerified) acc.appProof += 1;
          return acc;
        },
        {
          total: 0,
          strongbox: 0,
          tee: 0,
          software: 0,
          trusted: 0,
          accepted: 0,
          appProof: 0,
        }
      );
      return { rows, summary };
    }),
});
