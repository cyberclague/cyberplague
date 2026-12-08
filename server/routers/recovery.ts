import { TRPCError } from "@trpc/server";
import { z } from "zod";
import { adminProcedure, publicProcedure, router } from "../_core/trpc";
import {
  executeRecoveryTarget,
  executeRecoveryToken,
  issueRecoveryToken,
  listRecoveryTokens,
  lookupRecoveryTarget,
  recoverySummary,
  revokeRecoveryToken,
} from "../lib/recovery";
import { actorName, getAppById, toTrpcError } from "./helpers";

const attempts = new Map<string, { count: number; resetAt: number }>();
const WINDOW_MS = 60_000;
const MAX_ATTEMPTS = 20;

function enforceExecuteRateLimit(ip: string | undefined) {
  const identity = ip?.trim() || "unknown";
  const now = Date.now();
  const current = attempts.get(identity);
  if (!current || current.resetAt <= now) {
    attempts.set(identity, { count: 1, resetAt: now + WINDOW_MS });
    return;
  }
  current.count += 1;
  if (current.count > MAX_ATTEMPTS) {
    throw new TRPCError({
      code: "TOO_MANY_REQUESTS",
      message:
        "Muitas tentativas de recuperação. Aguarde um minuto e tente novamente.",
    });
  }
  if (attempts.size > 5_000) {
    for (const [key, value] of attempts) {
      if (value.resetAt <= now) attempts.delete(key);
    }
  }
}

export const recoveryRouter = router({
  lookup: adminProcedure
    .input(z.object({ token: z.string().trim().min(4).max(512) }))
    .query(async ({ input }) => {
      const target = await lookupRecoveryTarget(input.token);
      return {
        target,
        summary: target ? await recoverySummary(target.app.id) : null,
      };
    }),

  summary: adminProcedure
    .input(z.object({ appId: z.number().int().positive() }))
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return recoverySummary(input.appId);
    }),

  issue: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        label: z.string().trim().max(160).optional(),
        expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        return await issueRecoveryToken({
          appId: app.id,
          label: input.label,
          expiresInDays: input.expiresInDays,
          createdBy: actorName(ctx),
        });
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  tokens: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        limit: z.number().int().min(1).max(100).optional(),
      })
    )
    .query(async ({ input }) => {
      await getAppById(input.appId);
      return listRecoveryTokens(input.appId, input.limit ?? 50);
    }),

  revokeToken: adminProcedure
    .input(
      z.object({
        appId: z.number().int().positive(),
        id: z.number().int().positive(),
        reason: z.string().trim().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      const app = await getAppById(input.appId);
      try {
        const result = await revokeRecoveryToken(input);
        return {
          ...result,
          app: { id: app.id, slug: app.slug, name: app.name },
        };
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  /**
   * Break-glass path. It is intentionally public: the one-time token is the
   * authority, so recovery still works if the dashboard account is compromised.
   * Tokens are high-entropy, hashed at rest, rate-limited and single-use.
   */
  execute: publicProcedure
    .input(
      z.object({
        token: z.string().trim().min(10).max(512),
        reason: z.string().trim().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      enforceExecuteRateLimit(ctx.req.ip);
      try {
        return await executeRecoveryToken({
          token: input.token,
          reason: input.reason,
          ip: ctx.req.ip,
        });
      } catch (error) {
        return toTrpcError(error);
      }
    }),

  /**
   * Admin convenience for an existing anchor, lease, license or Shield session.
   * The token only selects the app; the action still requires an admin session.
   */
  executeTarget: adminProcedure
    .input(
      z.object({
        token: z.string().trim().min(4).max(512),
        reason: z.string().trim().max(255).optional(),
      })
    )
    .mutation(async ({ ctx, input }) => {
      try {
        return await executeRecoveryTarget({
          token: input.token,
          reason: input.reason,
          actor: actorName(ctx),
        });
      } catch (error) {
        return toTrpcError(error);
      }
    }),
});
