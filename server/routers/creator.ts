import { TRPCError } from "@trpc/server";
import { and, eq } from "drizzle-orm";
import { z } from "zod";
import {
  creatorCapabilityTokens,
  creatorControls,
  creatorInstances,
  creatorMenuConfigs,
  creatorRevocations,
  creatorSessions,
} from "../../drizzle/schema";
import { adminProcedure, protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";
import {
  hashTokenId,
  isCreatorControlEnabled,
  isCreatorInstanceActive,
  isCreatorSessionUsable,
  isCreatorTokenRecordUsable,
  issueCapabilityToken,
  verifyCapabilityToken,
} from "../lib/creatorTokens";
import { actorName } from "./helpers";

const dbOrThrow = async () => {
  const db = await getDb();
  if (!db)
    throw new TRPCError({
      code: "INTERNAL_SERVER_ERROR",
      message: "Database unavailable",
    });
  return db;
};

const realmInput = z.string().trim().min(1).max(80);
const instanceInput = z.string().trim().min(1).max(96);
const creatorActionInput = z.enum([
  "demo.launch",
  "demo.replay",
  "demo.camera",
  "demo.telemetry",
]);

function versionAtLeast(actual: string, minimum: string): boolean {
  const parse = (value: string) =>
    value.split(".").map((part) => Number.parseInt(part, 10) || 0);
  const left = parse(actual);
  const right = parse(minimum);
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    const a = left[index] ?? 0;
    const b = right[index] ?? 0;
    if (a !== b) return a > b;
  }
  return true;
}

async function authorizeCreatorMenu(input: {
  token: string;
  instanceId: string;
  realm: string;
  appVersion: string;
}, userId: string) {
  const claims = await verifyCapabilityToken(input.token, {
    instanceId: input.instanceId,
    realm: input.realm,
    accountId: userId,
  });
  const db = await dbOrThrow();
  const control = (
    await db
      .select()
      .from(creatorControls)
      .where(eq(creatorControls.realm, input.realm))
      .limit(1)
  )[0];
  if (!isCreatorControlEnabled(control, "heartbeat"))
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "Creator menu is disabled",
    });
  const instance = (
    await db
      .select()
      .from(creatorInstances)
      .where(
        and(
          eq(creatorInstances.instanceId, input.instanceId),
          eq(creatorInstances.realm, input.realm),
        ),
      )
      .limit(1)
  )[0];
  if (
    !instance ||
    !isCreatorInstanceActive(instance.status) ||
    instance.accountId !== userId
  )
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "Creator instance is not active",
    });
  const tokenRecord = (
    await db
      .select()
      .from(creatorCapabilityTokens)
      .where(
        and(
          eq(creatorCapabilityTokens.jtiHash, hashTokenId(claims.jti)),
          eq(creatorCapabilityTokens.instanceId, input.instanceId),
          eq(creatorCapabilityTokens.accountId, userId),
          eq(creatorCapabilityTokens.realm, input.realm),
        ),
      )
      .limit(1)
  )[0];
  if (!tokenRecord || !isCreatorTokenRecordUsable(tokenRecord))
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "Creator token is not active",
    });
  const revoked = await db
    .select()
    .from(creatorRevocations)
    .where(
      and(
        eq(creatorRevocations.subjectType, "token"),
        eq(creatorRevocations.subjectHash, hashTokenId(claims.jti)),
      ),
    )
    .limit(1);
  if (revoked.length > 0)
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "Creator token revoked",
    });
  const config = (
    await db
      .select()
      .from(creatorMenuConfigs)
      .where(eq(creatorMenuConfigs.realm, input.realm))
      .limit(1)
  )[0];
  if (
    !config ||
    !config.enabled ||
    !versionAtLeast(input.appVersion, config.minAppVersion)
  )
    throw new TRPCError({
      code: "FORBIDDEN",
      message: "Creator menu is unavailable for this app version",
    });
  return { claims, config };
}

export const creatorRouter = router({
  register: adminProcedure
    .input(
      z.object({
        instanceId: instanceInput,
        accountId: z.string().trim().min(1).max(120),
        realm: realmInput,
        attestationHash: z.string().regex(/^[a-f0-9]{64}$/i),
      }),
    )
    .mutation(async ({ ctx, input }) => {
      const db = await dbOrThrow();
      const control = (
        await db
          .select()
          .from(creatorControls)
          .where(eq(creatorControls.realm, input.realm))
          .limit(1)
      )[0];
      if (!isCreatorControlEnabled(control, "registration"))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator registration is disabled",
        });
      // Registration remains admin-only. Hardware attestation verification is still pending;
      // instanceId and attestationHash are not accepted as proof by user-facing endpoints.
      await db
        .insert(creatorInstances)
        .values({
          ...input,
          attestationHash: input.attestationHash.toLowerCase(),
        })
        .onDuplicateKeyUpdate({
          set: {
            accountId: input.accountId,
            attestationHash: input.attestationHash.toLowerCase(),
            status: "active",
            lastSeenAt: new Date(),
          },
        });
      return { ok: true, instanceId: input.instanceId };
    }),

  heartbeat: protectedProcedure
    .input(
      z.object({
        instanceId: instanceInput,
        realm: realmInput,
        sessionId: z.string().trim().min(1).max(96),
      }),
    )
    .mutation(async ({ ctx, input }) => {
      const db = await dbOrThrow();
      const instance = (
        await db
          .select()
          .from(creatorInstances)
          .where(
            and(
              eq(creatorInstances.instanceId, input.instanceId),
              eq(creatorInstances.realm, input.realm),
            ),
          )
          .limit(1)
      )[0];
      if (
        !instance ||
        !isCreatorInstanceActive(instance.status) ||
        instance.accountId !== String(ctx.user.id)
      )
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator instance is not active",
        });
      const control = (
        await db
          .select()
          .from(creatorControls)
          .where(eq(creatorControls.realm, input.realm))
          .limit(1)
      )[0];
      if (!isCreatorControlEnabled(control, "heartbeat"))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator heartbeat is disabled",
        });
      const instanceRevoked = await db
        .select()
        .from(creatorRevocations)
        .where(
          and(
            eq(creatorRevocations.subjectType, "instance"),
            eq(
              creatorRevocations.subjectHash,
              hashTokenId(instance.instanceId),
            ),
          ),
        )
        .limit(1);
      if (instanceRevoked.length > 0)
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator instance revoked",
        });
      const session = (
        await db
          .select()
          .from(creatorSessions)
          .where(
            and(
              eq(creatorSessions.sessionId, input.sessionId),
              eq(creatorSessions.instanceId, input.instanceId),
              eq(creatorSessions.accountId, String(ctx.user.id)),
              eq(creatorSessions.realm, input.realm),
            ),
          )
          .limit(1)
      )[0];
      if (!session || !isCreatorSessionUsable(session))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator session is not active",
        });
      const sessionRevoked = await db
        .select()
        .from(creatorRevocations)
        .where(
          and(
            eq(creatorRevocations.subjectType, "session"),
            eq(creatorRevocations.subjectHash, hashTokenId(input.sessionId)),
          ),
        )
        .limit(1);
      if (sessionRevoked.length > 0)
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator session revoked",
        });
      await db
        .update(creatorInstances)
        .set({ lastSeenAt: new Date() })
        .where(eq(creatorInstances.id, instance.id));
      await db
        .update(creatorSessions)
        .set({ lastHeartbeatAt: new Date() })
        .where(eq(creatorSessions.id, session.id));
      return { ok: true };
    }),

  issue: adminProcedure
    .input(
      z.object({
        instanceId: instanceInput,
        realm: realmInput,
        capabilities: z.array(z.string().trim().min(1).max(80)).min(1).max(32),
        ttlSec: z.number().int().min(1).max(300).optional(),
      }),
    )
    .mutation(async ({ input }) => {
      const db = await dbOrThrow();
      const instance = (
        await db
          .select()
          .from(creatorInstances)
          .where(
            and(
              eq(creatorInstances.instanceId, input.instanceId),
              eq(creatorInstances.realm, input.realm),
            ),
          )
          .limit(1)
      )[0];
      if (!instance || !isCreatorInstanceActive(instance.status))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator instance is not active",
        });
      const instanceRevoked = await db
        .select()
        .from(creatorRevocations)
        .where(
          and(
            eq(creatorRevocations.subjectType, "instance"),
            eq(
              creatorRevocations.subjectHash,
              hashTokenId(instance.instanceId),
            ),
          ),
        )
        .limit(1);
      if (instanceRevoked.length > 0)
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator instance revoked",
        });
      const control = (
        await db
          .select()
          .from(creatorControls)
          .where(eq(creatorControls.realm, input.realm))
          .limit(1)
      )[0];
      if (!isCreatorControlEnabled(control, "issuance"))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator token issuance is disabled",
        });
      const issued = await issueCapabilityToken({
        ...input,
        accountId: instance.accountId,
      });
      await db.insert(creatorCapabilityTokens).values({
        jtiHash: hashTokenId(issued.claims.jti),
        instanceId: instance.instanceId,
        accountId: instance.accountId,
        realm: instance.realm,
        capabilitiesJson: issued.claims.capabilities,
        issuedAt: new Date(issued.claims.iat * 1000),
        expiresAt: new Date(issued.claims.exp * 1000),
      });
      return issued;
    }),

  revoke: adminProcedure
    .input(
      z.object({
        subjectType: z.enum(["instance", "session", "token"]),
        subject: z.string().trim().min(1).max(256),
        reason: z.string().trim().min(1).max(255),
      }),
    )
    .mutation(async ({ ctx, input }) => {
      const db = await dbOrThrow();
      const subjectHash = hashTokenId(input.subject);
      await db
        .insert(creatorRevocations)
        .values({
          subjectType: input.subjectType,
          subjectHash,
          reason: input.reason,
          revokedBy: actorName(ctx),
        })
        .onDuplicateKeyUpdate({
          set: { reason: input.reason, revokedBy: actorName(ctx) },
        });
      if (input.subjectType === "instance")
        await db
          .update(creatorInstances)
          .set({ status: "revoked" })
          .where(eq(creatorInstances.instanceId, input.subject));
      if (input.subjectType === "session")
        await db
          .update(creatorSessions)
          .set({ status: "revoked" })
          .where(eq(creatorSessions.sessionId, input.subject));
      if (input.subjectType === "token")
        await db
          .update(creatorCapabilityTokens)
          .set({ revokedAt: new Date() })
          .where(eq(creatorCapabilityTokens.jtiHash, subjectHash));
      return { ok: true };
    }),

  control: adminProcedure
    .input(
      z.object({
        realm: realmInput,
        registrationEnabled: z.boolean(),
        heartbeatEnabled: z.boolean(),
        issuanceEnabled: z.boolean(),
        reason: z.string().trim().max(255).nullable().optional(),
      }),
    )
    .mutation(async ({ ctx, input }) => {
      const db = await dbOrThrow();
      await db
        .insert(creatorControls)
        .values({
          ...input,
          reason: input.reason ?? null,
          updatedBy: actorName(ctx),
        })
        .onDuplicateKeyUpdate({
          set: {
            registrationEnabled: input.registrationEnabled,
            heartbeatEnabled: input.heartbeatEnabled,
            issuanceEnabled: input.issuanceEnabled,
            reason: input.reason ?? null,
            updatedBy: actorName(ctx),
          },
        });
      return { ok: true, ...input };
    }),

  menuConfig: protectedProcedure
    .input(
      z.object({
        token: z.string().min(1),
        instanceId: instanceInput,
        realm: realmInput,
        appVersion: z.string().trim().min(1).max(32),
      }),
    )
    .query(async ({ ctx, input }) => {
      const { claims, config } = await authorizeCreatorMenu(
        input,
        String(ctx.user.id),
      );
      const items = config.itemsJson
        .filter(
          (item) =>
            item.enabled && claims.capabilities.includes(item.capability),
        )
        .sort((a, b) => a.sortOrder - b.sortOrder)
        .map(({ id, label, icon, action, capability, sortOrder }) => ({
          id,
          label,
          icon,
          action,
          capability,
          sortOrder,
        }));
      return {
        enabled: true,
        realm: input.realm,
        version: config.version,
        minAppVersion: config.minAppVersion,
        items,
      };
    }),

  menuAction: protectedProcedure
    .input(
      z.object({
        token: z.string().min(1),
        instanceId: instanceInput,
        realm: realmInput,
        appVersion: z.string().trim().min(1).max(32),
        action: creatorActionInput,
      }),
    )
    .mutation(async ({ ctx, input }) => {
      const { claims, config } = await authorizeCreatorMenu(
        input,
        String(ctx.user.id),
      );
      const item = config.itemsJson.find(
        (candidate) =>
          candidate.enabled && candidate.action === input.action,
      );
      if (!item || !claims.capabilities.includes(item.capability))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator capability is not granted",
        });
      return {
        accepted: true,
        action: item.action,
        configVersion: config.version,
      };
    }),

  verify: protectedProcedure
    .input(
      z.object({
        token: z.string().min(1),
        instanceId: instanceInput,
        realm: realmInput,
      }),
    )
    .query(async ({ ctx, input }) => {
      const claims = await verifyCapabilityToken(input.token, {
        instanceId: input.instanceId,
        realm: input.realm,
      });
      const db = await dbOrThrow();
      const control = (
        await db
          .select()
          .from(creatorControls)
          .where(eq(creatorControls.realm, input.realm))
          .limit(1)
      )[0];
      if (!isCreatorControlEnabled(control, "heartbeat"))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator heartbeat is disabled",
        });
      const instance = (
        await db
          .select()
          .from(creatorInstances)
          .where(
            and(
              eq(creatorInstances.instanceId, input.instanceId),
              eq(creatorInstances.realm, input.realm),
            ),
          )
          .limit(1)
      )[0];
      if (
        !instance ||
        !isCreatorInstanceActive(instance.status) ||
        instance.accountId !== String(ctx.user.id) ||
        claims.accountId !== String(ctx.user.id)
      )
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator instance is not active",
        });
      const instanceRevoked = await db
        .select()
        .from(creatorRevocations)
        .where(
          and(
            eq(creatorRevocations.subjectType, "instance"),
            eq(creatorRevocations.subjectHash, hashTokenId(input.instanceId)),
          ),
        )
        .limit(1);
      if (instanceRevoked.length > 0)
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator instance revoked",
        });
      const tokenRecord = (
        await db
          .select()
          .from(creatorCapabilityTokens)
          .where(
            and(
              eq(creatorCapabilityTokens.jtiHash, hashTokenId(claims.jti)),
              eq(creatorCapabilityTokens.instanceId, input.instanceId),
              eq(creatorCapabilityTokens.accountId, String(ctx.user.id)),
              eq(creatorCapabilityTokens.realm, input.realm),
            ),
          )
          .limit(1)
      )[0];
      if (!tokenRecord || !isCreatorTokenRecordUsable(tokenRecord))
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator token is not active",
        });
      const revoked = await db
        .select()
        .from(creatorRevocations)
        .where(
          and(
            eq(creatorRevocations.subjectType, "token"),
            eq(creatorRevocations.subjectHash, hashTokenId(claims.jti)),
          ),
        )
        .limit(1);
      if (revoked.length > 0)
        throw new TRPCError({
          code: "FORBIDDEN",
          message: "Creator token revoked",
        });
      return claims;
    }),
});
