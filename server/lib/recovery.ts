import crypto from "node:crypto";
import { and, count, desc, eq, gt, isNull, or } from "drizzle-orm";
import {
  appRecoveryTokens,
  apps,
  licenses,
  shieldSessions,
  trustAnchors,
  trustLeases,
  type App,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { logActivity } from "./audit";
import { ApiError, badRequest, notFound } from "./http-error";
import {
  hashLicenseKey,
  isValidLicenseKeyFormat,
  normalizeLicenseKey,
} from "./licensing";

export const RECOVERY_TOKEN_PREFIX = "cp_rec_";
const RECOVERY_TOKEN_BYTES = 32;
const RECOVERY_TOKEN_PATTERN = /^cp_rec_[A-Za-z0-9_-]{43}$/;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_ACTIVE_TOKENS_PER_APP = 5;

export type RecoveryTokenStatus = "active" | "used" | "revoked" | "expired";

export type RecoveryTargetKind =
  | "recovery_token"
  | "license"
  | "anchor"
  | "lease"
  | "shield_session"
  | "app";

export type RecoveryTarget = {
  kind: RecoveryTargetKind;
  app: { id: number; slug: string; name: string };
  status: string;
  label: string;
  tokenPreview: string;
  createdAt: string | null;
  expiresAt: string | null;
  usedAt: string | null;
  metadata: Record<string, unknown>;
};

export function generateRecoveryToken() {
  const secret = crypto.randomBytes(RECOVERY_TOKEN_BYTES).toString("base64url");
  const token = `${RECOVERY_TOKEN_PREFIX}${secret}`;
  return {
    token,
    prefix: token.slice(0, 18),
    hash: hashRecoveryToken(token),
  };
}

export function hashRecoveryToken(token: string): string {
  return crypto.createHash("sha256").update(token.trim()).digest("hex");
}

export function normalizeRecoveryToken(value: unknown): string {
  return String(value ?? "").trim();
}

export function isRecoveryToken(value: unknown): boolean {
  return RECOVERY_TOKEN_PATTERN.test(normalizeRecoveryToken(value));
}

export function recoveryTokenStatus(
  row: {
    usedAt: Date | null;
    revokedAt: Date | null;
    expiresAt: Date | null;
  },
  now = new Date()
): RecoveryTokenStatus {
  if (row.revokedAt) return "revoked";
  if (row.usedAt) return "used";
  if (row.expiresAt && row.expiresAt.getTime() <= now.getTime())
    return "expired";
  return "active";
}

function appRef(app: Pick<App, "id" | "slug" | "name">) {
  return { id: app.id, slug: app.slug, name: app.name };
}

function iso(value: Date | null | undefined): string | null {
  return value ? value.toISOString() : null;
}

export async function issueRecoveryToken(input: {
  appId: number;
  label?: string | null;
  expiresInDays?: number | null;
  createdBy?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const appRows = await db
    .select({ id: apps.id, slug: apps.slug, name: apps.name })
    .from(apps)
    .where(eq(apps.id, input.appId))
    .limit(1);
  if (appRows.length === 0) throw notFound("App not found");

  const active = await db
    .select({ id: appRecoveryTokens.id })
    .from(appRecoveryTokens)
    .where(
      and(
        eq(appRecoveryTokens.appId, input.appId),
        isNull(appRecoveryTokens.usedAt),
        isNull(appRecoveryTokens.revokedAt),
        or(
          isNull(appRecoveryTokens.expiresAt),
          gt(appRecoveryTokens.expiresAt, new Date())
        )
      )
    )
    .limit(MAX_ACTIVE_TOKENS_PER_APP + 1);
  if (active.length >= MAX_ACTIVE_TOKENS_PER_APP) {
    throw badRequest(
      `This app already has ${MAX_ACTIVE_TOKENS_PER_APP} active recovery tokens. Revoke one before issuing another.`
    );
  }

  const days =
    input.expiresInDays === null
      ? null
      : Math.min(
          365,
          Math.max(1, Math.trunc(Number(input.expiresInDays ?? 30)) || 30)
        );
  const expiresAt = days === null ? null : new Date(Date.now() + days * DAY_MS);
  const label =
    String(input.label ?? "")
      .trim()
      .slice(0, 160) || `Recuperação ${new Date().toISOString().slice(0, 10)}`;
  const generated = generateRecoveryToken();

  const [result] = await db.insert(appRecoveryTokens).values({
    appId: input.appId,
    tokenHash: generated.hash,
    tokenPrefix: generated.prefix,
    label,
    createdBy: input.createdBy?.slice(0, 120) ?? null,
    expiresAt,
  });

  await logActivity({
    appId: input.appId,
    actor: input.createdBy ?? "admin",
    action: "recovery.token.issue",
    entity: "recoveryToken",
    entityId: Number(result.insertId),
    meta: { label, expiresAt: expiresAt?.toISOString() ?? null },
  });

  return {
    id: Number(result.insertId),
    token: generated.token,
    tokenPrefix: generated.prefix,
    label,
    expiresAt: expiresAt?.toISOString() ?? null,
    app: appRef(appRows[0]),
  };
}

export async function listRecoveryTokens(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) return [];
  const rows = await db
    .select({
      id: appRecoveryTokens.id,
      tokenPrefix: appRecoveryTokens.tokenPrefix,
      label: appRecoveryTokens.label,
      createdBy: appRecoveryTokens.createdBy,
      createdAt: appRecoveryTokens.createdAt,
      expiresAt: appRecoveryTokens.expiresAt,
      usedAt: appRecoveryTokens.usedAt,
      usedFrom: appRecoveryTokens.usedFrom,
      revokedAt: appRecoveryTokens.revokedAt,
      revokedReason: appRecoveryTokens.revokedReason,
    })
    .from(appRecoveryTokens)
    .where(eq(appRecoveryTokens.appId, appId))
    .orderBy(desc(appRecoveryTokens.createdAt))
    .limit(Math.min(Math.max(limit, 1), 100));

  return rows.map(row => ({
    ...row,
    status: recoveryTokenStatus(row),
    createdAt: row.createdAt.toISOString(),
    expiresAt: iso(row.expiresAt),
    usedAt: iso(row.usedAt),
    revokedAt: iso(row.revokedAt),
  }));
}

export async function recoverySummary(appId: number) {
  const db = await getDb();
  if (!db) {
    return { anchors: 0, leases: 0, shieldSessions: 0, recoveryTokens: 0 };
  }
  const [anchors, leases, sessions, tokens] = await Promise.all([
    db
      .select({ value: count() })
      .from(trustAnchors)
      .where(
        and(eq(trustAnchors.appId, appId), eq(trustAnchors.status, "active"))
      ),
    db
      .select({ value: count() })
      .from(trustLeases)
      .where(
        and(eq(trustLeases.appId, appId), eq(trustLeases.status, "active"))
      ),
    db
      .select({ value: count() })
      .from(shieldSessions)
      .where(
        and(
          eq(shieldSessions.appId, appId),
          eq(shieldSessions.status, "active")
        )
      ),
    db
      .select({ value: count() })
      .from(appRecoveryTokens)
      .where(
        and(
          eq(appRecoveryTokens.appId, appId),
          isNull(appRecoveryTokens.usedAt),
          isNull(appRecoveryTokens.revokedAt),
          or(
            isNull(appRecoveryTokens.expiresAt),
            gt(appRecoveryTokens.expiresAt, new Date())
          )
        )
      ),
  ]);
  return {
    anchors: Number(anchors[0]?.value ?? 0),
    leases: Number(leases[0]?.value ?? 0),
    shieldSessions: Number(sessions[0]?.value ?? 0),
    recoveryTokens: Number(tokens[0]?.value ?? 0),
  };
}

export async function revokeRecoveryToken(input: {
  appId: number;
  id: number;
  reason?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const reason = String(input.reason ?? "manual_revoke")
    .trim()
    .slice(0, 255);
  const result = await db
    .update(appRecoveryTokens)
    .set({ revokedAt: new Date(), revokedReason: reason })
    .where(
      and(
        eq(appRecoveryTokens.id, input.id),
        eq(appRecoveryTokens.appId, input.appId),
        isNull(appRecoveryTokens.revokedAt)
      )
    );
  if (Number(result[0]?.affectedRows ?? 0) === 0) {
    throw notFound("Recovery token not found or already revoked");
  }
  await logActivity({
    appId: input.appId,
    actor: "admin",
    action: "recovery.token.revoke",
    entity: "recoveryToken",
    entityId: input.id,
    meta: { reason },
  });
  return { ok: true };
}

/**
 * Search a token across every runtime identity surface. This is deliberately
 * read-only: the panel can identify the app behind an anchor, lease, license,
 * Shield session or recovery token before taking a destructive action.
 */
export async function lookupRecoveryTarget(
  token: string
): Promise<RecoveryTarget | null> {
  const db = await getDb();
  if (!db) return null;
  const raw = normalizeRecoveryToken(token);
  if (!raw) return null;

  if (isRecoveryToken(raw)) {
    const rows = await db
      .select({ token: appRecoveryTokens, app: apps })
      .from(appRecoveryTokens)
      .innerJoin(apps, eq(appRecoveryTokens.appId, apps.id))
      .where(eq(appRecoveryTokens.tokenHash, hashRecoveryToken(raw)))
      .limit(1);
    if (rows.length === 0) return null;
    const { token: row, app } = rows[0];
    return {
      kind: "recovery_token",
      app: appRef(app),
      status: recoveryTokenStatus(row),
      label: row.label,
      tokenPreview: row.tokenPrefix,
      createdAt: row.createdAt.toISOString(),
      expiresAt: iso(row.expiresAt),
      usedAt: iso(row.usedAt),
      metadata: {
        createdBy: row.createdBy,
        usedFrom: row.usedFrom,
        revokedReason: row.revokedReason,
      },
    };
  }

  if (isValidLicenseKeyFormat(raw)) {
    const normalized = normalizeLicenseKey(raw);
    const rows = await db
      .select({ license: licenses, app: apps })
      .from(licenses)
      .innerJoin(apps, eq(licenses.appId, apps.id))
      .where(eq(licenses.keyHash, hashLicenseKey(normalized)))
      .limit(1);
    if (rows.length === 0) return null;
    const { license, app } = rows[0];
    const expired =
      license.expiresAt && license.expiresAt.getTime() <= Date.now();
    return {
      kind: "license",
      app: appRef(app),
      status:
        expired && license.status === "active" ? "expired" : license.status,
      label: `Licença ${license.keyPreview}`,
      tokenPreview: license.keyPreview,
      createdAt: license.createdAt.toISOString(),
      expiresAt: iso(license.expiresAt),
      usedAt: iso(license.lastUsedAt),
      metadata: {
        plan: license.plan,
        maxDevices: license.maxDevices,
        durationDays: license.durationDays,
      },
    };
  }

  const compact = raw.toLowerCase();
  if (/^[a-f0-9]{64}$/.test(compact)) {
    const rows = await db
      .select({ license: licenses, app: apps })
      .from(licenses)
      .innerJoin(apps, eq(licenses.appId, apps.id))
      .where(eq(licenses.keyHash, compact))
      .limit(1);
    if (rows.length > 0) {
      const { license, app } = rows[0];
      return {
        kind: "license",
        app: appRef(app),
        status: license.status,
        label: `Licença ${license.keyPreview}`,
        tokenPreview: license.keyPreview,
        createdAt: license.createdAt.toISOString(),
        expiresAt: iso(license.expiresAt),
        usedAt: iso(license.lastUsedAt),
        metadata: { plan: license.plan, maxDevices: license.maxDevices },
      };
    }
  }

  if (/^[a-f0-9]{32}$/.test(compact)) {
    const anchors = await db
      .select({ anchor: trustAnchors, app: apps })
      .from(trustAnchors)
      .innerJoin(apps, eq(trustAnchors.appId, apps.id))
      .where(eq(trustAnchors.anchorId, compact))
      .limit(1);
    if (anchors.length > 0) {
      const { anchor, app } = anchors[0];
      return {
        kind: "anchor",
        app: appRef(app),
        status: anchor.status,
        label: `Trust anchor ${anchor.anchorId.slice(0, 10)}…`,
        tokenPreview: `${anchor.anchorId.slice(0, 10)}…${anchor.anchorId.slice(-4)}`,
        createdAt: anchor.createdAt.toISOString(),
        expiresAt: null,
        usedAt: iso(anchor.lastSeenAt),
        metadata: {
          trustLevel: anchor.trustLevel,
          securityLevel: anchor.securityLevel,
          packageName: anchor.packageName,
        },
      };
    }

    const leases = await db
      .select({ lease: trustLeases, app: apps })
      .from(trustLeases)
      .innerJoin(apps, eq(trustLeases.appId, apps.id))
      .where(eq(trustLeases.leaseId, compact))
      .limit(1);
    if (leases.length > 0) {
      const { lease, app } = leases[0];
      return {
        kind: "lease",
        app: appRef(app),
        status: lease.status,
        label: `Trust lease ${lease.leaseId.slice(0, 10)}…`,
        tokenPreview: `${lease.leaseId.slice(0, 10)}…${lease.leaseId.slice(-4)}`,
        createdAt: lease.issuedAt.toISOString(),
        expiresAt: lease.expiresAt.toISOString(),
        usedAt: null,
        metadata: {
          trustLevel: lease.trustLevel,
          packageName: lease.packageName,
          version: lease.version,
        },
      };
    }

    const sessions = await db
      .select({ session: shieldSessions, app: apps })
      .from(shieldSessions)
      .innerJoin(apps, eq(shieldSessions.appId, apps.id))
      .where(eq(shieldSessions.sessionId, compact))
      .limit(1);
    if (sessions.length > 0) {
      const { session, app } = sessions[0];
      return {
        kind: "shield_session",
        app: appRef(app),
        status: session.status,
        label: `Shield session ${session.sessionId.slice(0, 10)}…`,
        tokenPreview: `${session.sessionId.slice(0, 10)}…${session.sessionId.slice(-4)}`,
        createdAt: session.createdAt.toISOString(),
        expiresAt: session.expiresAt.toISOString(),
        usedAt: iso(session.lastSeenAt),
        metadata: { risk: session.risk, keyEpoch: session.keyEpoch },
      };
    }
  }

  const appRows = await db
    .select({
      id: apps.id,
      slug: apps.slug,
      name: apps.name,
      status: apps.status,
    })
    .from(apps)
    .where(eq(apps.slug, compact))
    .limit(1);
  if (appRows.length > 0) {
    const app = appRows[0];
    return {
      kind: "app",
      app: appRef(app),
      status: app.status,
      label: app.name,
      tokenPreview: app.slug,
      createdAt: null,
      expiresAt: null,
      usedAt: null,
      metadata: {},
    };
  }

  return null;
}

/**
 * Revoke every runtime entitlement for one app. Licenses and business data are
 * intentionally untouched; the next official client must attest again before
 * receiving a new lease.
 */
export async function recoverAppRuntime(input: {
  appId: number;
  reason?: string | null;
  actor: string;
  consumeToken?: { id: number; ip?: string | null };
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const now = new Date();
  const reason = String(input.reason ?? "emergency_recovery")
    .trim()
    .slice(0, 255);

  const revoked = await db.transaction(async tx => {
    if (input.consumeToken) {
      const [consumed] = await tx
        .update(appRecoveryTokens)
        .set({
          usedAt: now,
          usedFrom: input.consumeToken.ip?.slice(0, 64) ?? null,
        })
        .where(
          and(
            eq(appRecoveryTokens.id, input.consumeToken.id),
            isNull(appRecoveryTokens.usedAt),
            isNull(appRecoveryTokens.revokedAt)
          )
        );
      if (Number(consumed?.affectedRows ?? 0) !== 1) {
        throw new ApiError(
          409,
          "recovery_token_used",
          "This recovery token was already used"
        );
      }
    }

    const [anchors] = await tx
      .update(trustAnchors)
      .set({ status: "revoked", revokedAt: now, revokedReason: reason })
      .where(
        and(
          eq(trustAnchors.appId, input.appId),
          eq(trustAnchors.status, "active")
        )
      );

    const [leases] = await tx
      .update(trustLeases)
      .set({ status: "revoked", revokedAt: now, revokedReason: reason })
      .where(
        and(eq(trustLeases.appId, input.appId), eq(trustLeases.status, "active"))
      );

    const [sessions] = await tx
      .update(shieldSessions)
      .set({ status: "blocked" })
      .where(
        and(
          eq(shieldSessions.appId, input.appId),
          eq(shieldSessions.status, "active")
        )
      );

    return {
      anchors: Number(anchors?.affectedRows ?? 0),
      leases: Number(leases?.affectedRows ?? 0),
      shieldSessions: Number(sessions?.affectedRows ?? 0),
    };
  });

  await logActivity({
    appId: input.appId,
    actor: input.actor,
    action: "recovery.execute",
    entity: "app",
    entityId: input.appId,
    meta: { reason, ...revoked },
  });

  return { revoked, executedAt: now.toISOString(), reason };
}

export async function executeRecoveryToken(input: {
  token: string;
  reason?: string | null;
  ip?: string | null;
}) {
  const token = normalizeRecoveryToken(input.token);
  if (!isRecoveryToken(token)) {
    throw badRequest("Invalid recovery token format");
  }
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const rows = await db
    .select({ token: appRecoveryTokens, app: apps })
    .from(appRecoveryTokens)
    .innerJoin(apps, eq(appRecoveryTokens.appId, apps.id))
    .where(eq(appRecoveryTokens.tokenHash, hashRecoveryToken(token)))
    .limit(1);
  if (rows.length === 0) throw notFound("Recovery token not found");

  const { token: row, app } = rows[0];
  const status = recoveryTokenStatus(row);
  if (status !== "active") {
    throw new ApiError(
      409,
      `recovery_token_${status}`,
      `This recovery token is ${status} and cannot be used`
    );
  }

  const result = await recoverAppRuntime({
    appId: app.id,
    reason: input.reason,
    actor: `recovery-token:${row.tokenPrefix}`,
    consumeToken: { id: row.id, ip: input.ip },
  });

  return {
    ok: true,
    app: appRef(app),
    tokenPrefix: row.tokenPrefix,
    ...result,
  };
}

/**
 * Admin path for tokens that are not one-time recovery tokens (anchor, lease,
 * license, Shield session or app slug). The target must resolve to an app
 * before any revocation happens.
 */
export async function executeRecoveryTarget(input: {
  token: string;
  reason?: string | null;
  actor: string;
}) {
  const target = await lookupRecoveryTarget(input.token);
  if (!target) throw notFound("No app found for this token");
  if (target.kind === "recovery_token") {
    const result = await executeRecoveryToken({
      token: input.token,
      reason: input.reason,
    });
    return { ...result, target };
  }
  const result = await recoverAppRuntime({
    appId: target.app.id,
    reason: input.reason,
    actor: input.actor,
  });
  return { ok: true, target, ...result };
}
