import crypto from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import {
  appShadow,
  shadowSnapshots,
  type App,
  type AppSecurity,
  type ShadowRegionManifest,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import {
  decryptPayload,
  encryptPayload,
  getSecurity,
  issueSessionToken,
  normalizeHwid,
} from "./security";
import { vaultKeyForApp } from "./vault";

export const SHADOW_LIMITS = {
  minRegions: 1,
  maxRegions: 64,
  minBytes: 1,
  maxBytes: 8 * 1024 * 1024,
  minIntervalSec: 60,
  maxIntervalSec: 86_400,
} as const;

export type ShadowRegionInput = {
  name: string;
  size: number;
  sha256: string;
  dataBase64?: string;
};

export type ShadowManifest = {
  regions: ShadowRegionManifest[];
  totalBytes: number;
  checksum: string;
};

export type ShadowComparison = {
  ok: boolean;
  changed: string[];
  missing: string[];
  extra: string[];
  recommendation: "ok" | "restore_baseline" | "accept_current" | "manual_review" | "state_extended";
};

export type ShadowSnapshotMeta = {
  id: number;
  subject: string;
  label: string;
  revision: string;
  status: "baseline" | "candidate" | "archived";
  manifest: ShadowRegionManifest[];
  totalBytes: number;
  regionCount: number;
  checksum: string;
  createdBy: string | null;
  createdAt: string;
  expiresAt: string | null;
};

export type ShadowValidation = ShadowComparison & {
  baseline: ShadowSnapshotMeta | null;
  current: ShadowManifest;
};

const SHA256_HEX = /^[a-f0-9]{64}$/i;

export function normalizeShadowRegion(value: unknown): string {
  return String(value ?? "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/[^A-Za-z0-9._:-]/g, "")
    .slice(0, 80);
}

export function normalizeShadowLabel(value: unknown): string {
  return String(value ?? "").trim().slice(0, 160);
}

export function shadowSubject(appId: number, hwid?: string | null, member?: string | null): string {
  const normalizedHwid = normalizeHwid(hwid);
  const normalizedMember = String(member ?? "").trim().slice(0, 120);
  const identity = normalizedHwid
    ? `hwid:${normalizedHwid}`
    : normalizedMember
      ? `member:${normalizedMember}`
      : "anonymous";
  return crypto.createHash("sha256").update(`${appId}:${identity}`).digest("hex");
}

function parseHash(value: unknown, field: string): string {
  const hash = String(value ?? "").trim().toLowerCase();
  if (!SHA256_HEX.test(hash)) throw badRequest(`${field} must be a SHA-256 hex digest`);
  return hash;
}

function parseSize(value: unknown, field: string): number {
  const size = Number(value);
  if (!Number.isInteger(size) || size < SHADOW_LIMITS.minBytes || size > SHADOW_LIMITS.maxBytes) {
    throw badRequest(`${field} must be an integer between ${SHADOW_LIMITS.minBytes} and ${SHADOW_LIMITS.maxBytes}`);
  }
  return size;
}

/** Build a deterministic manifest. Regions are sorted by name so restore order is stable. */
export function buildShadowManifest(regions: ShadowRegionInput[]): ShadowManifest {
  if (!Array.isArray(regions) || regions.length < SHADOW_LIMITS.minRegions) {
    throw badRequest("At least one region is required");
  }
  if (regions.length > SHADOW_LIMITS.maxRegions) {
    throw badRequest(`A snapshot supports at most ${SHADOW_LIMITS.maxRegions} regions`);
  }
  const seen = new Set<string>();
  const normalized = regions.map(region => {
    const name = normalizeShadowRegion(region.name);
    if (!name) throw badRequest("Every region needs a name");
    if (seen.has(name)) throw badRequest(`Duplicated region: ${name}`);
    seen.add(name);
    return {
      name,
      size: parseSize(region.size, `size of ${name}`),
      sha256: parseHash(region.sha256, `sha256 of ${name}`),
    };
  });
  normalized.sort((left, right) => left.name.localeCompare(right.name));
  const totalBytes = normalized.reduce((sum, region) => sum + region.size, 0);
  if (totalBytes > SHADOW_LIMITS.maxBytes) {
    throw badRequest(`Snapshot exceeds the ${SHADOW_LIMITS.maxBytes} byte limit`);
  }
  const checksum = crypto.createHash("sha256").update(JSON.stringify(normalized)).digest("hex");
  return { regions: normalized, totalBytes, checksum };
}

/** Validate data, recompute hashes and concatenate blocks in manifest order. */
export function encodeShadowPayload(regions: ShadowRegionInput[]): {
  manifest: ShadowManifest;
  payload: Buffer;
} {
  const manifest = buildShadowManifest(regions);
  const byName = new Map(regions.map(region => [normalizeShadowRegion(region.name), region]));
  const parts: Buffer[] = [];
  for (const item of manifest.regions) {
    const source = byName.get(item.name);
    if (!source?.dataBase64) throw badRequest(`Missing data for region ${item.name}`);
    let data: Buffer;
    try {
      data = Buffer.from(source.dataBase64, "base64");
    } catch {
      throw badRequest(`Invalid base64 for region ${item.name}`);
    }
    if (data.length !== item.size) {
      throw badRequest(`Region ${item.name} expected ${item.size} bytes but received ${data.length}`);
    }
    const actual = crypto.createHash("sha256").update(data).digest("hex");
    if (actual !== item.sha256) throw badRequest(`Checksum mismatch for region ${item.name}`);
    parts.push(data);
  }
  return { manifest, payload: Buffer.concat(parts) };
}

export function compareShadowManifests(
  baseline: ShadowRegionManifest[],
  current: ShadowRegionManifest[]
): ShadowComparison {
  const base = new Map(baseline.map(region => [region.name, region]));
  const next = new Map(current.map(region => [region.name, region]));
  const changed: string[] = [];
  const missing: string[] = [];
  const extra: string[] = [];

  for (const [name, region] of base) {
    const candidate = next.get(name);
    if (!candidate) missing.push(name);
    else if (candidate.size !== region.size || candidate.sha256 !== region.sha256) changed.push(name);
  }
  for (const name of next.keys()) {
    if (!base.has(name)) extra.push(name);
  }
  changed.sort();
  missing.sort();
  extra.sort();

  if (changed.length === 0 && missing.length === 0 && extra.length === 0) {
    return { ok: true, changed, missing, extra, recommendation: "ok" };
  }
  if (changed.length === 0 && missing.length === 0) {
    return { ok: true, changed, missing, extra, recommendation: "state_extended" };
  }
  return {
    ok: false,
    changed,
    missing,
    extra,
    recommendation: "manual_review",
  };
}

function snapshotMeta(row: typeof shadowSnapshots.$inferSelect): ShadowSnapshotMeta {
  return {
    id: row.id,
    subject: row.subject,
    label: row.label,
    revision: row.revision,
    status: row.status,
    manifest: row.manifestJson,
    totalBytes: row.totalBytes,
    regionCount: row.regionCount,
    checksum: row.checksum,
    createdBy: row.createdBy,
    createdAt: row.createdAt.toISOString(),
    expiresAt: row.expiresAt?.toISOString() ?? null,
  };
}

export async function getShadowConfig(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const existing = await db.select().from(appShadow).where(eq(appShadow.appId, appId)).limit(1);
  if (existing.length > 0) return existing[0];
  await db
    .insert(appShadow)
    .values({ appId })
    .onDuplicateKeyUpdate({ set: { appId } });
  const created = await db.select().from(appShadow).where(eq(appShadow.appId, appId)).limit(1);
  return created[0];
}

export type ShadowConfigPatch = {
  enabled?: boolean;
  autoSnapshot?: boolean;
  captureOnOpen?: boolean;
  intervalSec?: number;
  maxRegions?: number;
  maxBytes?: number;
  restoreMode?: "manual" | "auto" | "safe";
  conflictPolicy?: "prefer_baseline" | "prefer_current" | "manual";
};

export async function updateShadowConfig(appId: number, patch: ShadowConfigPatch) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await getShadowConfig(appId);

  if (patch.intervalSec !== undefined) {
    if (
      !Number.isInteger(patch.intervalSec) ||
      patch.intervalSec < SHADOW_LIMITS.minIntervalSec ||
      patch.intervalSec > SHADOW_LIMITS.maxIntervalSec
    ) {
      throw badRequest("intervalSec must be between 60 and 86400");
    }
  }
  if (patch.maxRegions !== undefined) {
    if (
      !Number.isInteger(patch.maxRegions) ||
      patch.maxRegions < SHADOW_LIMITS.minRegions ||
      patch.maxRegions > SHADOW_LIMITS.maxRegions
    ) {
      throw badRequest(`maxRegions must be between 1 and ${SHADOW_LIMITS.maxRegions}`);
    }
  }
  if (patch.maxBytes !== undefined) {
    if (
      !Number.isInteger(patch.maxBytes) ||
      patch.maxBytes < 1024 ||
      patch.maxBytes > SHADOW_LIMITS.maxBytes
    ) {
      throw badRequest(`maxBytes must be between 1024 and ${SHADOW_LIMITS.maxBytes}`);
    }
  }

  await db.update(appShadow).set(patch).where(eq(appShadow.appId, appId));
  return getShadowConfig(appId);
}

export async function listShadowSnapshots(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select({
      id: shadowSnapshots.id,
      subject: shadowSnapshots.subject,
      label: shadowSnapshots.label,
      revision: shadowSnapshots.revision,
      status: shadowSnapshots.status,
      manifestJson: shadowSnapshots.manifestJson,
      totalBytes: shadowSnapshots.totalBytes,
      regionCount: shadowSnapshots.regionCount,
      checksum: shadowSnapshots.checksum,
      createdBy: shadowSnapshots.createdBy,
      createdAt: shadowSnapshots.createdAt,
      expiresAt: shadowSnapshots.expiresAt,
    })
    .from(shadowSnapshots)
    .where(eq(shadowSnapshots.appId, appId))
    .orderBy(desc(shadowSnapshots.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
  return rows.map(row => ({
    ...row,
    manifest: row.manifestJson,
    manifestJson: undefined,
    createdAt: row.createdAt.toISOString(),
    expiresAt: row.expiresAt?.toISOString() ?? null,
  }));
}

export async function getShadowSnapshot(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(shadowSnapshots)
    .where(and(eq(shadowSnapshots.appId, appId), eq(shadowSnapshots.id, id)))
    .limit(1);
  if (rows.length === 0) throw notFound("Shadow snapshot not found");
  return rows[0];
}

/**
 * A baseline is meaningful only for the device that captured it: native
 * addresses differ across phones, so comparing two devices would create false
 * drift and a dangerous restore. When `subject` is supplied, resolve the newest
 * baseline for that subject; the app-level pointer is only a panel fallback.
 */
export async function getBaselineSnapshot(appId: number, subject?: string | null) {
  const config = await getShadowConfig(appId);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  if (subject) {
    const rows = await db
      .select()
      .from(shadowSnapshots)
      .where(
        and(
          eq(shadowSnapshots.appId, appId),
          eq(shadowSnapshots.subject, subject),
          eq(shadowSnapshots.status, "baseline")
        )
      )
      .orderBy(desc(shadowSnapshots.createdAt), desc(shadowSnapshots.id))
      .limit(1);
    return rows[0] ?? null;
  }
  if (!config.baselineSnapshotId) return null;
  const snapshot = await db
    .select()
    .from(shadowSnapshots)
    .where(and(eq(shadowSnapshots.appId, appId), eq(shadowSnapshots.id, config.baselineSnapshotId)))
    .limit(1);
  return snapshot[0] ?? null;
}

export async function setShadowBaseline(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const snapshot = await getShadowSnapshot(appId, id);
  await db
    .update(shadowSnapshots)
    .set({ status: "archived" })
    .where(
      and(
        eq(shadowSnapshots.appId, appId),
        eq(shadowSnapshots.subject, snapshot.subject),
        eq(shadowSnapshots.status, "baseline")
      )
    );
  await db.update(shadowSnapshots).set({ status: "baseline" }).where(eq(shadowSnapshots.id, snapshot.id));
  await db.update(appShadow).set({ baselineSnapshotId: snapshot.id }).where(eq(appShadow.appId, appId));
  return snapshotMeta({ ...snapshot, status: "baseline" });
}

export async function removeShadowSnapshot(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const config = await getShadowConfig(appId);
  await db
    .delete(shadowSnapshots)
    .where(and(eq(shadowSnapshots.appId, appId), eq(shadowSnapshots.id, id)));
  if (config.baselineSnapshotId === id) {
    await db.update(appShadow).set({ baselineSnapshotId: null }).where(eq(appShadow.appId, appId));
  }
}

export type CreateShadowSnapshotInput = {
  app: App;
  security: AppSecurity;
  subject: string;
  label?: string;
  regions: ShadowRegionInput[];
  actor?: string;
  setBaseline?: boolean;
  expiresAt?: Date | null;
};

export async function createShadowSnapshot(input: CreateShadowSnapshotInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const config = await getShadowConfig(input.app.id);
  if (!config.enabled) throw badRequest("Shadow State is disabled for this app");
  if (input.regions.length > config.maxRegions) {
    throw badRequest(`This app accepts at most ${config.maxRegions} regions`);
  }
  const { manifest, payload } = encodeShadowPayload(input.regions);
  if (payload.length > config.maxBytes) {
    throw badRequest(`This app accepts at most ${config.maxBytes} bytes per snapshot`);
  }

  const atRestKey = vaultKeyForApp(input.app, input.security);
  const ciphertext = encryptPayload(payload, atRestKey).toString("base64");
  const revision = crypto
    .createHash("sha256")
    .update(`${manifest.checksum}:${Date.now()}:${crypto.randomBytes(8).toString("hex")}`)
    .digest("hex")
    .slice(0, 24);
  const label = normalizeShadowLabel(input.label) || `Snapshot ${new Date().toISOString()}`;
  const baseline = await getBaselineSnapshot(input.app.id, input.subject);
  const status = input.setBaseline || !baseline ? "baseline" : "candidate";

  const result = await db.insert(shadowSnapshots).values({
    appId: input.app.id,
    subject: input.subject,
    label,
    revision,
    status,
    manifestJson: manifest.regions,
    ciphertext,
    totalBytes: manifest.totalBytes,
    regionCount: manifest.regions.length,
    checksum: manifest.checksum,
    createdBy: input.actor?.slice(0, 120) ?? null,
    expiresAt: input.expiresAt ?? null,
  });
  const id = Number(result[0].insertId);
  if (status === "baseline") {
    if (baseline) {
      await db
        .update(shadowSnapshots)
        .set({ status: "archived" })
        .where(
          and(
            eq(shadowSnapshots.appId, input.app.id),
            eq(shadowSnapshots.subject, input.subject),
            eq(shadowSnapshots.status, "baseline")
          )
        );
      await db.update(shadowSnapshots).set({ status: "baseline" }).where(eq(shadowSnapshots.id, id));
    }
    await db.update(appShadow).set({ baselineSnapshotId: id }).where(eq(appShadow.appId, input.app.id));
  }
  const created = await getShadowSnapshot(input.app.id, id);
  return snapshotMeta(created);
}

export async function validateShadowState(
  appId: number,
  currentRegions: ShadowRegionInput[],
  subject?: string | null
): Promise<ShadowValidation> {
  const current = buildShadowManifest(currentRegions);
  const baseline = await getBaselineSnapshot(appId, subject);
  if (!baseline) {
    return {
      ok: false,
      changed: [],
      missing: [],
      extra: [],
      recommendation: "manual_review",
      baseline: null,
      current,
    };
  }
  const comparison = compareShadowManifests(baseline.manifestJson, current.regions);
  const config = await getShadowConfig(appId);
  let recommendation = comparison.recommendation;
  if (!comparison.ok) {
    recommendation =
      config.conflictPolicy === "prefer_baseline"
        ? "restore_baseline"
        : config.conflictPolicy === "prefer_current"
          ? "accept_current"
          : "manual_review";
  }
  return { ...comparison, recommendation, baseline: snapshotMeta(baseline), current };
}

export function shadowSessionKey(sessionKey: string, snapshotId: number, revision: string): Buffer {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(sessionKey, "base64url"))
    .update(`shadow:${snapshotId}:${revision}`)
    .digest();
}

export async function openShadowState(
  app: App,
  hwid: string | null,
  member?: string | null
) {
  const config = await getShadowConfig(app.id);
  const security = await getSecurity(app.id);
  const subject = shadowSubject(app.id, hwid, member);
  const baseline = await getBaselineSnapshot(app.id, subject);
  const session = issueSessionToken(app, security, hwid, 900);
  return {
    subject,
    config: {
      enabled: config.enabled,
      autoSnapshot: config.autoSnapshot,
      captureOnOpen: config.captureOnOpen,
      intervalSec: config.intervalSec,
      maxRegions: config.maxRegions,
      maxBytes: config.maxBytes,
      restoreMode: config.restoreMode,
      conflictPolicy: config.conflictPolicy,
    },
    baseline: baseline ? snapshotMeta(baseline) : null,
    token: session.token,
    expiresAt: session.expiresAt,
    captureNonce: crypto.randomBytes(16).toString("hex"),
    serverTime: new Date().toISOString(),
  };
}

export async function restoreShadowSnapshot(
  app: App,
  security: AppSecurity,
  snapshot: typeof shadowSnapshots.$inferSelect,
  hwid: string | null
) {
  const atRestKey = vaultKeyForApp(app, security);
  let payload: Buffer;
  try {
    payload = decryptPayload(Buffer.from(snapshot.ciphertext, "base64"), atRestKey);
  } catch {
    throw badRequest("Unable to decrypt this shadow snapshot; check the vault master key");
  }
  const session = issueSessionToken(app, security, hwid, 600);
  const sessionKey = shadowSessionKey(session.sessionKey, snapshot.id, snapshot.revision);
  const envelope = encryptPayload(payload, sessionKey).toString("base64");
  payload.fill(0);
  sessionKey.fill(0);
  return {
    token: session.token,
    expiresAt: session.expiresAt,
    snapshot: snapshotMeta(snapshot),
    envelope,
    protection: "aes-256-gcm" as const,
  };
}

export { snapshotMeta };
