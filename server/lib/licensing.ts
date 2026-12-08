import crypto from "node:crypto";
import {
  and,
  desc,
  eq,
  gt,
  inArray,
  isNull,
  like,
  lte,
  or,
  sql,
} from "drizzle-orm";
import {
  licenseDevices,
  licenses,
  type App,
  type License,
  type LicenseDevice,
} from "../../drizzle/schema";
import { ENV } from "../_core/env";
import { getDb } from "../db";
import { logActivity } from "./audit";
import { ApiError, badRequest, forbidden, notFound } from "./http-error";
import { decryptPayload, encryptPayload, normalizeHwid } from "./security";

export const LICENSE_KEY_PREFIX = "CyberPlague";
export const LICENSE_KEY_HEADER = "x-cyber-plague-license";
const KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const KEY_GROUP = 4;
const KEY_GROUPS = 2;
// Formato anterior (CYBER-PLAGUE-XXX-XXX). Mantido na normalização para que
// keys já emitidas continuem gerando o mesmo hash depois da troca de branding.
const PREVIOUS_LICENSE_KEY_PREFIX = "CYBER-PLAGUE";
const PREVIOUS_KEY_GROUP = 3;
const PREVIOUS_KEY_GROUPS = 2;
// Formatos legados (CYBER e NEXO). Nunca são gerados; só são aceitos para
// preservar licenças já emitidas.
const LEGACY_LICENSE_KEY_PREFIX = "CYBER";
const LEGACY_NEXO_KEY_PREFIX = "NEXO";
const LEGACY_KEY_GROUP = 5;
const LEGACY_KEY_GROUPS = 4;
const DAY_MS = 24 * 60 * 60 * 1000;

const LICENSE_KEY_PATTERN =
  /^(?:CyberPlague-[A-Z0-9]{4}-[A-Z0-9]{4}|CYBER-PLAGUE-[A-Z0-9]{3}-[A-Z0-9]{3}|(?:CYBER|NEXO)(?:-[A-Z0-9]{5}){4})$/i;

export type LicenseEffectiveStatus = "active" | "blocked" | "revoked" | "expired";
export type LicenseDeviceStatus = "active" | "blocked" | "revoked";

export type CreateLicenseInput = {
  appId: number;
  label: string;
  plan?: string;
  durationDays?: number | null;
  maxDevices?: number;
  quantity?: number;
  notes?: string | null;
  metadata?: Record<string, unknown> | null;
  createdBy?: string | null;
};

export type UpdateLicenseInput = {
  status?: LicenseEffectiveStatus;
  label?: string;
  plan?: string;
  maxDevices?: number;
  expiresAt?: Date | null;
  notes?: string | null;
};

export type LicenseListOptions = {
  status?: LicenseEffectiveStatus | "all";
  q?: string;
  limit?: number;
  offset?: number;
};

export type ActivationInput = {
  key: string;
  hwid: string;
  deviceLabel?: string | null;
  model?: string | null;
  manufacturer?: string | null;
  osVersion?: string | null;
  appVersion?: string | null;
  metadata?: Record<string, unknown> | null;
};

function cipherKey(): Buffer {
  const master = ENV.masterKey;
  if (!master) {
    throw new ApiError(
      503,
      "license_key_unavailable",
      "CYBER_PLAGUE_MASTER_KEY is required to store and reveal license keys."
    );
  }
  return crypto.createHmac("sha256", master).update("cyberplague:license:v1").digest();
}

export function normalizeLicenseKey(value: unknown): string {
  const raw = String(value ?? "").trim();
  if (!raw) return "";
  const compact = raw.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  const prefix = LICENSE_KEY_PREFIX.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (compact.length === prefix.length + KEY_GROUP * KEY_GROUPS && compact.startsWith(prefix)) {
    const body = compact.slice(prefix.length);
    const groups = body.match(new RegExp(`.{1,${KEY_GROUP}}`, "g")) ?? [];
    return `${LICENSE_KEY_PREFIX}-${groups.join("-")}`;
  }
  const previousPrefix = PREVIOUS_LICENSE_KEY_PREFIX.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (
    compact.length ===
      previousPrefix.length + PREVIOUS_KEY_GROUP * PREVIOUS_KEY_GROUPS &&
    compact.startsWith(previousPrefix)
  ) {
    const body = compact.slice(previousPrefix.length);
    const groups = body.match(new RegExp(`.{1,${PREVIOUS_KEY_GROUP}}`, "g")) ?? [];
    return `${PREVIOUS_LICENSE_KEY_PREFIX}-${groups.join("-")}`;
  }
  const legacyPrefix = LEGACY_LICENSE_KEY_PREFIX.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (
    compact.length === legacyPrefix.length + LEGACY_KEY_GROUP * LEGACY_KEY_GROUPS &&
    compact.startsWith(legacyPrefix)
  ) {
    const body = compact.slice(legacyPrefix.length);
    const groups = body.match(new RegExp(`.{1,${LEGACY_KEY_GROUP}}`, "g")) ?? [];
    return `${LEGACY_LICENSE_KEY_PREFIX}-${groups.join("-")}`;
  }
  const legacyNexoPrefix = LEGACY_NEXO_KEY_PREFIX.replace(/[^A-Za-z0-9]/g, "").toUpperCase();
  if (
    compact.length ===
      legacyNexoPrefix.length + LEGACY_KEY_GROUP * LEGACY_KEY_GROUPS &&
    compact.startsWith(legacyNexoPrefix)
  ) {
    const body = compact.slice(legacyNexoPrefix.length);
    const groups = body.match(new RegExp(`.{1,${LEGACY_KEY_GROUP}}`, "g")) ?? [];
    return `${LEGACY_NEXO_KEY_PREFIX}-${groups.join("-")}`;
  }
  return raw.toUpperCase().replace(/\s+/g, "");
}

export function isValidLicenseKeyFormat(value: unknown): boolean {
  const normalized = normalizeLicenseKey(value);
  return Boolean(normalized) && LICENSE_KEY_PATTERN.test(normalized);
}

export function hashLicenseKey(key: string): string {
  return crypto.createHash("sha256").update(normalizeLicenseKey(key), "utf8").digest("hex");
}

export function encryptLicenseKey(key: string): string {
  return encryptPayload(Buffer.from(normalizeLicenseKey(key), "utf8"), cipherKey()).toString("base64");
}

export function decryptLicenseKey(ciphertext: string): string {
  return decryptPayload(Buffer.from(ciphertext, "base64"), cipherKey()).toString("utf8");
}

function keyPreview(key: string): string {
  const normalized = normalizeLicenseKey(key);
  return `${normalized.slice(0, 15)}…${normalized.slice(-4)}`;
}

export function generateLicenseKey(): string {
  const groups: string[] = [];
  for (let group = 0; group < KEY_GROUPS; group += 1) {
    let value = "";
    for (let index = 0; index < KEY_GROUP; index += 1) {
      value += KEY_ALPHABET[crypto.randomInt(0, KEY_ALPHABET.length)];
    }
    groups.push(value);
  }
  return `${LICENSE_KEY_PREFIX}-${groups.join("-")}`;
}

export function effectiveLicenseStatus(
  license: Pick<License, "status" | "expiresAt">,
  now = new Date()
): LicenseEffectiveStatus {
  if (license.status !== "active") return license.status;
  if (license.expiresAt && license.expiresAt.getTime() <= now.getTime()) return "expired";
  return "active";
}

export function licenseDeviceHash(appId: number, hwid: unknown): string {
  const normalized = normalizeHwid(hwid);
  if (!normalized) throw badRequest("A valid hwid is required");
  const secret = ENV.masterKey;
  if (!secret) {
    throw new ApiError(503, "license_key_unavailable", "CYBER_PLAGUE_MASTER_KEY is not configured.");
  }
  return crypto
    .createHmac("sha256", secret)
    .update(`cyberplague:license-device:v1:${appId}:${normalized}`)
    .digest("hex");
}

function durationDays(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 3650) {
    throw badRequest("durationDays must be null (lifetime) or an integer between 1 and 3650");
  }
  return parsed;
}

function maxDevices(value: unknown): number {
  const parsed = Number(value ?? 1);
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 10_000) {
    throw badRequest("maxDevices must be an integer between 1 and 10000");
  }
  return parsed;
}

function safeMetadata(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

export async function createLicenses(input: CreateLicenseInput): Promise<License[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const quantity = Math.min(500, Math.max(1, Math.floor(Number(input.quantity) || 1)));
  const duration = durationDays(input.durationDays);
  const limit = maxDevices(input.maxDevices);
  const label = String(input.label ?? "").trim().slice(0, 160);
  if (!label) throw badRequest("label is required");
  const plan = String(input.plan ?? "standard").trim().slice(0, 40) || "standard";
  const now = new Date();
  const expiresAt = duration ? new Date(now.getTime() + duration * DAY_MS) : null;
  const rows = Array.from({ length: quantity }, () => {
    const key = generateLicenseKey();
    return {
      appId: input.appId,
      keyHash: hashLicenseKey(key),
      keyCiphertext: encryptLicenseKey(key),
      keyPreview: keyPreview(key),
      label,
      plan,
      durationDays: duration,
      maxDevices: limit,
      startsAt: now,
      expiresAt,
      createdBy: input.createdBy?.slice(0, 120) ?? null,
      notes: input.notes?.trim().slice(0, 255) || null,
      metadataJson: safeMetadata(input.metadata),
    } satisfies typeof licenses.$inferInsert;
  });
  await db.insert(licenses).values(rows);
  const hashes = rows.map(row => row.keyHash);
  const created = await db.select().from(licenses).where(inArray(licenses.keyHash, hashes));
  await logActivity({
    appId: input.appId,
    actor: input.createdBy || "system",
    action: "license.create",
    entity: "license",
    entityId: created[0]?.id ?? null,
    meta: {
      quantity,
      firstLicenseId: created[0]?.id ?? null,
      lastLicenseId: created.at(-1)?.id ?? null,
      plan,
      durationDays: duration,
      maxDevices: limit,
    },
  });
  return created.sort((a, b) => b.id - a.id);
}

type LicenseWithUsage = License & {
  key: string | null;
  effectiveStatus: LicenseEffectiveStatus;
  devicesUsed: number;
  devicesTotal: number;
};

function withUsage(license: License, usage?: { active: number; total: number }): LicenseWithUsage {
  let key: string | null = null;
  try {
    key = decryptLicenseKey(license.keyCiphertext);
  } catch {
    key = null;
  }
  return {
    ...license,
    key,
    effectiveStatus: effectiveLicenseStatus(license),
    devicesUsed: Number(usage?.active ?? 0),
    devicesTotal: Number(usage?.total ?? 0),
  };
}

export async function listLicenses(appId: number, options: LicenseListOptions = {}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const limit = Math.min(200, Math.max(1, Math.floor(Number(options.limit) || 50)));
  const offset = Math.max(0, Math.floor(Number(options.offset) || 0));
  const now = new Date();
  const filters = [eq(licenses.appId, appId)];
  const status = options.status ?? "all";
  if (status === "active") {
    filters.push(eq(licenses.status, "active"));
    filters.push(or(isNull(licenses.expiresAt), gt(licenses.expiresAt, now))!);
  } else if (status === "expired") {
    filters.push(eq(licenses.status, "active"));
    filters.push(lte(licenses.expiresAt, now));
  } else if (status === "blocked" || status === "revoked") {
    filters.push(eq(licenses.status, status));
  }
  const q = String(options.q ?? "").trim();
  if (q) {
    const pattern = `%${q.replace(/[%_]/g, "\\$&")}%`;
    filters.push(
      or(like(licenses.label, pattern), like(licenses.keyPreview, pattern), like(licenses.notes, pattern))!
    );
  }
  const where = and(...filters);
  const [countRow] = await db
    .select({ count: sql<number>`count(*)` })
    .from(licenses)
    .where(where);
  const rows = await db
    .select()
    .from(licenses)
    .where(where)
    .orderBy(desc(licenses.createdAt))
    .limit(limit)
    .offset(offset);
  const ids = rows.map(row => row.id);
  const usageRows = ids.length
    ? await db
        .select({
          licenseId: licenseDevices.licenseId,
          active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
          total: sql<number>`count(*)`,
        })
        .from(licenseDevices)
        .where(inArray(licenseDevices.licenseId, ids))
        .groupBy(licenseDevices.licenseId)
    : [];
  const usage = new Map(usageRows.map(row => [row.licenseId, row]));
  return {
    items: rows.map(row => withUsage(row, usage.get(row.id))),
    total: Number(countRow?.count ?? 0),
    limit,
    offset,
  };
}

export async function getLicense(appId: number, licenseId: number): Promise<LicenseWithUsage> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(licenses)
    .where(and(eq(licenses.appId, appId), eq(licenses.id, licenseId)))
    .limit(1);
  if (rows.length === 0) throw notFound("License not found");
  const [usage] = await db
    .select({
      active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
      total: sql<number>`count(*)`,
    })
    .from(licenseDevices)
    .where(eq(licenseDevices.licenseId, licenseId));
  return withUsage(rows[0], usage);
}

export async function updateLicense(
  appId: number,
  licenseId: number,
  patch: UpdateLicenseInput,
  actor: string
): Promise<LicenseWithUsage> {
  const current = await getLicense(appId, licenseId);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const nextMax = patch.maxDevices !== undefined ? maxDevices(patch.maxDevices) : current.maxDevices;
  if (nextMax < current.devicesUsed) {
    throw badRequest(
      `maxDevices cannot be lower than the ${current.devicesUsed} active device(s) on this license`
    );
  }
  const nextExpiresAt = patch.expiresAt !== undefined ? patch.expiresAt : current.expiresAt;
  if (patch.status === "active" && nextExpiresAt && nextExpiresAt.getTime() <= Date.now()) {
    throw badRequest("Set a future expiresAt before reactivating an expired license");
  }
  const values: Partial<typeof licenses.$inferInsert> = {
    ...(patch.status !== undefined && patch.status !== "expired" ? { status: patch.status } : {}),
    ...(patch.label !== undefined ? { label: patch.label.trim().slice(0, 160) || current.label } : {}),
    ...(patch.plan !== undefined ? { plan: patch.plan.trim().slice(0, 40) || "standard" } : {}),
    ...(patch.maxDevices !== undefined ? { maxDevices: nextMax } : {}),
    ...(patch.expiresAt !== undefined ? { expiresAt: patch.expiresAt } : {}),
    ...(patch.notes !== undefined ? { notes: patch.notes?.trim().slice(0, 255) || null } : {}),
  };
  if (Object.keys(values).length > 0) {
    await db
      .update(licenses)
      .set(values)
      .where(and(eq(licenses.appId, appId), eq(licenses.id, licenseId)));
  }
  await logActivity({
    appId,
    actor,
    action: "license.update",
    entity: "license",
    entityId: licenseId,
    meta: {
      status: patch.status ?? current.status,
      maxDevices: nextMax,
      label: patch.label ?? current.label,
    },
  });
  return getLicense(appId, licenseId);
}

export async function listLicenseDevices(appId: number, licenseId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await getLicense(appId, licenseId);
  return db
    .select()
    .from(licenseDevices)
    .where(and(eq(licenseDevices.appId, appId), eq(licenseDevices.licenseId, licenseId)))
    .orderBy(desc(licenseDevices.lastSeenAt))
    .limit(1000);
}

export async function setLicenseDeviceStatus(
  appId: number,
  licenseId: number,
  deviceId: number,
  status: LicenseDeviceStatus,
  actor: string
) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const license = await getLicense(appId, licenseId);
  const rows = await db
    .select()
    .from(licenseDevices)
    .where(
      and(
        eq(licenseDevices.id, deviceId),
        eq(licenseDevices.appId, appId),
        eq(licenseDevices.licenseId, licenseId)
      )
    )
    .limit(1);
  if (rows.length === 0) throw notFound("Device not found");
  if (status === "active" && rows[0].status !== "active" && license.devicesUsed >= license.maxDevices) {
    throw badRequest("Device limit reached; increase maxDevices before reactivating this device");
  }
  await db
    .update(licenseDevices)
    .set({ status, lastSeenAt: new Date() })
    .where(eq(licenseDevices.id, deviceId));
  await logActivity({
    appId,
    actor,
    action: status === "active" ? "license.device.unblock" : "license.device.block",
    entity: "license_device",
    entityId: deviceId,
    meta: { licenseId, status, model: rows[0].model },
  });
  return db.select().from(licenseDevices).where(eq(licenseDevices.id, deviceId)).limit(1);
}

export async function removeLicenseDevice(
  appId: number,
  licenseId: number,
  deviceId: number,
  actor: string
) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await getLicense(appId, licenseId);
  const rows = await db
    .select()
    .from(licenseDevices)
    .where(
      and(
        eq(licenseDevices.id, deviceId),
        eq(licenseDevices.appId, appId),
        eq(licenseDevices.licenseId, licenseId)
      )
    )
    .limit(1);
  if (rows.length === 0) throw notFound("Device not found");
  await db.delete(licenseDevices).where(eq(licenseDevices.id, deviceId));
  await logActivity({
    appId,
    actor,
    action: "license.device.remove",
    entity: "license_device",
    entityId: deviceId,
    meta: { licenseId, model: rows[0].model },
  });
  return { ok: true };
}

export async function licenseStats(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const now = new Date();
  const [licenseCounts] = await db
    .select({
      total: sql<number>`count(*)`,
      active: sql<number>`sum(case when ${licenses.status} = 'active' and (${licenses.expiresAt} is null or ${licenses.expiresAt} > ${now}) then 1 else 0 end)`,
      blocked: sql<number>`sum(case when ${licenses.status} = 'blocked' then 1 else 0 end)`,
      expired: sql<number>`sum(case when ${licenses.status} = 'active' and ${licenses.expiresAt} is not null and ${licenses.expiresAt} <= ${now} then 1 else 0 end)`,
    })
    .from(licenses)
    .where(eq(licenses.appId, appId));
  const [deviceCounts] = await db
    .select({
      active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
      blocked: sql<number>`sum(case when ${licenseDevices.status} = 'blocked' then 1 else 0 end)`,
    })
    .from(licenseDevices)
    .where(eq(licenseDevices.appId, appId));
  const soon = new Date(now.getTime() + 7 * DAY_MS);
  const [expiring] = await db
    .select({ count: sql<number>`count(*)` })
    .from(licenses)
    .where(
      and(
        eq(licenses.appId, appId),
        eq(licenses.status, "active"),
        gt(licenses.expiresAt, now),
        lte(licenses.expiresAt, soon)
      )
    );
  return {
    total: Number(licenseCounts?.total ?? 0),
    active: Number(licenseCounts?.active ?? 0),
    blocked: Number(licenseCounts?.blocked ?? 0),
    expired: Number(licenseCounts?.expired ?? 0),
    devicesActive: Number(deviceCounts?.active ?? 0),
    devicesBlocked: Number(deviceCounts?.blocked ?? 0),
    expiringSoon: Number(expiring?.count ?? 0),
  };
}

function licenseError(code: string, message: string): ApiError {
  return new ApiError(403, code, message);
}

export type LicenseInspection = {
  valid: boolean;
  reason: string | null;
  license: {
    id: number;
    label: string;
    plan: string;
    status: LicenseEffectiveStatus;
    startsAt: string;
    expiresAt: string | null;
    maxDevices: number;
  } | null;
  device: {
    id: number;
    label: string | null;
    model: string | null;
    manufacturer: string | null;
    osVersion: string | null;
    appVersion: string | null;
    status: LicenseDeviceStatus;
    firstSeenAt: string;
    lastSeenAt: string;
  } | null;
  devicesUsed: number;
  remainingDevices: number;
};

export async function inspectLicense(
  app: App,
  key: string | null | undefined,
  hwid: string | null | undefined,
  options: { touch?: boolean } = {}
): Promise<LicenseInspection> {
  const empty = (reason: string): LicenseInspection => ({
    valid: false,
    reason,
    license: null,
    device: null,
    devicesUsed: 0,
    remainingDevices: 0,
  });
  const normalizedKey = normalizeLicenseKey(key);
  if (!normalizedKey) return empty("license_required");
  if (!isValidLicenseKeyFormat(normalizedKey)) return empty("invalid_license");
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(licenses)
    .where(and(eq(licenses.appId, app.id), eq(licenses.keyHash, hashLicenseKey(normalizedKey))))
    .limit(1);
  if (rows.length === 0) return empty("invalid_license");
  const license = rows[0];
  const status = effectiveLicenseStatus(license);
  if (status !== "active") return empty(`license_${status}`);
  const normalizedHwid = normalizeHwid(hwid);
  if (!normalizedHwid) return empty("device_required");
  const deviceHash = licenseDeviceHash(app.id, normalizedHwid);
  const deviceRows = await db
    .select()
    .from(licenseDevices)
    .where(
      and(
        eq(licenseDevices.licenseId, license.id),
        eq(licenseDevices.appId, app.id),
        eq(licenseDevices.deviceHash, deviceHash)
      )
    )
    .limit(1);
  if (deviceRows.length === 0) {
    const [usage] = await db
      .select({
        active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
      })
      .from(licenseDevices)
      .where(eq(licenseDevices.licenseId, license.id));
    const used = Number(usage?.active ?? 0);
    return {
      ...empty("device_not_activated"),
      license: {
        id: license.id,
        label: license.label,
        plan: license.plan,
        status,
        startsAt: license.startsAt.toISOString(),
        expiresAt: license.expiresAt?.toISOString() ?? null,
        maxDevices: license.maxDevices,
      },
      devicesUsed: used,
      remainingDevices: Math.max(0, license.maxDevices - used),
    };
  }
  const device = deviceRows[0];
  if (device.status !== "active") {
    return {
      ...empty(`device_${device.status}`),
      license: {
        id: license.id,
        label: license.label,
        plan: license.plan,
        status,
        startsAt: license.startsAt.toISOString(),
        expiresAt: license.expiresAt?.toISOString() ?? null,
        maxDevices: license.maxDevices,
      },
      device: {
        id: device.id,
        label: device.deviceLabel,
        model: device.model,
        manufacturer: device.manufacturer,
        osVersion: device.osVersion,
        appVersion: device.appVersion,
        status: device.status,
        firstSeenAt: device.firstSeenAt.toISOString(),
        lastSeenAt: device.lastSeenAt.toISOString(),
      },
    };
  }
  const [usage] = await db
    .select({
      active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
    })
    .from(licenseDevices)
    .where(eq(licenseDevices.licenseId, license.id));
  const used = Number(usage?.active ?? 1);
  if (options.touch !== false) {
    const now = new Date();
    await Promise.all([
      db
        .update(licenseDevices)
        .set({ lastSeenAt: now, appVersion: device.appVersion })
        .where(eq(licenseDevices.id, device.id)),
      db.update(licenses).set({ lastUsedAt: now }).where(eq(licenses.id, license.id)),
    ]);
  }
  return {
    valid: true,
    reason: null,
    license: {
      id: license.id,
      label: license.label,
      plan: license.plan,
      status,
      startsAt: license.startsAt.toISOString(),
      expiresAt: license.expiresAt?.toISOString() ?? null,
      maxDevices: license.maxDevices,
    },
    device: {
      id: device.id,
      label: device.deviceLabel,
      model: device.model,
      manufacturer: device.manufacturer,
      osVersion: device.osVersion,
      appVersion: device.appVersion,
      status: device.status,
      firstSeenAt: device.firstSeenAt.toISOString(),
      lastSeenAt: device.lastSeenAt.toISOString(),
    },
    devicesUsed: used,
    remainingDevices: Math.max(0, license.maxDevices - used),
  };
}

const REASON_MESSAGES: Record<string, string> = {
  license_required: "É necessário informar uma chave de licença para este aplicativo.",
  invalid_license: "Chave de licença inválida.",
  license_blocked: "Esta licença está bloqueada.",
  license_revoked: "Esta licença foi revogada.",
  license_expired: "Esta licença expirou.",
  device_required: "Informe um HWID válido.",
  device_not_activated: "Este dispositivo não está ativado para esta licença.",
  device_blocked: "Este dispositivo está bloqueado.",
  device_revoked: "Este dispositivo foi revogado.",
};

export async function assertLicenseForHeartbeat(
  app: App,
  key: string | null | undefined,
  hwid: string | null | undefined
): Promise<LicenseInspection> {
  const result = await inspectLicense(app, key, hwid);
  if (!result.valid) {
    throw licenseError(result.reason ?? "invalid_license", REASON_MESSAGES[result.reason ?? ""] ?? "Invalid license");
  }
  return result;
}

export async function activateLicense(app: App, input: ActivationInput) {
  const normalizedKey = normalizeLicenseKey(input.key);
  if (!normalizedKey) throw badRequest("key is required");
  if (!isValidLicenseKeyFormat(normalizedKey)) {
    throw licenseError("invalid_license", REASON_MESSAGES.invalid_license);
  }
  const normalizedHwid = normalizeHwid(input.hwid);
  if (!normalizedHwid) throw badRequest("hwid is required");
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const deviceHash = licenseDeviceHash(app.id, normalizedHwid);
  const now = new Date();
  const result = await db.transaction(async tx => {
    const rows = await tx
      .select()
      .from(licenses)
      .where(and(eq(licenses.appId, app.id), eq(licenses.keyHash, hashLicenseKey(normalizedKey))))
      .for("update")
      .limit(1);
    if (rows.length === 0) throw licenseError("invalid_license", REASON_MESSAGES.invalid_license);
    const license = rows[0];
    const status = effectiveLicenseStatus(license, now);
    if (status !== "active") {
      throw licenseError(`license_${status}`, REASON_MESSAGES[`license_${status}`] ?? "License is not active");
    }
    const existing = await tx
      .select()
      .from(licenseDevices)
      .where(and(eq(licenseDevices.licenseId, license.id), eq(licenseDevices.deviceHash, deviceHash)))
      .for("update")
      .limit(1);
    if (existing.length > 0) {
      if (existing[0].status !== "active") {
        throw licenseError(
          `device_${existing[0].status}`,
          REASON_MESSAGES[`device_${existing[0].status}`] ?? "Device is not active"
        );
      }
      const [usage] = await tx
        .select({
          active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
        })
        .from(licenseDevices)
        .where(eq(licenseDevices.licenseId, license.id));
      const used = Number(usage?.active ?? 1);
      const updated = await tx
        .update(licenseDevices)
        .set({
          deviceLabel: input.deviceLabel?.trim().slice(0, 160) || existing[0].deviceLabel,
          model: input.model?.trim().slice(0, 120) || existing[0].model,
          manufacturer: input.manufacturer?.trim().slice(0, 120) || existing[0].manufacturer,
          osVersion: input.osVersion?.trim().slice(0, 80) || existing[0].osVersion,
          appVersion: input.appVersion?.trim().slice(0, 40) || existing[0].appVersion,
          lastSeenAt: now,
          metadataJson: safeMetadata(input.metadata) ?? existing[0].metadataJson,
        })
        .where(eq(licenseDevices.id, existing[0].id));
      await tx.update(licenses).set({ lastUsedAt: now }).where(eq(licenses.id, license.id));
      const refreshed = await tx.select().from(licenseDevices).where(eq(licenseDevices.id, existing[0].id)).limit(1);
      return {
        license,
        device: refreshed[0] ?? existing[0],
        devicesUsed: used,
        remainingDevices: Math.max(0, license.maxDevices - used),
      };
    }
    const [usage] = await tx
      .select({
        active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
      })
      .from(licenseDevices)
      .where(eq(licenseDevices.licenseId, license.id));
    const used = Number(usage?.active ?? 0);
    if (used >= license.maxDevices) {
      throw new ApiError(
        403,
        "device_limit_reached",
        `This license already uses ${used} of ${license.maxDevices} device(s).`
      );
    }
    await tx.insert(licenseDevices).values({
      appId: app.id,
      licenseId: license.id,
      deviceHash,
      deviceLabel: input.deviceLabel?.trim().slice(0, 160) || null,
      model: input.model?.trim().slice(0, 120) || null,
      manufacturer: input.manufacturer?.trim().slice(0, 120) || null,
      osVersion: input.osVersion?.trim().slice(0, 80) || null,
      appVersion: input.appVersion?.trim().slice(0, 40) || null,
      status: "active",
      firstSeenAt: now,
      lastSeenAt: now,
      metadataJson: safeMetadata(input.metadata),
    });
    const created = await tx
      .select()
      .from(licenseDevices)
      .where(and(eq(licenseDevices.licenseId, license.id), eq(licenseDevices.deviceHash, deviceHash)))
      .limit(1);
    await tx.update(licenses).set({ lastUsedAt: now }).where(eq(licenses.id, license.id));
    return {
      license,
      device: created[0],
      devicesUsed: used + 1,
      remainingDevices: Math.max(0, license.maxDevices - used - 1),
    };
  });
  await logActivity({
    appId: app.id,
    actor: `app:${app.slug}`,
    action: "license.activate",
    entity: "license",
    entityId: result.license.id,
    meta: { deviceId: result.device?.id, model: result.device?.model, devicesUsed: result.devicesUsed },
  });
  return {
    valid: true,
    keyPreview: result.license.keyPreview,
    license: {
      id: result.license.id,
      label: result.license.label,
      plan: result.license.plan,
      status: effectiveLicenseStatus(result.license),
      startsAt: result.license.startsAt.toISOString(),
      expiresAt: result.license.expiresAt?.toISOString() ?? null,
      maxDevices: result.license.maxDevices,
    },
    device: result.device
      ? {
          id: result.device.id,
          label: result.device.deviceLabel,
          model: result.device.model,
          manufacturer: result.device.manufacturer,
          osVersion: result.device.osVersion,
          appVersion: result.device.appVersion,
          status: result.device.status,
          firstSeenAt: result.device.firstSeenAt.toISOString(),
          lastSeenAt: result.device.lastSeenAt.toISOString(),
        }
      : null,
    devicesUsed: result.devicesUsed,
    remainingDevices: result.remainingDevices,
  };
}

export async function validateLicense(app: App, key: string, hwid: string) {
  return inspectLicense(app, key, hwid);
}

export async function deactivateLicense(app: App, key: string, hwid: string) {
  const normalizedKey = normalizeLicenseKey(key);
  if (!normalizedKey) throw badRequest("key is required");
  if (!isValidLicenseKeyFormat(normalizedKey)) {
    throw licenseError("invalid_license", REASON_MESSAGES.invalid_license);
  }
  const normalizedHwid = normalizeHwid(hwid);
  if (!normalizedHwid) throw badRequest("hwid is required");
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(licenses)
    .where(and(eq(licenses.appId, app.id), eq(licenses.keyHash, hashLicenseKey(normalizedKey))))
    .limit(1);
  if (rows.length === 0) throw notFound("License not found");
  const deviceHash = licenseDeviceHash(app.id, normalizedHwid);
  await db
    .delete(licenseDevices)
    .where(and(eq(licenseDevices.licenseId, rows[0].id), eq(licenseDevices.deviceHash, deviceHash)));
  await logActivity({
    appId: app.id,
    actor: `app:${app.slug}`,
    action: "license.deactivate",
    entity: "license",
    entityId: rows[0].id,
    meta: { deviceHash: deviceHash.slice(0, 12) },
  });
  return { ok: true, licenseId: rows[0].id };
}

/** Small helper for future per-license scopes without exposing key material. */
export async function licenseById(appId: number, licenseId: number): Promise<License | null> {
  const db = await getDb();
  if (!db) return null;
  const rows = await db
    .select()
    .from(licenses)
    .where(and(eq(licenses.appId, appId), eq(licenses.id, licenseId)))
    .limit(1);
  return rows[0] ?? null;
}
