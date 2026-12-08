import crypto from "node:crypto";
import { and, asc, desc, eq, gte, like, or, sql } from "drizzle-orm";
import {
  capabilityEvents,
  runtimeCapabilities,
  type App,
  type CapabilityEvent,
  type RuntimeCapability,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

export const CAPABILITY_SCHEMA = "cyberplague.runtime.manifest.v1";

export const CAPABILITY_STATUSES = [
  "active",
  "deprecated",
  "disabled",
] as const;
export type CapabilityStatus = (typeof CAPABILITY_STATUSES)[number];

export const CAPABILITY_EVENT_STATUSES = [
  "resolved",
  "fallback",
  "missing",
  "abi_mismatch",
  "platform_mismatch",
  "version_mismatch",
  "disabled",
  "manifest_error",
] as const;
export type CapabilityEventStatus = (typeof CAPABILITY_EVENT_STATUSES)[number];

export type CapabilityReason =
  | "ok"
  | "disabled"
  | "platform_mismatch"
  | "version_mismatch"
  | "abi_mismatch";

export type CapabilityMeta = {
  id: number;
  key: string;
  name: string;
  description: string | null;
  category: string;
  abiVersion: string;
  status: CapabilityStatus;
  platforms: string[];
  minAppVersion: string | null;
  maxAppVersion: string | null;
  paramsSchema: Record<string, unknown> | null;
  fallback: unknown;
  metadata: Record<string, unknown> | null;
  version: number;
  createdAt: string;
  updatedAt: string;
};

export type CapabilityManifestContext = {
  platform?: string | null;
  appVersion?: string | null;
  buildId?: string | null;
  abiVersion?: string | null;
};

export type CapabilityDescriptor = {
  id: string;
  name: string;
  description: string | null;
  category: string;
  abiVersion: string;
  status: CapabilityStatus;
  available: boolean;
  reason: CapabilityReason;
  deprecated: boolean;
  platforms: string[];
  minAppVersion: string | null;
  maxAppVersion: string | null;
  paramsSchema: Record<string, unknown> | null;
  fallback: unknown;
  metadata: Record<string, unknown> | null;
  version: number;
};

export type CapabilityManifest = {
  schema: typeof CAPABILITY_SCHEMA;
  app: { slug: string; name: string };
  manifest: {
    version: string;
    etag: string;
    generatedAt: string;
  };
  client: {
    platform: string;
    appVersion: string | null;
    buildId: string | null;
    abiVersion: string | null;
  };
  compatibility: {
    checked: boolean;
    compatible: boolean;
    available: number;
    unavailable: number;
    issues: Array<{
      id: string;
      reason: CapabilityReason;
      status: CapabilityStatus;
    }>;
  };
  capabilities: CapabilityDescriptor[];
  fallback: { mode: "safe"; message: string };
};

export type CapabilityInput = {
  appId: number;
  key: string;
  name?: string;
  description?: string | null;
  category?: string;
  abiVersion?: string;
  status?: CapabilityStatus;
  platforms?: string[] | null;
  minAppVersion?: string | null;
  maxAppVersion?: string | null;
  paramsSchema?: Record<string, unknown> | null;
  fallback?: unknown;
  metadata?: Record<string, unknown> | null;
  actor?: string | null;
};

const KEY_PATTERN = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;
const ABI_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const PLATFORM_PATTERN = /^[a-z][a-z0-9_-]{1,19}$/;
const VERSION_PATTERN = /^[0-9A-Za-z][0-9A-Za-z._+-]*$/;

export function normalizeCapabilityKey(value: unknown): string {
  const key = String(value ?? "")
    .trim()
    .toLowerCase();
  if (!key) throw badRequest("Capability key is required");
  if (key.length > 80)
    throw badRequest("Capability key must be 80 characters or fewer");
  if (!KEY_PATTERN.test(key)) {
    throw badRequest("Capability key must be a lowercase identifier");
  }
  return key;
}

export function normalizeCapabilityName(
  value: unknown,
  fallback: string
): string {
  const name = String(value ?? "").trim() || fallback;
  if (name.length > 160) throw badRequest("Capability name is too long");
  return name;
}

export function normalizeCapabilityDescription(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const description = String(value).trim();
  if (!description) return null;
  if (description.length > 255)
    throw badRequest("Capability description is too long");
  return description;
}

export function normalizeCapabilityCategory(value: unknown): string {
  const category = String(value ?? "general")
    .trim()
    .toLowerCase();
  if (!/^[a-z][a-z0-9_-]{0,39}$/.test(category)) {
    throw badRequest("Capability category is invalid");
  }
  return category;
}

export function normalizeAbiVersion(value: unknown): string {
  const abi = String(value ?? "1").trim();
  if (!abi || abi.length > 32 || !ABI_PATTERN.test(abi)) {
    throw badRequest("Capability ABI version is invalid");
  }
  return abi;
}

export function normalizeCapabilityPlatforms(value: unknown): string[] | null {
  if (value === null || value === undefined) return null;
  if (!Array.isArray(value))
    throw badRequest("Capability platform list is invalid");
  const platforms = Array.from(
    new Set(
      value.map(item => String(item).trim().toLowerCase()).filter(Boolean)
    )
  );
  if (platforms.length > 8)
    throw badRequest("Capability platform list is invalid");
  for (const platform of platforms) {
    if (!PLATFORM_PATTERN.test(platform))
      throw badRequest("Capability platform list is invalid");
  }
  return platforms.length ? platforms : null;
}

export function normalizeCapabilityVersionBound(
  value: unknown,
  field: "minAppVersion" | "maxAppVersion"
): string | null {
  if (value === null || value === undefined) return null;
  const version = String(value).trim();
  if (!version) return null;
  if (version.length > 40 || !VERSION_PATTERN.test(version)) {
    throw badRequest(
      field === "minAppVersion"
        ? "Capability minimum app version is invalid"
        : "Capability maximum app version is invalid"
    );
  }
  return version;
}

function hasForbiddenKey(value: unknown, depth = 0): boolean {
  if (depth > 12) return true;
  if (value === null || typeof value !== "object") return false;
  if (Array.isArray(value))
    return value.some(item => hasForbiddenKey(item, depth + 1));
  for (const [key, nested] of Object.entries(
    value as Record<string, unknown>
  )) {
    if (key === "__proto__" || key === "constructor" || key === "prototype")
      return true;
    if (hasForbiddenKey(nested, depth + 1)) return true;
  }
  return false;
}

export function normalizeCapabilityJsonObject(
  value: unknown,
  field: "paramsSchema" | "metadata"
): Record<string, unknown> | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "object" || Array.isArray(value)) {
    throw badRequest(
      field === "paramsSchema"
        ? "Capability params schema must be a JSON object"
        : "Capability metadata must be a JSON object"
    );
  }
  if (hasForbiddenKey(value))
    throw badRequest("Capability JSON contains a forbidden key");
  let encoded: string;
  try {
    encoded = JSON.stringify(value);
  } catch {
    throw badRequest("Capability JSON is not valid");
  }
  if (encoded === undefined) throw badRequest("Capability JSON is not valid");
  if (
    Buffer.byteLength(encoded, "utf8") >
    (field === "paramsSchema" ? 16_384 : 8_192)
  ) {
    throw badRequest(
      field === "paramsSchema"
        ? "Capability params schema is too large"
        : "Capability metadata is too large"
    );
  }
  return value as Record<string, unknown>;
}

export function normalizeCapabilityFallback(value: unknown): unknown {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (hasForbiddenKey(value))
    throw badRequest("Capability JSON contains a forbidden key");
  let encoded: string;
  try {
    encoded = JSON.stringify(value);
  } catch {
    throw badRequest("Capability fallback is not valid JSON");
  }
  if (encoded === undefined) return null;
  if (Buffer.byteLength(encoded, "utf8") > 8_192) {
    throw badRequest("Capability fallback is too large");
  }
  return JSON.parse(encoded);
}

export function capabilityMeta(row: RuntimeCapability): CapabilityMeta {
  return {
    id: row.id,
    key: row.key,
    name: row.name,
    description: row.description,
    category: row.category,
    abiVersion: row.abiVersion,
    status: row.status,
    platforms: Array.isArray(row.platformsJson) ? row.platformsJson : [],
    minAppVersion: row.minAppVersion,
    maxAppVersion: row.maxAppVersion,
    paramsSchema: row.paramsSchemaJson,
    fallback: row.fallbackJson,
    metadata: row.metadataJson,
    version: row.version,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

/** Numeric-aware comparison for app versions such as "1.6.2" or "1.6.0-beta.2". */
export function compareAppVersions(left: string, right: string): number {
  const parse = (value: string) => {
    const withoutBuild = value.trim().replace(/^v/i, "").split("+")[0];
    const separator = withoutBuild.indexOf("-");
    const core =
      separator === -1 ? withoutBuild : withoutBuild.slice(0, separator);
    const prerelease =
      separator === -1
        ? []
        : withoutBuild
            .slice(separator + 1)
            .split(".")
            .filter(Boolean);
    return {
      core: core
        .split(".")
        .map(part => (/^\d+$/.test(part) ? Number(part) : part.toLowerCase())),
      prerelease: prerelease.map(part =>
        /^\d+$/.test(part) ? Number(part) : part.toLowerCase()
      ),
    };
  };
  const a = parse(left);
  const b = parse(right);
  const coreLength = Math.max(a.core.length, b.core.length);
  for (let index = 0; index < coreLength; index += 1) {
    const first = a.core[index] ?? 0;
    const second = b.core[index] ?? 0;
    if (first === second) continue;
    if (typeof first === "number" && typeof second === "number")
      return first < second ? -1 : 1;
    return String(first).localeCompare(String(second));
  }
  // Semver precedence: a release outranks any prerelease of the same core.
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const prereleaseLength = Math.max(
    a.prerelease.length,
    b.prerelease.length
  );
  for (let index = 0; index < prereleaseLength; index += 1) {
    const first = a.prerelease[index];
    const second = b.prerelease[index];
    if (first === undefined && second === undefined) return 0;
    if (first === undefined) return -1;
    if (second === undefined) return 1;
    if (first === second) continue;
    if (typeof first === "number" && typeof second === "number")
      return first < second ? -1 : 1;
    if (typeof first === "number") return -1;
    if (typeof second === "number") return 1;
    return first.localeCompare(second);
  }
  return 0;
}

function versionInRange(
  row: Pick<RuntimeCapability, "minAppVersion" | "maxAppVersion">,
  appVersion: string | null
): boolean {
  if (!row.minAppVersion && !row.maxAppVersion) return true;
  if (!appVersion) return false;
  if (
    row.minAppVersion &&
    compareAppVersions(appVersion, row.minAppVersion) < 0
  )
    return false;
  if (
    row.maxAppVersion &&
    compareAppVersions(appVersion, row.maxAppVersion) > 0
  )
    return false;
  return true;
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map(key => `${JSON.stringify(key)}:${stableJson(record[key])}`)
    .join(",")}}`;
}

export function capabilityDescriptor(
  row: RuntimeCapability,
  context: CapabilityManifestContext = {}
): CapabilityDescriptor {
  const platform =
    String(context.platform ?? "android")
      .trim()
      .toLowerCase()
      .slice(0, 20) || "android";
  const appVersion = context.appVersion
    ? String(context.appVersion).trim().slice(0, 40)
    : null;
  const abiVersion = context.abiVersion
    ? String(context.abiVersion).trim().slice(0, 32)
    : null;
  const platforms = Array.isArray(row.platformsJson) ? row.platformsJson : [];
  const platformAllowed =
    platforms.length === 0 || platforms.includes(platform);
  const versionAllowed = versionInRange(row, appVersion);
  const abiAllowed = !abiVersion || row.abiVersion === abiVersion;

  let reason: CapabilityReason = "ok";
  if (row.status === "disabled") reason = "disabled";
  else if (!platformAllowed) reason = "platform_mismatch";
  else if (!versionAllowed) reason = "version_mismatch";
  else if (!abiAllowed) reason = "abi_mismatch";

  return {
    id: row.key,
    name: row.name,
    description: row.description,
    category: row.category,
    abiVersion: row.abiVersion,
    status: row.status,
    available: reason === "ok",
    reason,
    deprecated: row.status === "deprecated",
    platforms,
    minAppVersion: row.minAppVersion,
    maxAppVersion: row.maxAppVersion,
    paramsSchema: row.paramsSchemaJson,
    fallback: row.fallbackJson,
    metadata: row.metadataJson,
    version: row.version,
  };
}

/**
 * Pure manifest builder used by the API and by tests. It never resolves
 * addresses or executes code: it only describes which stable IDs this build
 * may use and which safe fallback is declared for each one.
 */
export function buildCapabilityManifestFromRows(
  app: Pick<App, "slug" | "name">,
  rows: RuntimeCapability[],
  context: CapabilityManifestContext = {}
): CapabilityManifest {
  const platform =
    String(context.platform ?? "android")
      .trim()
      .toLowerCase()
      .slice(0, 20) || "android";
  const appVersion = context.appVersion
    ? String(context.appVersion).trim().slice(0, 40)
    : null;
  const buildId = context.buildId
    ? String(context.buildId).trim().slice(0, 80)
    : null;
  const abiVersion = context.abiVersion
    ? String(context.abiVersion).trim().slice(0, 32)
    : null;

  const capabilities = rows
    .map(row => capabilityDescriptor(row, { platform, appVersion, abiVersion }))
    .sort((left, right) => left.id.localeCompare(right.id));

  const issues = capabilities
    .filter(capability => !capability.available)
    .map(capability => ({
      id: capability.id,
      reason: capability.reason,
      status: capability.status,
    }));
  const blockingIssues = issues.filter(issue => issue.reason !== "disabled");
  const available = capabilities.filter(
    capability => capability.available
  ).length;
  const fallback = {
    mode: "safe" as const,
    message:
      "Use o fallback declarado para a capacidade ausente e mantenha o app em modo seguro.",
  };

  const hashPayload = {
    schema: CAPABILITY_SCHEMA,
    app: { slug: app.slug, name: app.name },
    client: { platform, appVersion, buildId, abiVersion },
    capabilities,
    fallback,
  };
  const hash = crypto
    .createHash("sha256")
    .update(stableJson(hashPayload))
    .digest("hex");

  return {
    schema: CAPABILITY_SCHEMA,
    app: { slug: app.slug, name: app.name },
    manifest: {
      version: hash.slice(0, 16),
      etag: `cap_${hash.slice(0, 20)}`,
      generatedAt: new Date().toISOString(),
    },
    client: { platform, appVersion, buildId, abiVersion },
    compatibility: {
      checked: Boolean(abiVersion),
      compatible: blockingIssues.length === 0,
      available,
      unavailable: capabilities.length - available,
      issues,
    },
    capabilities,
    fallback,
  };
}

export async function buildCapabilityManifest(
  app: Pick<App, "id" | "slug" | "name">,
  context: CapabilityManifestContext = {}
): Promise<CapabilityManifest> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeCapabilities)
    .where(eq(runtimeCapabilities.appId, app.id))
    .orderBy(asc(runtimeCapabilities.key));
  return buildCapabilityManifestFromRows(app, rows, context);
}

export async function listCapabilities(
  appId: number
): Promise<CapabilityMeta[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeCapabilities)
    .where(eq(runtimeCapabilities.appId, appId))
    .orderBy(asc(runtimeCapabilities.category), asc(runtimeCapabilities.key));
  return rows.map(capabilityMeta);
}

export async function upsertCapability(
  input: CapabilityInput
): Promise<CapabilityMeta> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const key = normalizeCapabilityKey(input.key);
  const existingRows = await db
    .select()
    .from(runtimeCapabilities)
    .where(
      and(
        eq(runtimeCapabilities.appId, input.appId),
        eq(runtimeCapabilities.key, key)
      )
    )
    .limit(1);
  const existing = existingRows[0] ?? null;
  const status = input.status ?? existing?.status ?? "active";
  if (!CAPABILITY_STATUSES.includes(status))
    throw badRequest("Capability status is invalid");

  const values = {
    appId: input.appId,
    key,
    name: normalizeCapabilityName(input.name, existing?.name ?? key),
    description:
      input.description !== undefined
        ? normalizeCapabilityDescription(input.description)
        : (existing?.description ?? null),
    category:
      input.category !== undefined
        ? normalizeCapabilityCategory(input.category)
        : (existing?.category ?? "general"),
    abiVersion:
      input.abiVersion !== undefined
        ? normalizeAbiVersion(input.abiVersion)
        : (existing?.abiVersion ?? "1"),
    status,
    platformsJson:
      input.platforms !== undefined
        ? normalizeCapabilityPlatforms(input.platforms)
        : (existing?.platformsJson ?? null),
    minAppVersion:
      input.minAppVersion !== undefined
        ? normalizeCapabilityVersionBound(input.minAppVersion, "minAppVersion")
        : (existing?.minAppVersion ?? null),
    maxAppVersion:
      input.maxAppVersion !== undefined
        ? normalizeCapabilityVersionBound(input.maxAppVersion, "maxAppVersion")
        : (existing?.maxAppVersion ?? null),
    paramsSchemaJson:
      input.paramsSchema !== undefined
        ? normalizeCapabilityJsonObject(input.paramsSchema, "paramsSchema")
        : (existing?.paramsSchemaJson ?? null),
    fallbackJson:
      input.fallback !== undefined
        ? normalizeCapabilityFallback(input.fallback)
        : (existing?.fallbackJson ?? null),
    metadataJson:
      input.metadata !== undefined
        ? normalizeCapabilityJsonObject(input.metadata, "metadata")
        : (existing?.metadataJson ?? null),
    version: (existing?.version ?? 0) + 1,
    createdBy: existing?.createdBy ?? input.actor ?? null,
  };

  if (
    values.minAppVersion &&
    values.maxAppVersion &&
    compareAppVersions(values.minAppVersion, values.maxAppVersion) > 0
  ) {
    throw badRequest("Capability version range is invalid");
  }

  if (existing) {
    await db
      .update(runtimeCapabilities)
      .set(values)
      .where(eq(runtimeCapabilities.id, existing.id));
  } else {
    await db.insert(runtimeCapabilities).values(values);
  }

  const saved = await db
    .select()
    .from(runtimeCapabilities)
    .where(
      and(
        eq(runtimeCapabilities.appId, input.appId),
        eq(runtimeCapabilities.key, key)
      )
    )
    .limit(1);
  if (!saved[0]) throw notFound("Capability not found");
  return capabilityMeta(saved[0]);
}

export async function setCapabilityStatus(
  appId: number,
  key: string,
  status: CapabilityStatus
): Promise<CapabilityMeta> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const normalized = normalizeCapabilityKey(key);
  if (!CAPABILITY_STATUSES.includes(status))
    throw badRequest("Capability status is invalid");
  const rows = await db
    .select()
    .from(runtimeCapabilities)
    .where(
      and(
        eq(runtimeCapabilities.appId, appId),
        eq(runtimeCapabilities.key, normalized)
      )
    )
    .limit(1);
  if (rows.length === 0) throw notFound("Capability not found");
  await db
    .update(runtimeCapabilities)
    .set({ status, version: rows[0].version + 1 })
    .where(eq(runtimeCapabilities.id, rows[0].id));
  const saved = await db
    .select()
    .from(runtimeCapabilities)
    .where(eq(runtimeCapabilities.id, rows[0].id))
    .limit(1);
  if (!saved[0]) throw notFound("Capability not found");
  return capabilityMeta(saved[0]);
}

export async function removeCapability(
  appId: number,
  key: string
): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const normalized = normalizeCapabilityKey(key);
  const result = await db
    .delete(runtimeCapabilities)
    .where(
      and(
        eq(runtimeCapabilities.appId, appId),
        eq(runtimeCapabilities.key, normalized)
      )
    );
  if (Number(result[0]?.affectedRows ?? 0) === 0)
    throw notFound("Capability not found");
}

export type CapabilityEventInput = {
  capability: string;
  status: CapabilityEventStatus;
  buildId?: string | null;
  abiVersion?: string | null;
  appVersion?: string | null;
  platform?: string | null;
  detail?: string | null;
};

export function normalizeCapabilityEventInput(
  body: Record<string, unknown>
): CapabilityEventInput {
  const capability = normalizeCapabilityKey(body.capability ?? body.key);
  const status = String(body.status ?? "").trim() as CapabilityEventStatus;
  if (!CAPABILITY_EVENT_STATUSES.includes(status)) {
    throw badRequest("Capability event status is invalid");
  }
  const buildId = body.buildId
    ? String(body.buildId).trim().slice(0, 80)
    : null;
  const abiVersion = body.abiVersion
    ? normalizeAbiVersion(body.abiVersion)
    : null;
  const appVersion = body.appVersion
    ? String(body.appVersion).trim().slice(0, 40)
    : null;
  const platform = body.platform
    ? String(body.platform).trim().toLowerCase().slice(0, 20)
    : null;
  const detail = body.detail ? String(body.detail).trim().slice(0, 255) : null;
  return {
    capability,
    status,
    buildId,
    abiVersion,
    appVersion,
    platform,
    detail,
  };
}

export async function recordCapabilityEvent(input: {
  appId: number;
  subject: string;
  event: CapabilityEventInput;
}): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.insert(capabilityEvents).values({
    appId: input.appId,
    subject: input.subject.slice(0, 64),
    capabilityKey: input.event.capability,
    status: input.event.status,
    buildId: input.event.buildId,
    abiVersion: input.event.abiVersion,
    appVersion: input.event.appVersion,
    platform: input.event.platform,
    detail: input.event.detail,
  });
}

export type CapabilityEventListInput = {
  appId: number;
  limit?: number;
  offset?: number;
  status?: CapabilityEventStatus;
  capability?: string;
  q?: string;
};

export async function listCapabilityEvents(input: CapabilityEventListInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const limit = Math.min(Math.max(input.limit ?? 50, 1), 200);
  const offset = Math.max(input.offset ?? 0, 0);
  const conditions = [eq(capabilityEvents.appId, input.appId)];
  if (input.status) conditions.push(eq(capabilityEvents.status, input.status));
  if (input.capability) {
    conditions.push(
      eq(
        capabilityEvents.capabilityKey,
        normalizeCapabilityKey(input.capability)
      )
    );
  }
  if (input.q?.trim()) {
    const term = `%${input.q.trim()}%`;
    conditions.push(
      or(
        like(capabilityEvents.capabilityKey, term),
        like(capabilityEvents.buildId, term),
        like(capabilityEvents.detail, term)
      )!
    );
  }
  const where = and(...conditions);
  const [rows, total] = await Promise.all([
    db
      .select()
      .from(capabilityEvents)
      .where(where)
      .orderBy(desc(capabilityEvents.createdAt))
      .limit(limit)
      .offset(offset),
    db
      .select({ count: sql<number>`count(*)` })
      .from(capabilityEvents)
      .where(where),
  ]);
  return {
    total: Number(total[0]?.count ?? 0),
    limit,
    offset,
    events: rows.map(capabilityEventMeta),
  };
}

export async function capabilityStats(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const [total, last24h, byStatus, top] = await Promise.all([
    db
      .select({ count: sql<number>`count(*)` })
      .from(capabilityEvents)
      .where(eq(capabilityEvents.appId, appId)),
    db
      .select({ count: sql<number>`count(*)` })
      .from(capabilityEvents)
      .where(
        and(
          eq(capabilityEvents.appId, appId),
          gte(capabilityEvents.createdAt, since)
        )
      ),
    db
      .select({ status: capabilityEvents.status, count: sql<number>`count(*)` })
      .from(capabilityEvents)
      .where(eq(capabilityEvents.appId, appId))
      .groupBy(capabilityEvents.status),
    db
      .select({
        capabilityKey: capabilityEvents.capabilityKey,
        count: sql<number>`count(*)`,
      })
      .from(capabilityEvents)
      .where(
        and(
          eq(capabilityEvents.appId, appId),
          sql`${capabilityEvents.status} <> 'resolved'`
        )
      )
      .groupBy(capabilityEvents.capabilityKey)
      .orderBy(desc(sql`count(*)`))
      .limit(5),
  ]);

  const statuses: Record<string, number> = {};
  for (const row of byStatus) statuses[row.status] = Number(row.count);

  return {
    total: Number(total[0]?.count ?? 0),
    last24h: Number(last24h[0]?.count ?? 0),
    byStatus: statuses,
    top: top.map(row => ({
      capability: row.capabilityKey,
      count: Number(row.count),
    })),
  };
}

export async function clearCapabilityEvents(appId: number): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.delete(capabilityEvents).where(eq(capabilityEvents.appId, appId));
}

export function capabilityEventMeta(row: CapabilityEvent) {
  return {
    ...row,
    createdAt: row.createdAt.toISOString(),
  };
}
