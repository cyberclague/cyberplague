import crypto from "node:crypto";
import { and, desc, eq, ne } from "drizzle-orm";
import {
  hotfixBundles,
  hotfixEvents,
  runtimeMaps,
  type HotfixBundle,
  type RuntimeMap,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, conflict, notFound } from "./http-error";
import { executeRuntimeProgram } from "./programs";
import { normalizeRuntimeProgram, type NormalizedPatchProgram } from "./runtime-vm";

/**
 * CyberPlague Hotfix carries versioned parameter bundles for the app's own runtime.
 * The envelope is deliberately mutable per response (nonce, header, padding)
 * so two clients never receive the same byte sequence, while the semantic
 * payload stays identical and verifiable through its SHA-256 digest.
 */
export const HOTFIX_MAGIC = Buffer.from("NXHOT1");
export const HOTFIX_VERSION = 1;
export const HOTFIX_LIMITS = {
  maxValues: 128,
  maxDepth: 4,
  maxStringBytes: 4096,
  maxPayloadBytes: 48 * 1024,
  maxMapFields: 96,
  maxMapSize: 4096,
  maxErrorLength: 240,
} as const;

export type HotfixPayload = {
  version: number;
  values: Record<string, unknown>;
  meta?: Record<string, unknown>;
};

export type HotfixHeader = {
  v: number;
  app: string;
  bundle: number;
  bundleVersion: number;
  platform: string;
  channel: string;
  sha: string;
  alg: "A256GCM";
  nonce: string;
  pad: number;
  iat: number;
  exp: number;
};

export type HotfixKeyMode = "session" | "api" | "response";

export type HotfixSelection = {
  bundle: HotfixBundle;
  values: Record<string, unknown>;
  program?: { key: string; version: number; digest: string };
  etag: string;
};

const FIELD_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/;
const MAP_KEY = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function sha256Hex(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

/** Deterministic JSON: sorted keys, so digests are stable across processes. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(",")}}`;
}

function assertPlainValue(value: unknown, depth: number, path: string): unknown {
  if (depth > HOTFIX_LIMITS.maxDepth) {
    throw badRequest(`Hotfix value "${path}" exceeds the maximum depth of ${HOTFIX_LIMITS.maxDepth}`);
  }
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw badRequest(`Hotfix value "${path}" must be a finite number`);
    return value;
  }
  if (typeof value === "string") {
    if (Buffer.byteLength(value, "utf8") > HOTFIX_LIMITS.maxStringBytes) {
      throw badRequest(`Hotfix value "${path}" exceeds ${HOTFIX_LIMITS.maxStringBytes} bytes`);
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length > 64) throw badRequest(`Hotfix value "${path}" has too many items`);
    return value.map((item, index) => assertPlainValue(item, depth + 1, `${path}[${index}]`));
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > HOTFIX_LIMITS.maxValues) {
      throw badRequest(`Hotfix value "${path}" has too many keys`);
    }
    const output: Record<string, unknown> = {};
    for (const [key, item] of entries) {
      if (FORBIDDEN_KEYS.has(key)) throw badRequest(`Hotfix value "${path}" contains a forbidden key`);
      if (!FIELD_NAME.test(key)) throw badRequest(`Hotfix value "${path}.${key}" has an invalid key`);
      if (item === undefined) continue;
      output[key] = assertPlainValue(item, depth + 1, `${path}.${key}`);
    }
    return output;
  }
  throw badRequest(`Hotfix value "${path}" has an unsupported type`);
}

/** Validate the values map; keys are parameter names, never memory addresses. */
export function normalizeHotfixValues(input: unknown): Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw badRequest("Hotfix values must be a JSON object");
  }
  const entries = Object.entries(input as Record<string, unknown>);
  if (entries.length === 0) throw badRequest("Hotfix values cannot be empty");
  if (entries.length > HOTFIX_LIMITS.maxValues) {
    throw badRequest(`Hotfix values accept at most ${HOTFIX_LIMITS.maxValues} entries`);
  }
  const values: Record<string, unknown> = {};
  for (const [key, value] of entries) {
    if (FORBIDDEN_KEYS.has(key)) throw badRequest("Hotfix values contain a forbidden key");
    if (!FIELD_NAME.test(key)) throw badRequest(`Invalid hotfix parameter name: "${key}"`);
    if (value === undefined) continue;
    values[key] = assertPlainValue(value, 1, key);
  }
  if (Object.keys(values).length === 0) throw badRequest("Hotfix values cannot be empty");
  const bytes = Buffer.byteLength(JSON.stringify(values), "utf8");
  if (bytes > HOTFIX_LIMITS.maxPayloadBytes) {
    throw badRequest(`Hotfix payload exceeds ${HOTFIX_LIMITS.maxPayloadBytes} bytes`);
  }
  return values;
}

export function normalizeHotfixPayload(input: unknown): HotfixPayload {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw badRequest("Hotfix payload must be a JSON object");
  }
  const source = input as Record<string, unknown>;
  const version = Number(source.version ?? 1);
  if (!Number.isInteger(version) || version < 1 || version > 1_000_000) {
    throw badRequest("Hotfix payload version must be a positive integer");
  }
  const meta =
    source.meta && typeof source.meta === "object" && !Array.isArray(source.meta)
      ? (source.meta as Record<string, unknown>)
      : undefined;
  if (meta && Buffer.byteLength(JSON.stringify(meta), "utf8") > 4096) {
    throw badRequest("Hotfix payload meta exceeds 4096 bytes");
  }
  return { version, values: normalizeHotfixValues(source.values), ...(meta ? { meta } : {}) };
}

export function hotfixPayloadDigest(values: Record<string, unknown>): string {
  return sha256Hex(canonicalJson(values));
}

/** Numeric-aware comparison for app versions such as "1.6.2" or "1.6.0-beta.2". */
export function compareAppVersions(left: string, right: string): number {
  const split = (value: string) =>
    value
      .trim()
      .replace(/^v/i, "")
      .split(/[.+-]/)
      .map(part => (/^\d+$/.test(part) ? Number(part) : part.toLowerCase()));
  const a = split(left);
  const b = split(right);
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const first = a[index] ?? 0;
    const second = b[index] ?? 0;
    if (first === second) continue;
    if (typeof first === "number" && typeof second === "number") return first < second ? -1 : 1;
    return String(first).localeCompare(String(second));
  }
  return 0;
}

export function bundleMatchesVersion(
  bundle: Pick<HotfixBundle, "minAppVersion" | "maxAppVersion">,
  appVersion?: string | null
): boolean {
  if (!bundle.minAppVersion && !bundle.maxAppVersion) return true;
  if (!appVersion) return false;
  if (bundle.minAppVersion && compareAppVersions(appVersion, bundle.minAppVersion) < 0) return false;
  if (bundle.maxAppVersion && compareAppVersions(appVersion, bundle.maxAppVersion) > 0) return false;
  return true;
}

export type HotfixSelectionInput = {
  platform?: string | null;
  channel?: string | null;
  appVersion?: string | null;
  bundleId?: number | null;
};

/**
 * Pick the newest published bundle compatible with the device. An explicit
 * bundleId only succeeds when that bundle is published and compatible.
 */
export async function selectHotfixBundle(
  appId: number,
  input: HotfixSelectionInput = {}
): Promise<HotfixBundle> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const platform = (input.platform ?? "android").trim().toLowerCase().slice(0, 20);
  const channel = (input.channel ?? "stable").trim().toLowerCase().slice(0, 40);
  const rows = await db
    .select()
    .from(hotfixBundles)
    .where(
      and(
        eq(hotfixBundles.appId, appId),
        eq(hotfixBundles.status, "published"),
        eq(hotfixBundles.platform, platform),
        eq(hotfixBundles.channel, channel)
      )
    )
    .orderBy(desc(hotfixBundles.version));
  if (rows.length === 0) {
    throw notFound(`No published hotfix bundle for platform "${platform}" and channel "${channel}"`);
  }
  const requestedId = input.bundleId ? Number(input.bundleId) : null;
  const compatible = rows.filter(row =>
    requestedId ? row.id === requestedId : bundleMatchesVersion(row, input.appVersion)
  );
  if (compatible.length === 0) {
    if (requestedId) throw notFound("The requested hotfix bundle is not published for this app");
    throw notFound(
      `No hotfix bundle is compatible with app version "${input.appVersion ?? "unknown"}"`
    );
  }
  return compatible[0];
}

/**
 * Optionally run a server-side CyberPlague VM program over the bundle values. The
 * program receives `{ values, appVersion, platform, channel }` and must return
 * a plain values object; its bytecode never leaves the server.
 */
export async function resolveHotfixValues(
  appId: number,
  bundle: HotfixBundle,
  context: { appVersion?: string | null; platform: string; channel: string }
): Promise<{ values: Record<string, unknown>; program?: HotfixSelection["program"] }> {
  const stored = normalizeHotfixPayload(bundle.payloadJson);
  if (!bundle.programKey) return { values: stored.values };
  const execution = await executeRuntimeProgram(appId, bundle.programKey, {
    values: stored.values,
    appVersion: context.appVersion ?? null,
    platform: context.platform,
    channel: context.channel,
  });
  const result = execution.result;
  if (result === null || typeof result !== "object" || Array.isArray(result)) {
    throw badRequest("The hotfix program must return a JSON object of values");
  }
  return {
    values: normalizeHotfixValues(result),
    program: execution.program,
  };
}

export function hotfixEtag(input: {
  bundle: Pick<HotfixBundle, "id" | "version" | "sha256" | "updatedAt" | "programKey">;
  appVersion?: string | null;
  programDigest?: string | null;
}): string {
  return sha256Hex(
    [
      input.bundle.id,
      input.bundle.version,
      input.bundle.sha256,
      input.bundle.programKey ?? "",
      input.programDigest ?? "",
      input.appVersion ?? "any",
    ].join(":")
  );
}

/** Derive a 32-byte AES key from the session key (or API key) and the bundle. */
export function deriveHotfixKey(secret: string, bundleId: number, version: number): Buffer {
  // API keys are prefixed (`nx_...`) and are used verbatim; Shield session keys
  // are 32 random bytes encoded as base64url.
  const secretBytes = secret.startsWith("nx_")
    ? Buffer.from(secret, "utf8")
    : Buffer.from(secret, "base64url");
  const derived = crypto
    .createHash("sha256")
    .update(secretBytes)
    .update("hotfix")
    .update(String(bundleId))
    .update(":")
    .update(String(version))
    .digest();
  secretBytes.fill(0);
  return derived;
}

function headerAad(header: HotfixHeader, flags: number): Buffer {
  const headerJson = Buffer.from(JSON.stringify(header), "utf8");
  const prefix = Buffer.alloc(10);
  HOTFIX_MAGIC.copy(prefix, 0);
  prefix.writeUInt8(HOTFIX_VERSION, 6);
  prefix.writeUInt8(flags, 7);
  prefix.writeUInt16BE(headerJson.length, 8);
  return Buffer.concat([prefix, headerJson]);
}

export type BuildHotfixEnvelopeInput = {
  appSlug: string;
  bundle: HotfixBundle;
  values: Record<string, unknown>;
  secret?: string | null;
  keyMode: HotfixKeyMode;
  expiresAt: Date;
  meta?: Record<string, unknown>;
};

/**
 * Build `NXHOT1 | version | flags | headerLen | header | IV | tag | ciphertext`.
 * Header nonce, padding length and IV are fresh on every call, so the same
 * bundle produces a different binary signature per response.
 */
export function buildHotfixEnvelope(input: BuildHotfixEnvelopeInput): {
  envelope: Buffer;
  header: HotfixHeader;
  key?: string;
  keyMode: HotfixKeyMode;
  expiresAt: Date;
  sha256: string;
} {
  const key =
    input.keyMode === "response"
      ? crypto.randomBytes(32)
      : deriveHotfixKey(input.secret ?? "", input.bundle.id, input.bundle.version);
  const nonce = crypto.randomBytes(8).toString("hex");
  const pad = crypto.randomInt(0, 32);
  const header: HotfixHeader = {
    v: HOTFIX_VERSION,
    app: input.appSlug,
    bundle: input.bundle.id,
    bundleVersion: input.bundle.version,
    platform: input.bundle.platform,
    channel: input.bundle.channel,
    sha: input.bundle.sha256,
    alg: "A256GCM",
    nonce,
    pad,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(input.expiresAt.getTime() / 1000),
  };
  const flags = input.keyMode === "session" ? 1 : input.keyMode === "api" ? 2 : 4;
  const aad = headerAad(header, flags);
  const plaintext = Buffer.from(
    JSON.stringify({
      version: HOTFIX_VERSION,
      values: input.values,
      meta: {
        ...(input.meta ?? {}),
        bundleId: input.bundle.id,
        bundleVersion: input.bundle.version,
        sha256: input.bundle.sha256,
        issuedAt: header.iat,
        expiresAt: header.exp,
      },
      _pad: crypto.randomBytes(pad).toString("base64url"),
    }),
    "utf8"
  );
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  const envelope = Buffer.concat([aad, iv, tag, ciphertext]);
  const responseKey = input.keyMode === "response" ? key.toString("base64") : undefined;
  const digest = sha256Hex(ciphertext);
  key.fill(0);
  plaintext.fill(0);
  return {
    envelope,
    header,
    key: responseKey,
    keyMode: input.keyMode,
    expiresAt: input.expiresAt,
    sha256: digest,
  };
}

export function decryptHotfixEnvelope(
  envelope: Buffer,
  keyInput: Buffer | string
): { header: HotfixHeader; payload: HotfixPayload & { _pad?: string } } {
  if (envelope.length < 10 + 12 + 16 + 2 || !envelope.subarray(0, 6).equals(HOTFIX_MAGIC)) {
    throw badRequest("Invalid NXHOT1 envelope");
  }
  if (envelope.readUInt8(6) !== HOTFIX_VERSION) throw badRequest("Unsupported NXHOT1 version");
  const headerLength = envelope.readUInt16BE(8);
  if (headerLength < 2 || headerLength > 2048 || envelope.length < 10 + headerLength + 28) {
    throw badRequest("Invalid NXHOT1 header length");
  }
  const headerBytes = envelope.subarray(10, 10 + headerLength);
  const header = JSON.parse(headerBytes.toString("utf8")) as HotfixHeader;
  const aad = envelope.subarray(0, 10 + headerLength);
  const iv = envelope.subarray(10 + headerLength, 22 + headerLength);
  const tag = envelope.subarray(22 + headerLength, 38 + headerLength);
  const ciphertext = envelope.subarray(38 + headerLength);
  const key = typeof keyInput === "string" ? Buffer.from(keyInput, "base64") : keyInput;
  if (key.length !== 32) throw badRequest("Hotfix key must be 32 bytes");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  let plaintext: Buffer;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw badRequest("Hotfix envelope authentication failed");
  }
  const parsed = JSON.parse(plaintext.toString("utf8")) as HotfixPayload & { _pad?: string };
  delete parsed._pad;
  return { header, payload: parsed };
}

export function hotfixSubject(hwid: string | null | undefined, sessionId?: string | null): string {
  if (sessionId) return `session:${sha256Hex(sessionId).slice(0, 32)}`;
  if (hwid) return `hwid:${sha256Hex(hwid).slice(0, 32)}`;
  return "anonymous";
}

export function hotfixHwidHash(hwid: string | null | undefined): string | null {
  return hwid ? sha256Hex(hwid) : null;
}

export async function recordHotfixEvent(input: {
  appId: number;
  bundleId: number;
  subject: string;
  hwidHash?: string | null;
  platform?: string | null;
  appVersion?: string | null;
  status: "applied" | "failed" | "rejected";
  error?: string | null;
  latencyMs?: number | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const bundle = await db
    .select({ id: hotfixBundles.id })
    .from(hotfixBundles)
    .where(and(eq(hotfixBundles.id, input.bundleId), eq(hotfixBundles.appId, input.appId)))
    .limit(1);
  if (bundle.length === 0) throw notFound("Hotfix bundle not found for this app");
  const error = input.error ? String(input.error).slice(0, HOTFIX_LIMITS.maxErrorLength) : null;
  const latency = Number.isFinite(input.latencyMs)
    ? Math.max(0, Math.min(Math.trunc(input.latencyMs as number), 600_000))
    : null;
  await db.insert(hotfixEvents).values({
    appId: input.appId,
    bundleId: input.bundleId,
    subject: input.subject.slice(0, 64),
    hwidHash: input.hwidHash?.slice(0, 64) ?? null,
    platform: input.platform?.slice(0, 20) ?? null,
    appVersion: input.appVersion?.slice(0, 40) ?? null,
    status: input.status,
    error,
    latencyMs: latency,
  });
  return { ok: true, status: input.status };
}

export async function listHotfixBundles(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(hotfixBundles)
    .where(eq(hotfixBundles.appId, appId))
    .orderBy(desc(hotfixBundles.updatedAt));
}

export async function listHotfixEvents(appId: number, bundleId?: number | null, limit = 50) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const where = bundleId
    ? and(eq(hotfixEvents.appId, appId), eq(hotfixEvents.bundleId, bundleId))
    : eq(hotfixEvents.appId, appId);
  return db
    .select()
    .from(hotfixEvents)
    .where(where)
    .orderBy(desc(hotfixEvents.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
}

export type UpsertHotfixBundleInput = {
  appId: number;
  id?: number | null;
  channel?: string;
  platform?: string;
  version?: number | null;
  minAppVersion?: string | null;
  maxAppVersion?: string | null;
  payload: unknown;
  programKey?: string | null;
  notes?: string | null;
  createdBy?: string | null;
};

function normalizeVersionRange(value: string | null | undefined, field: string): string | null {
  if (value === undefined || value === null || value === "") return null;
  const normalized = String(value).trim().slice(0, 40);
  if (!/^[A-Za-z0-9.+-]{1,40}$/.test(normalized)) throw badRequest(`${field} is not a valid version`);
  return normalized;
}

export async function upsertHotfixBundle(input: UpsertHotfixBundleInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const payload = normalizeHotfixPayload(input.payload);
  const sha256 = hotfixPayloadDigest(payload.values);
  const channel = (input.channel ?? "stable").trim().toLowerCase().slice(0, 40);
  const platform = (input.platform ?? "android").trim().toLowerCase().slice(0, 20);
  if (!/^[a-z0-9._-]{1,40}$/.test(channel)) throw badRequest("Invalid channel");
  if (!/^[a-z0-9._-]{1,20}$/.test(platform)) throw badRequest("Invalid platform");
  const minAppVersion = normalizeVersionRange(input.minAppVersion, "minAppVersion");
  const maxAppVersion = normalizeVersionRange(input.maxAppVersion, "maxAppVersion");
  if (minAppVersion && maxAppVersion && compareAppVersions(minAppVersion, maxAppVersion) > 0) {
    throw badRequest("minAppVersion cannot be greater than maxAppVersion");
  }
  const programKey = input.programKey ? String(input.programKey).trim().slice(0, 80) : null;

  if (input.id) {
    const existing = await db
      .select()
      .from(hotfixBundles)
      .where(and(eq(hotfixBundles.id, input.id), eq(hotfixBundles.appId, input.appId)))
      .limit(1);
    if (existing.length === 0) throw notFound("Hotfix bundle not found");
    if (existing[0].status === "published") {
      throw conflict("Published bundles are immutable; create a new version instead");
    }
    const duplicate = await db
      .select({ id: hotfixBundles.id })
      .from(hotfixBundles)
      .where(
        and(
          eq(hotfixBundles.appId, input.appId),
          eq(hotfixBundles.channel, channel),
          eq(hotfixBundles.platform, platform),
          eq(hotfixBundles.version, existing[0].version),
          ne(hotfixBundles.id, input.id)
        )
      )
      .limit(1);
    if (duplicate.length > 0) {
      throw conflict(`Bundle version ${existing[0].version} already exists for this channel`);
    }
    await db
      .update(hotfixBundles)
      .set({
        channel,
        platform,
        minAppVersion,
        maxAppVersion,
        payloadJson: payload as unknown as Record<string, unknown>,
        programKey,
        notes: input.notes?.slice(0, 255) ?? existing[0].notes,
        sha256,
        status: "draft",
      })
      .where(eq(hotfixBundles.id, input.id));
    const updated = await db
      .select()
      .from(hotfixBundles)
      .where(eq(hotfixBundles.id, input.id))
      .limit(1);
    return updated[0];
  }

  const latest = await db
    .select({ version: hotfixBundles.version })
    .from(hotfixBundles)
    .where(
      and(
        eq(hotfixBundles.appId, input.appId),
        eq(hotfixBundles.channel, channel),
        eq(hotfixBundles.platform, platform)
      )
    )
    .orderBy(desc(hotfixBundles.version))
    .limit(1);
  const requested = input.version ? Number(input.version) : null;
  const version = requested ?? (latest[0]?.version ?? 0) + 1;
  if (!Number.isInteger(version) || version < 1 || version > 1_000_000) {
    throw badRequest("Bundle version must be a positive integer");
  }
  const duplicate = await db
    .select({ id: hotfixBundles.id })
    .from(hotfixBundles)
    .where(
      and(
        eq(hotfixBundles.appId, input.appId),
        eq(hotfixBundles.channel, channel),
        eq(hotfixBundles.platform, platform),
        eq(hotfixBundles.version, version)
      )
    )
    .limit(1);
  if (duplicate.length > 0) throw conflict(`Bundle version ${version} already exists`);
  await db.insert(hotfixBundles).values({
    appId: input.appId,
    channel,
    platform,
    version,
    minAppVersion,
    maxAppVersion,
    status: "draft",
    payloadJson: payload as unknown as Record<string, unknown>,
    programKey,
    notes: input.notes?.slice(0, 255) ?? null,
    sha256,
    createdBy: input.createdBy?.slice(0, 120) ?? null,
  });
  const created = await db
    .select()
    .from(hotfixBundles)
    .where(
      and(
        eq(hotfixBundles.appId, input.appId),
        eq(hotfixBundles.channel, channel),
        eq(hotfixBundles.platform, platform),
        eq(hotfixBundles.version, version)
      )
    )
    .limit(1);
  return created[0];
}

export async function publishHotfixBundle(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(hotfixBundles)
    .where(and(eq(hotfixBundles.id, id), eq(hotfixBundles.appId, appId)))
    .limit(1);
  if (rows.length === 0) throw notFound("Hotfix bundle not found");
  const bundle = rows[0];
  normalizeHotfixPayload(bundle.payloadJson);
  await db
    .update(hotfixBundles)
    .set({ status: "archived" })
    .where(
      and(
        eq(hotfixBundles.appId, appId),
        eq(hotfixBundles.channel, bundle.channel),
        eq(hotfixBundles.platform, bundle.platform),
        eq(hotfixBundles.status, "published"),
        ne(hotfixBundles.id, id)
      )
    );
  await db
    .update(hotfixBundles)
    .set({ status: "published", publishedAt: new Date() })
    .where(eq(hotfixBundles.id, id));
  return { ok: true, id, version: bundle.version, status: "published" as const };
}

export async function archiveHotfixBundle(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const result = await db
    .update(hotfixBundles)
    .set({ status: "archived" })
    .where(and(eq(hotfixBundles.id, id), eq(hotfixBundles.appId, appId)));
  if (!result[0].affectedRows) throw notFound("Hotfix bundle not found");
  return { ok: true, id, status: "archived" as const };
}

export async function removeHotfixBundle(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select({ status: hotfixBundles.status })
    .from(hotfixBundles)
    .where(and(eq(hotfixBundles.id, id), eq(hotfixBundles.appId, appId)))
    .limit(1);
  if (rows.length === 0) throw notFound("Hotfix bundle not found");
  if (rows[0].status === "published") throw conflict("Archive the bundle before deleting it");
  await db.delete(hotfixEvents).where(eq(hotfixEvents.bundleId, id));
  await db.delete(hotfixBundles).where(eq(hotfixBundles.id, id));
  return { ok: true, id };
}

/* ------------------------------------------------------------------ */
/* Runtime layout maps (symbolic, own-process only)                    */
/* ------------------------------------------------------------------ */

export type RuntimeFieldType =
  | "f32"
  | "f64"
  | "i32"
  | "u32"
  | "i64"
  | "u64"
  | "bool"
  | "vec2"
  | "vec3"
  | "vec4"
  | "bytes";

export type RuntimeField = {
  name: string;
  type: RuntimeFieldType;
  offset: number;
  size: number;
  align: number;
  min?: number;
  max?: number;
  default?: unknown;
  note?: string;
};

export const RUNTIME_MAP_SCHEMA_V2 = "cyberplague.runtime.map.v2" as const;

export type RuntimeLayoutV1 = {
  version: 1;
  key: string;
  platform: string;
  appVersion: string;
  totalSize: number;
  fields: RuntimeField[];
};

/**
 * Native Patch Map v2. `offset` is always relative to the beginning of the
 * app's own pre-allocated A/B slot; `offsetBase` makes that contract explicit
 * so a map can never be mistaken for an absolute virtual address.
 */
export type RuntimeLayoutV2 = {
  schema: typeof RUNTIME_MAP_SCHEMA_V2;
  version: 2;
  layoutVersion: number;
  offsetBase: "slot";
  key: string;
  platform: string;
  appVersion: string;
  totalSize: number;
  fields: RuntimeField[];
  /**
   * Optional signed Patch VM program. It executes only over the app's own
   * pre-allocated slot; it cannot contain addresses, syscalls or code pages.
   */
  program?: NormalizedPatchProgram;
};

export type RuntimeLayout = RuntimeLayoutV1 | RuntimeLayoutV2;

const TYPE_SIZE: Record<Exclude<RuntimeFieldType, "bytes">, number> = {
  f32: 4,
  f64: 8,
  i32: 4,
  u32: 4,
  i64: 8,
  u64: 8,
  bool: 1,
  vec2: 8,
  vec3: 12,
  vec4: 16,
};
const TYPE_ALIGN: Record<RuntimeFieldType, number> = {
  f32: 4,
  f64: 8,
  i32: 4,
  u32: 4,
  i64: 8,
  u64: 8,
  bool: 1,
  vec2: 4,
  vec3: 4,
  vec4: 4,
  bytes: 1,
};
const TYPES = new Set<string>([...Object.keys(TYPE_SIZE), "bytes"]);

function integer(value: unknown, field: string, min: number, max: number): number {
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw badRequest(`${field} must be an integer between ${min} and ${max}`);
  }
  return parsed;
}

/**
 * Validate a symbolic layout. Offsets are relative to the app's own
 * ParameterStore buffer, never absolute virtual addresses.
 */
export function normalizeRuntimeLayout(input: unknown): RuntimeLayout {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw badRequest("Runtime map must be a JSON object");
  }
  const source = input as Record<string, unknown>;
  const rawVersion = Number(source.version ?? 1);
  if (rawVersion !== 1 && rawVersion !== 2) {
    throw badRequest("Unsupported runtime map version");
  }
  const isV2 = rawVersion === 2;
  if (isV2) {
    if (source.schema !== RUNTIME_MAP_SCHEMA_V2) {
      throw badRequest(`Runtime map v2 requires schema "${RUNTIME_MAP_SCHEMA_V2}"`);
    }
    if (source.offsetBase !== undefined && source.offsetBase !== "slot") {
      throw badRequest('Runtime map v2 requires offsetBase "slot"');
    }
    if (source.totalSize === undefined) {
      throw badRequest("Runtime map v2 requires an explicit totalSize");
    }
  }
  const layoutVersion = isV2
    ? integer(source.layoutVersion ?? 1, "layoutVersion", 1, 1_000_000)
    : undefined;
  const key = String(source.key ?? "").trim();
  if (!MAP_KEY.test(key)) throw badRequest("Invalid runtime map key");
  const platform = String(source.platform ?? "android").trim().toLowerCase().slice(0, 20);
  const appVersion = String(source.appVersion ?? "all").trim().slice(0, 40);
  if (!Array.isArray(source.fields) || source.fields.length === 0) {
    throw badRequest("Runtime map fields are required");
  }
  if (source.fields.length > HOTFIX_LIMITS.maxMapFields) {
    throw badRequest(`Runtime map accepts at most ${HOTFIX_LIMITS.maxMapFields} fields`);
  }
  const fields: RuntimeField[] = source.fields.map((raw, index) => {
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
      throw badRequest(`Runtime field ${index} must be an object`);
    }
    const field = raw as Record<string, unknown>;
    const name = String(field.name ?? "").trim();
    if (!FIELD_NAME.test(name)) throw badRequest(`Invalid runtime field name at index ${index}`);
    const type = String(field.type ?? "") as RuntimeFieldType;
    if (!TYPES.has(type)) throw badRequest(`Unsupported runtime field type "${type}"`);
    const align = integer(field.align ?? TYPE_ALIGN[type], `fields[${index}].align`, 1, 16);
    if (align & (align - 1)) throw badRequest(`fields[${index}].align must be a power of two`);
    if (
      isV2 &&
      field.offset !== undefined &&
      field.relativeOffset !== undefined &&
      Number(field.offset) !== Number(field.relativeOffset)
    ) {
      throw badRequest(`fields[${index}].offset and relativeOffset disagree`);
    }
    const rawOffset = field.offset ?? field.relativeOffset;
    if (rawOffset === undefined) {
      throw badRequest(`fields[${index}].offset is required`);
    }
    const offset = integer(rawOffset, `fields[${index}].offset`, 0, HOTFIX_LIMITS.maxMapSize);
    if (offset % align !== 0) throw badRequest(`fields[${index}].offset must respect alignment`);
    const size =
      type === "bytes"
        ? integer(field.size, `fields[${index}].size`, 1, 256)
        : TYPE_SIZE[type as Exclude<RuntimeFieldType, "bytes">];
    if (type !== "bytes" && field.size !== undefined && Number(field.size) !== size) {
      throw badRequest(`fields[${index}].size does not match type "${type}"`);
    }
    const min = field.min === undefined ? undefined : Number(field.min);
    const max = field.max === undefined ? undefined : Number(field.max);
    if (min !== undefined && !Number.isFinite(min)) throw badRequest(`fields[${index}].min is invalid`);
    if (max !== undefined && !Number.isFinite(max)) throw badRequest(`fields[${index}].max is invalid`);
    if (min !== undefined && max !== undefined && min > max) {
      throw badRequest(`fields[${index}].min cannot exceed max`);
    }
    return {
      name,
      type,
      offset,
      size,
      align,
      ...(min !== undefined ? { min } : {}),
      ...(max !== undefined ? { max } : {}),
      ...(field.default !== undefined ? { default: field.default } : {}),
      ...(field.note ? { note: String(field.note).slice(0, 120) } : {}),
    };
  });
  const names = new Set<string>();
  const ranges = [...fields].sort((a, b) => a.offset - b.offset);
  let previousEnd = 0;
  for (const field of ranges) {
    if (names.has(field.name)) throw badRequest(`Duplicate runtime field "${field.name}"`);
    names.add(field.name);
    if (field.offset < previousEnd) throw badRequest(`Runtime field "${field.name}" overlaps another field`);
    previousEnd = field.offset + field.size;
  }
  const totalSize = source.totalSize === undefined ? previousEnd : integer(source.totalSize, "totalSize", 1, HOTFIX_LIMITS.maxMapSize);
  if (totalSize < previousEnd) throw badRequest("totalSize is smaller than the field layout");
  if (isV2) {
    const program =
      source.program === undefined
        ? undefined
        : normalizeRuntimeProgram(source.program, fields);
    return {
      schema: RUNTIME_MAP_SCHEMA_V2,
      version: 2,
      layoutVersion: layoutVersion as number,
      offsetBase: "slot",
      key,
      platform,
      appVersion,
      totalSize,
      fields,
      ...(program ? { program } : {}),
    };
  }
  return { version: 1, key, platform, appVersion, totalSize, fields };
}

export function runtimeMapDigest(layout: RuntimeLayout): string {
  return sha256Hex(canonicalJson(layout));
}

export async function listRuntimeMaps(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(runtimeMaps)
    .where(eq(runtimeMaps.appId, appId))
    .orderBy(desc(runtimeMaps.updatedAt));
}

export async function resolveRuntimeMap(
  appId: number,
  key: string,
  platform: string,
  appVersion?: string | null
): Promise<RuntimeMap> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeMaps)
    .where(
      and(
        eq(runtimeMaps.appId, appId),
        eq(runtimeMaps.key, key.trim()),
        eq(runtimeMaps.active, true)
      )
    )
    .orderBy(desc(runtimeMaps.version));
  const normalizedPlatform = platform.trim().toLowerCase();
  const candidates = rows.filter(
    row =>
      (row.platform === normalizedPlatform || row.platform === "any") &&
      (row.appVersion === "all" || !appVersion || row.appVersion === appVersion)
  );
  if (candidates.length === 0) throw notFound("No runtime map is available for this version");
  candidates.sort((a, b) => {
    const exactA = a.appVersion === appVersion ? 1 : 0;
    const exactB = b.appVersion === appVersion ? 1 : 0;
    return exactB - exactA || b.version - a.version;
  });
  return candidates[0];
}

export async function upsertRuntimeMap(input: {
  appId: number;
  id?: number | null;
  map: unknown;
  active?: boolean;
  createdBy?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const layout = normalizeRuntimeLayout(input.map);
  const sha256 = runtimeMapDigest(layout);
  if (input.id) {
    const existing = await db
      .select()
      .from(runtimeMaps)
      .where(and(eq(runtimeMaps.id, input.id), eq(runtimeMaps.appId, input.appId)))
      .limit(1);
    if (existing.length === 0) throw notFound("Runtime map not found");
    const duplicate = await db
      .select({ id: runtimeMaps.id })
      .from(runtimeMaps)
      .where(
        and(
          eq(runtimeMaps.appId, input.appId),
          eq(runtimeMaps.key, layout.key),
          eq(runtimeMaps.platform, layout.platform),
          eq(runtimeMaps.appVersion, layout.appVersion),
          ne(runtimeMaps.id, input.id)
        )
      )
      .limit(1);
    if (duplicate.length > 0) {
      throw conflict("A runtime map with this key, platform and app version already exists");
    }
    await db
      .update(runtimeMaps)
      .set({
        key: layout.key,
        platform: layout.platform,
        appVersion: layout.appVersion,
        mapJson: layout as unknown as Record<string, unknown>,
        sha256,
        active: input.active ?? existing[0].active,
        version: existing[0].version + 1,
      })
      .where(eq(runtimeMaps.id, input.id));
    const updated = await db.select().from(runtimeMaps).where(eq(runtimeMaps.id, input.id)).limit(1);
    return updated[0];
  }
  const existing = await db
    .select()
    .from(runtimeMaps)
    .where(
      and(
        eq(runtimeMaps.appId, input.appId),
        eq(runtimeMaps.key, layout.key),
        eq(runtimeMaps.platform, layout.platform),
        eq(runtimeMaps.appVersion, layout.appVersion)
      )
    )
    .limit(1);
  if (existing.length > 0) {
    await db
      .update(runtimeMaps)
      .set({
        mapJson: layout as unknown as Record<string, unknown>,
        sha256,
        active: input.active ?? true,
        version: existing[0].version + 1,
      })
      .where(eq(runtimeMaps.id, existing[0].id));
    const updated = await db
      .select()
      .from(runtimeMaps)
      .where(eq(runtimeMaps.id, existing[0].id))
      .limit(1);
    return updated[0];
  }
  await db.insert(runtimeMaps).values({
    appId: input.appId,
    key: layout.key,
    platform: layout.platform,
    appVersion: layout.appVersion,
    version: 1,
    mapJson: layout as unknown as Record<string, unknown>,
    sha256,
    active: input.active ?? true,
    createdBy: input.createdBy?.slice(0, 120) ?? null,
  });
  const created = await db
    .select()
    .from(runtimeMaps)
    .where(
      and(
        eq(runtimeMaps.appId, input.appId),
        eq(runtimeMaps.key, layout.key),
        eq(runtimeMaps.platform, layout.platform),
        eq(runtimeMaps.appVersion, layout.appVersion)
      )
    )
    .limit(1);
  return created[0];
}

export async function toggleRuntimeMap(appId: number, id: number, active: boolean) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const result = await db
    .update(runtimeMaps)
    .set({ active })
    .where(and(eq(runtimeMaps.id, id), eq(runtimeMaps.appId, appId)));
  if (!result[0].affectedRows) throw notFound("Runtime map not found");
  return { ok: true, id, active };
}

export async function removeRuntimeMap(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const result = await db
    .delete(runtimeMaps)
    .where(and(eq(runtimeMaps.id, id), eq(runtimeMaps.appId, appId)));
  if (!result[0].affectedRows) throw notFound("Runtime map not found");
  return { ok: true, id };
}
