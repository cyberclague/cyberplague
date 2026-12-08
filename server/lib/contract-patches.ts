import crypto from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import {
  contractPatchEvents,
  contractPatches,
  type ContractPatch,
  type ContractPatchEvent,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import {
  canonicalJson,
  signProtectionPayload,
  type SignedEnvelope,
} from "./protection";
import { compareVersions, normalizeHwid } from "./security";

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const PLATFORM_RE = /^[a-z][a-z0-9_-]{0,19}$/;
const CHANNEL_RE = /^[a-z0-9][a-z0-9._-]{0,39}$/;
const VERSION_RE = /^[0-9]+(?:\.[0-9]+){0,3}(?:[-+][A-Za-z0-9.-]{1,20})?$/;
const PATH_RE = /^\/[A-Za-z0-9_./{}:*?-]{0,159}$/;
const FEATURE_RE = /^[a-z0-9][a-z0-9_.-]{0,79}$/;
const HEADER_RE = /^[A-Za-z0-9-]{1,64}$/;
const JSON_KEY_RE = /^[A-Za-z0-9_.-]{1,80}$/;
const SUBJECT_RE = /^(?:anonymous|session:[a-f0-9]{32}|hwid:[a-f0-9]{32})$/;

export const CONTRACT_PATCH_LIMITS = {
  maxOperations: 64,
  maxPayloadBytes: 32 * 1024,
  maxJsonDepth: 4,
  maxJsonEntries: 64,
  maxStringBytes: 4096,
  maxTtlSec: 3600,
  defaultTtlSec: 900,
} as const;

export const CONTRACT_PATCH_OPERATIONS = [
  "set_contract",
  "alias_path",
  "map_field",
  "set_header",
  "enable_feature",
  "disable_feature",
  "shim",
] as const;

export const CONTRACT_PATCH_SHIMS = [
  "v1_to_v3",
  "v2_to_v3",
  "shield_v3",
  "endpoint_v3",
  "payload_v3",
  "legacy_headers_v3",
] as const;

export const CONTRACT_PATCH_TARGET_VERSION = 3;

export type ContractPatchOperationName = (typeof CONTRACT_PATCH_OPERATIONS)[number];
export type ContractPatchShim = (typeof CONTRACT_PATCH_SHIMS)[number];
export type ContractPatchStatus = "draft" | "published" | "archived";
export type ContractPatchEventStatus = "applied" | "failed" | "rejected";

export type ContractPatchOperation =
  | { op: "set_contract"; version: number }
  | { op: "alias_path"; from: string; to: string }
  | {
      op: "map_field";
      legacy: string;
      current: string;
      direction: "request" | "response" | "both";
    }
  | { op: "set_header"; name: string; value: string }
  | { op: "enable_feature"; key: string }
  | { op: "disable_feature"; key: string }
  | { op: "shim"; name: ContractPatchShim; config?: JsonValue };

export type JsonValue =
  | null
  | boolean
  | number
  | string
  | JsonValue[]
  | { [key: string]: JsonValue };

export type ContractPatchInput = {
  name: string;
  version: number;
  sourceContract: number;
  targetContract: number;
  platform?: string;
  channel?: string;
  minAppVersion?: string | null;
  maxAppVersion?: string | null;
  priority?: number;
  status?: ContractPatchStatus;
  operations: unknown[];
  notes?: string | null;
};

export type ContractPatchUpdate = Partial<ContractPatchInput>;

export type ContractPatchEnvelopePayload = {
  v: 1;
  type: "cyberplague.contract-patch";
  app: string;
  patch: {
    id: number;
    name: string;
    version: number;
    sourceContract: number;
    targetContract: number;
    platform: string;
    channel: string;
    minAppVersion: string | null;
    maxAppVersion: string | null;
    sha256: string;
  };
  appVersion: string | null;
  contract: { source: number; target: number };
  operations: ContractPatchOperation[];
  iat: number;
  exp: number;
  nonce: string;
};

export type ContractPatchEnvelope = {
  envelope: SignedEnvelope;
  payload: ContractPatchEnvelopePayload;
  expiresAt: string;
};

function assertPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw badRequest(`${label} must be an object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  label: string
): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) {
      throw badRequest(`${label}.${key} is not an allowed field`);
    }
  }
}

function normalizeName(value: unknown): string {
  const text = String(value ?? "").trim();
  if (!NAME_RE.test(text)) {
    throw badRequest("name must be 1-80 characters using letters, numbers, dot, dash or underscore");
  }
  return text;
}

function normalizeInteger(
  value: unknown,
  label: string,
  min: number,
  max: number
): number {
  if (!Number.isInteger(value) || (value as number) < min || (value as number) > max) {
    throw badRequest(`${label} must be an integer between ${min} and ${max}`);
  }
  return value as number;
}

function normalizeVersionLabel(
  value: unknown,
  label: string,
  fallback: string | null = null
): string | null {
  if (value === undefined) return fallback;
  if (value === null || value === "") return null;
  const text = String(value).trim();
  if (text.length > 40 || !VERSION_RE.test(text)) {
    throw badRequest(`${label} must be a numeric version such as 1.4.2`);
  }
  return text;
}

function normalizePlatform(value: unknown): string {
  const text = String(value ?? "any").trim().toLowerCase();
  if (text !== "any" && !PLATFORM_RE.test(text)) {
    throw badRequest("platform must be any or a lowercase platform identifier");
  }
  return text;
}

function normalizeChannel(value: unknown): string {
  const text = String(value ?? "stable").trim().toLowerCase();
  if (!CHANNEL_RE.test(text)) {
    throw badRequest("channel must be a lowercase channel identifier");
  }
  return text;
}

function normalizeStatus(value: unknown, fallback: ContractPatchStatus = "draft"): ContractPatchStatus {
  const text = String(value ?? fallback);
  if (text !== "draft" && text !== "published" && text !== "archived") {
    throw badRequest("status must be draft, published or archived");
  }
  return text;
}

export function normalizeContractAppVersion(value: unknown): string | null {
  return normalizeVersionLabel(value, "appVersion");
}

export function normalizeContractVersionNumber(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  return normalizeInteger(Number(value), "contractVersion", 1, 100);
}

export function normalizeContractPlatform(value: unknown): string {
  return normalizePlatform(value);
}

export function normalizeContractChannel(value: unknown): string {
  return normalizeChannel(value);
}

function normalizeRoute(value: unknown, label: string): string {
  const text = String(value ?? "").trim();
  if (
    !PATH_RE.test(text) ||
    text.includes("//") ||
    text.includes("..") ||
    text.includes("\\") ||
    text.includes("?") ||
    text.includes("#")
  ) {
    throw badRequest(`${label} must be a safe absolute path without query, fragment or traversal`);
  }
  const segments = text.replace(/^\/+/, "").split("/");
  if (
    segments.some(segment =>
      ["__proto__", "constructor", "prototype"].includes(segment)
    )
  ) {
    throw badRequest(`${label} contains a reserved path segment`);
  }
  return text;
}

function normalizeFeatureKey(value: unknown): string {
  const text = String(value ?? "").trim();
  if (!FEATURE_RE.test(text)) {
    throw badRequest("feature key must be a lowercase identifier");
  }
  return text;
}

const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const FORBIDDEN_HEADERS = new Set([
  "authorization",
  "cookie",
  "set-cookie",
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "x-api-key",
  "x-cyber-plague-license",
  "x-cyber-plague-session",
  "x-cyber-plague-hwid",
  "x-cyber-plague-grant",
  "x-cyber-plague-signature",
]);

function normalizeJsonValue(value: unknown, depth = 0): JsonValue {
  if (depth > CONTRACT_PATCH_LIMITS.maxJsonDepth) {
    throw badRequest("shim config exceeds the maximum JSON depth");
  }
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value) || Math.abs(value) > 1_000_000_000_000) {
      throw badRequest("shim config numbers must be finite and reasonably sized");
    }
    return value;
  }
  if (typeof value === "string") {
    if (Buffer.byteLength(value, "utf8") > CONTRACT_PATCH_LIMITS.maxStringBytes) {
      throw badRequest("shim config string exceeds the maximum size");
    }
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length > CONTRACT_PATCH_LIMITS.maxJsonEntries) {
      throw badRequest("shim config array has too many entries");
    }
    return value.map(item => normalizeJsonValue(item, depth + 1));
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record);
    if (keys.length > CONTRACT_PATCH_LIMITS.maxJsonEntries) {
      throw badRequest("shim config object has too many keys");
    }
    const output: Record<string, JsonValue> = {};
    for (const key of keys) {
      if (!JSON_KEY_RE.test(key) || FORBIDDEN_JSON_KEYS.has(key)) {
        throw badRequest(`shim config key is not allowed: ${key}`);
      }
      output[key] = normalizeJsonValue(record[key], depth + 1);
    }
    return output;
  }
  throw badRequest("shim config must contain only JSON values");
}

/** Validate one declarative operation. Unknown operations or fields are rejected. */
export function normalizeContractPatchOperation(raw: unknown): ContractPatchOperation {
  const record = assertPlainObject(raw, "operation");
  const op = String(record.op ?? "");
  switch (op) {
    case "set_contract": {
      assertAllowedKeys(record, ["op", "version"], "operation");
      return {
        op,
        version: normalizeInteger(record.version, "operation.version", 1, 100),
      };
    }
    case "alias_path": {
      assertAllowedKeys(record, ["op", "from", "to"], "operation");
      const from = normalizeRoute(record.from, "operation.from");
      const to = normalizeRoute(record.to, "operation.to");
      if (from === to) throw badRequest("alias_path from and to must differ");
      if (from.includes("*") && !from.endsWith("/*")) {
        throw badRequest("alias_path wildcard must be a trailing /*");
      }
      if (from.endsWith("/*") && !to.endsWith("/*")) {
        throw badRequest("alias_path wildcard target must also end with /*");
      }
      return { op, from, to };
    }
    case "map_field": {
      assertAllowedKeys(record, ["op", "legacy", "current", "direction"], "operation");
      const legacy = normalizeRoute(record.legacy, "operation.legacy");
      const current = normalizeRoute(record.current, "operation.current");
      if (legacy === current) throw badRequest("map_field paths must differ");
      const direction = String(record.direction ?? "both");
      if (direction !== "request" && direction !== "response" && direction !== "both") {
        throw badRequest("map_field direction must be request, response or both");
      }
      return { op, legacy, current, direction };
    }
    case "set_header": {
      assertAllowedKeys(record, ["op", "name", "value"], "operation");
      const name = String(record.name ?? "").trim();
      const lower = name.toLowerCase();
      if (!HEADER_RE.test(name) || FORBIDDEN_HEADERS.has(lower)) {
        throw badRequest("set_header name is invalid or reserved");
      }
      const value = String(record.value ?? "");
      if (
        value.length > 200 ||
        /[\r\n\0]/.test(value) ||
        Buffer.byteLength(value, "utf8") > 512
      ) {
        throw badRequest("set_header value is invalid or too large");
      }
      return { op, name: lower, value };
    }
    case "enable_feature":
    case "disable_feature": {
      assertAllowedKeys(record, ["op", "key"], "operation");
      return { op, key: normalizeFeatureKey(record.key) };
    }
    case "shim": {
      assertAllowedKeys(record, ["op", "name", "config"], "operation");
      const name = String(record.name ?? "");
      if (!CONTRACT_PATCH_SHIMS.includes(name as ContractPatchShim)) {
        throw badRequest(`shim name must be one of: ${CONTRACT_PATCH_SHIMS.join(", ")}`);
      }
      return {
        op,
        name: name as ContractPatchShim,
        ...(record.config !== undefined
          ? { config: normalizeJsonValue(record.config) }
          : {}),
      };
    }
    default:
      throw badRequest(`unsupported operation: ${op || "(empty)"}`);
  }
}

/** Validate and canonicalize a complete operation list. */
export function normalizeContractPatchOperations(raw: unknown): ContractPatchOperation[] {
  if (!Array.isArray(raw) || raw.length === 0) {
    throw badRequest("operations must be a non-empty array");
  }
  if (raw.length > CONTRACT_PATCH_LIMITS.maxOperations) {
    throw badRequest(`operations cannot exceed ${CONTRACT_PATCH_LIMITS.maxOperations} entries`);
  }
  const operations = raw.map(normalizeContractPatchOperation);
  const aliases = new Set<string>();
  let setContract = 0;
  for (const operation of operations) {
    if (operation.op === "alias_path") {
      if (aliases.has(operation.from)) {
        throw badRequest(`duplicate alias_path source: ${operation.from}`);
      }
      aliases.add(operation.from);
    }
    if (operation.op === "set_contract") setContract += 1;
  }
  if (setContract > 1) throw badRequest("only one set_contract operation is allowed");
  if (
    Buffer.byteLength(canonicalJson(operations), "utf8") >
    CONTRACT_PATCH_LIMITS.maxPayloadBytes
  ) {
    throw badRequest("operations exceed the maximum canonical payload size");
  }
  return operations;
}

export function contractPatchSha256(operations: unknown): string {
  const normalized = normalizeContractPatchOperations(operations);
  return crypto.createHash("sha256").update(canonicalJson(normalized), "utf8").digest("hex");
}

function assertPatchConsistency(input: {
  sourceContract: number;
  targetContract: number;
  operations: ContractPatchOperation[];
}): void {
  if (input.targetContract <= input.sourceContract) {
    throw badRequest("targetContract must be greater than sourceContract");
  }
  const setContract = input.operations.find(operation => operation.op === "set_contract");
  if (setContract && setContract.version !== input.targetContract) {
    throw badRequest("set_contract version must match targetContract");
  }
}

function normalizePatchInput(input: ContractPatchInput): {
  name: string;
  version: number;
  sourceContract: number;
  targetContract: number;
  platform: string;
  channel: string;
  minAppVersion: string | null;
  maxAppVersion: string | null;
  priority: number;
  status: ContractPatchStatus;
  operations: ContractPatchOperation[];
  sha256: string;
  notes: string | null;
} {
  const name = normalizeName(input.name);
  const version = normalizeInteger(input.version, "version", 1, 1_000_000);
  const sourceContract = normalizeInteger(input.sourceContract, "sourceContract", 1, 100);
  const targetContract = normalizeInteger(input.targetContract, "targetContract", 1, 100);
  const platform = normalizePlatform(input.platform);
  const channel = normalizeChannel(input.channel);
  const minAppVersion = normalizeVersionLabel(input.minAppVersion, "minAppVersion");
  const maxAppVersion = normalizeVersionLabel(input.maxAppVersion, "maxAppVersion");
  if (
    minAppVersion &&
    maxAppVersion &&
    compareVersions(minAppVersion, maxAppVersion) > 0
  ) {
    throw badRequest("minAppVersion cannot be greater than maxAppVersion");
  }
  const priority = normalizeInteger(input.priority ?? 0, "priority", -10_000, 10_000);
  const status = normalizeStatus(input.status);
  const operations = normalizeContractPatchOperations(input.operations);
  assertPatchConsistency({ sourceContract, targetContract, operations });
  const notes =
    input.notes === undefined || input.notes === null
      ? null
      : String(input.notes).trim().slice(0, 255) || null;
  return {
    name,
    version,
    sourceContract,
    targetContract,
    platform,
    channel,
    minAppVersion,
    maxAppVersion,
    priority,
    status,
    operations,
    sha256: contractPatchSha256(operations),
    notes,
  };
}

function normalizeActor(actor: string | null | undefined): string | null {
  const text = String(actor ?? "").trim();
  return text ? text.slice(0, 120) : null;
}

export async function listContractPatches(appId: number): Promise<ContractPatch[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(contractPatches)
    .where(eq(contractPatches.appId, appId))
    .orderBy(desc(contractPatches.priority), desc(contractPatches.version), desc(contractPatches.id));
}

export async function listContractPatchEvents(
  appId: number,
  patchId?: number | null,
  limit = 50
): Promise<ContractPatchEvent[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const conditions = [eq(contractPatchEvents.appId, appId)];
  if (patchId) conditions.push(eq(contractPatchEvents.patchId, patchId));
  return db
    .select()
    .from(contractPatchEvents)
    .where(and(...conditions))
    .orderBy(desc(contractPatchEvents.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
}

export async function createContractPatch(
  appId: number,
  input: ContractPatchInput,
  actor?: string | null
): Promise<ContractPatch> {
  const normalized = normalizePatchInput(input);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  try {
    const result = await db.insert(contractPatches).values({
      appId,
      ...normalized,
      operationsJson: normalized.operations as unknown as Record<string, unknown>[],
      createdBy: normalizeActor(actor),
      publishedAt: normalized.status === "published" ? new Date() : null,
    });
    const id = Number(result[0]?.insertId ?? 0);
    if (!id) throw notFound("Contract patch was not created");
    return getContractPatch(appId, id);
  } catch (error) {
    if ((error as { code?: string }).code === "ER_DUP_ENTRY") {
      throw badRequest("a patch with this name and version already exists for the app");
    }
    throw error;
  }
}

export async function getContractPatch(
  appId: number,
  patchId: number
): Promise<ContractPatch> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(contractPatches)
    .where(and(eq(contractPatches.appId, appId), eq(contractPatches.id, patchId)))
    .limit(1);
  if (!rows[0]) throw notFound("Contract patch not found");
  return rows[0];
}

export async function updateContractPatch(
  appId: number,
  patchId: number,
  update: ContractPatchUpdate
): Promise<ContractPatch> {
  const current = await getContractPatch(appId, patchId);
  const merged: ContractPatchInput = {
    name: update.name ?? current.name,
    version: update.version ?? current.version,
    sourceContract: update.sourceContract ?? current.sourceContract,
    targetContract: update.targetContract ?? current.targetContract,
    platform: update.platform ?? current.platform,
    channel: update.channel ?? current.channel,
    minAppVersion:
      update.minAppVersion !== undefined ? update.minAppVersion : current.minAppVersion,
    maxAppVersion:
      update.maxAppVersion !== undefined ? update.maxAppVersion : current.maxAppVersion,
    priority: update.priority ?? current.priority,
    status: update.status ?? current.status,
    operations:
      update.operations !== undefined ? update.operations : current.operationsJson,
    notes: update.notes !== undefined ? update.notes : current.notes,
  };
  const normalized = normalizePatchInput(merged);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  try {
    await db
      .update(contractPatches)
      .set({
        ...normalized,
        operationsJson: normalized.operations as unknown as Record<string, unknown>[],
        publishedAt:
          normalized.status === "published"
            ? current.publishedAt ?? new Date()
            : current.publishedAt,
      })
      .where(and(eq(contractPatches.appId, appId), eq(contractPatches.id, patchId)));
  } catch (error) {
    if ((error as { code?: string }).code === "ER_DUP_ENTRY") {
      throw badRequest("a patch with this name and version already exists for the app");
    }
    throw error;
  }
  return getContractPatch(appId, patchId);
}

export async function deleteContractPatch(appId: number, patchId: number): Promise<void> {
  await getContractPatch(appId, patchId);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(contractPatches)
    .where(and(eq(contractPatches.appId, appId), eq(contractPatches.id, patchId)));
}

/** Version/contract matching shared by the resolver and tests. */
export function contractPatchMatchesVersion(
  patch: Pick<
    ContractPatch,
    "sourceContract" | "targetContract" | "minAppVersion" | "maxAppVersion"
  >,
  appVersion: string | null | undefined,
  contractVersion: number | null | undefined
): boolean {
  if (contractVersion !== null && contractVersion !== undefined) {
    if (contractVersion !== patch.sourceContract) return false;
    if (contractVersion >= patch.targetContract) return false;
  }
  if (appVersion) {
    if (patch.minAppVersion && compareVersions(appVersion, patch.minAppVersion) < 0) {
      return false;
    }
    if (patch.maxAppVersion && compareVersions(appVersion, patch.maxAppVersion) > 0) {
      return false;
    }
  } else if (patch.minAppVersion || patch.maxAppVersion) {
    return false;
  }
  return true;
}

export async function selectContractPatch(input: {
  appId: number;
  appVersion?: string | null;
  contractVersion?: number | null;
  platform?: string;
  channel?: string;
}): Promise<ContractPatch | null> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const platform = normalizePlatform(input.platform);
  const channel = normalizeChannel(input.channel);
  const rows = await db
    .select()
    .from(contractPatches)
    .where(
      and(
        eq(contractPatches.appId, input.appId),
        eq(contractPatches.status, "published")
      )
    )
    .orderBy(desc(contractPatches.priority), desc(contractPatches.version), desc(contractPatches.id))
    .limit(100);
  return (
    rows.find(row => {
      if (row.platform !== "any" && row.platform !== platform) return false;
      if (row.channel !== "any" && row.channel !== channel) return false;
      return contractPatchMatchesVersion(row, input.appVersion, input.contractVersion);
    }) ?? null
  );
}

export function contractPatchEtag(patch: ContractPatch, appVersion?: string | null): string {
  return `"cyberplague-patch-${patch.sha256.slice(0, 16)}-${patch.id}-${appVersion ?? "unknown"}"`;
}

/**
 * Build the signed envelope. The payload intentionally contains only
 * declarative data; there is no field for native code, shell commands, memory
 * addresses or arbitrary URLs.
 */
export function buildContractPatchEnvelope(input: {
  appSlug: string;
  patch: ContractPatch;
  appVersion?: string | null;
  ttlSec?: number;
  nonce?: string;
  now?: Date;
}): ContractPatchEnvelope | null {
  const operations = normalizeContractPatchOperations(input.patch.operationsJson);
  assertPatchConsistency({
    sourceContract: input.patch.sourceContract,
    targetContract: input.patch.targetContract,
    operations,
  });
  const nowSeconds = Math.floor((input.now ?? new Date()).getTime() / 1000);
  const ttl = Math.min(
    Math.max(Math.floor(input.ttlSec ?? CONTRACT_PATCH_LIMITS.defaultTtlSec), 60),
    CONTRACT_PATCH_LIMITS.maxTtlSec
  );
  const payload: ContractPatchEnvelopePayload = {
    v: 1,
    type: "cyberplague.contract-patch",
    app: input.appSlug,
    patch: {
      id: input.patch.id,
      name: input.patch.name,
      version: input.patch.version,
      sourceContract: input.patch.sourceContract,
      targetContract: input.patch.targetContract,
      platform: input.patch.platform,
      channel: input.patch.channel,
      minAppVersion: input.patch.minAppVersion,
      maxAppVersion: input.patch.maxAppVersion,
      sha256: input.patch.sha256,
    },
    appVersion: input.appVersion ?? null,
    contract: {
      source: input.patch.sourceContract,
      target: input.patch.targetContract,
    },
    operations,
    iat: nowSeconds,
    exp: nowSeconds + ttl,
    nonce: input.nonce ?? crypto.randomUUID(),
  };
  const envelope = signProtectionPayload(payload);
  if (!envelope) return null;
  return {
    envelope,
    payload,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
  };
}

export function contractPatchSummary(patch: ContractPatch) {
  return {
    id: patch.id,
    name: patch.name,
    version: patch.version,
    sourceContract: patch.sourceContract,
    targetContract: patch.targetContract,
    platform: patch.platform,
    channel: patch.channel,
    minAppVersion: patch.minAppVersion,
    maxAppVersion: patch.maxAppVersion,
    priority: patch.priority,
    status: patch.status,
    sha256: patch.sha256,
    notes: patch.notes,
    createdAt: patch.createdAt,
    updatedAt: patch.updatedAt,
    publishedAt: patch.publishedAt,
  };
}

export function contractPatchAdminView(patch: ContractPatch) {
  return {
    ...contractPatchSummary(patch),
    operations: patch.operationsJson,
  };
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

export function contractPatchSubject(
  hwid: string | null | undefined,
  sessionId?: string | null
): string {
  if (sessionId) return `session:${sha256Hex(sessionId).slice(0, 32)}`;
  const normalized = normalizeHwid(hwid);
  if (normalized) return `hwid:${sha256Hex(normalized).slice(0, 32)}`;
  return "anonymous";
}

export function contractPatchHwidHash(hwid: string | null | undefined): string | null {
  const normalized = normalizeHwid(hwid);
  return normalized ? sha256Hex(normalized) : null;
}

export async function recordContractPatchEvent(input: {
  appId: number;
  patchId: number;
  subject: string;
  hwidHash?: string | null;
  platform?: string | null;
  appVersion?: string | null;
  sourceContract?: number | null;
  targetContract?: number | null;
  status: ContractPatchEventStatus;
  error?: string | null;
  latencyMs?: number | null;
}): Promise<void> {
  if (input.status !== "applied" && input.status !== "failed" && input.status !== "rejected") {
    throw badRequest("status must be applied, failed or rejected");
  }
  if (!SUBJECT_RE.test(input.subject)) {
    throw badRequest("invalid patch event subject");
  }
  await getContractPatch(input.appId, input.patchId);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.insert(contractPatchEvents).values({
    appId: input.appId,
    patchId: input.patchId,
    subject: input.subject,
    hwidHash: input.hwidHash ?? null,
    platform: input.platform ?? null,
    appVersion: input.appVersion ?? null,
    sourceContract: input.sourceContract ?? null,
    targetContract: input.targetContract ?? null,
    status: input.status,
    error: input.error ? String(input.error).slice(0, 255) : null,
    latencyMs:
      input.latencyMs === null || input.latencyMs === undefined
        ? null
        : Math.max(0, Math.min(3_600_000, Math.floor(input.latencyMs))),
  });
}
