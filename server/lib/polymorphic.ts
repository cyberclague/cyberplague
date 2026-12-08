import crypto from "node:crypto";
import { and, asc, eq, sql } from "drizzle-orm";
import {
  runtimeModules,
  type App,
  type AppSecurity,
  type RuntimeModule,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { signProtectionPayload } from "./protection";
import { issueSessionToken } from "./security";

export const MODULE_LIMITS = {
  minBytes: 1,
  maxBytes: 8 * 1024 * 1024,
  maxKeyLength: 80,
} as const;

export type ModuleLoader = "js" | "wasm" | "native" | "data";
export type ModuleObfuscation = "standard" | "aggressive";

export type PolymorphicHeader = {
  v: number;
  k: string;
  n: string;
  p: number;
  pad: number;
  s: string;
  e: string;
  l?: { sizes: number[]; order: number[] };
};

export type ModuleMeta = {
  id: number;
  key: string;
  name: string;
  description: string | null;
  version: number;
  enabled: boolean;
  loader: ModuleLoader;
  mime: string;
  size: number;
  sha256: string;
  obfuscation: ModuleObfuscation;
  createdAt: string;
  updatedAt: string;
};

const MAGIC = Buffer.from("NXPM1");
const HEADER_VERSION = 1;

export function normalizeModuleKey(value: unknown): string {
  return String(value ?? "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/[^A-Za-z0-9._-]/g, "")
    .slice(0, MODULE_LIMITS.maxKeyLength);
}

export function moduleMeta(row: RuntimeModule): ModuleMeta {
  return {
    id: row.id,
    key: row.key,
    name: row.name,
    description: row.description,
    version: row.version,
    enabled: row.enabled,
    loader: row.loader,
    mime: row.mime,
    size: row.size,
    sha256: row.sha256,
    obfuscation: row.obfuscation,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export function moduleSessionKey(
  sessionKey: string,
  moduleKey: string,
  version: number,
  nonce: string
): Buffer {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(sessionKey, "base64url"))
    .update(`module:${moduleKey}:${version}:${nonce}`)
    .digest();
}

function randomPadding(): Buffer {
  return crypto.randomBytes(16 + Math.floor(Math.random() * 81));
}

function splitAndShuffle(body: Buffer): { body: Buffer; layout: { sizes: number[]; order: number[] } } {
  const blockCount = Math.min(10, Math.max(2, Math.ceil(body.length / 700)));
  const cuts = new Set<number>();
  while (cuts.size < blockCount - 1) {
    cuts.add(1 + Math.floor(Math.random() * Math.max(1, body.length - 1)));
  }
  const points = [0, ...Array.from(cuts).sort((a, b) => a - b), body.length];
  const blocks: Buffer[] = [];
  for (let index = 0; index < points.length - 1; index += 1) {
    blocks.push(body.subarray(points[index], points[index + 1]));
  }
  const order = blocks.map((_, index) => index);
  for (let index = order.length - 1; index > 0; index -= 1) {
    const swap = Math.floor(Math.random() * (index + 1));
    [order[index], order[swap]] = [order[swap], order[index]];
  }
  const shuffled = Buffer.concat(order.map(index => blocks[index]));
  return { body: shuffled, layout: { sizes: order.map(index => blocks[index].length), order } };
}

function restoreShuffled(body: Buffer, layout: { sizes: number[]; order: number[] }): Buffer {
  const blocks: Buffer[] = [];
  let offset = 0;
  for (const size of layout.sizes) {
    blocks.push(body.subarray(offset, offset + size));
    offset += size;
  }
  if (offset !== body.length || layout.order.length !== blocks.length) {
    throw badRequest("Invalid polymorphic block layout");
  }
  const restored: Buffer[] = new Array(blocks.length);
  for (let index = 0; index < layout.order.length; index += 1) {
    const target = layout.order[index];
    if (target < 0 || target >= blocks.length || restored[target]) {
      throw badRequest("Invalid polymorphic block permutation");
    }
    restored[target] = blocks[index];
  }
  return Buffer.concat(restored);
}

export type BuildPolymorphicInput = {
  source: Buffer;
  sessionKey: string;
  moduleKey: string;
  version: number;
  profile: ModuleObfuscation;
  ttlSeconds?: number;
};

export function buildPolymorphicEnvelope(input: BuildPolymorphicInput): Buffer {
  if (input.source.length < MODULE_LIMITS.minBytes || input.source.length > MODULE_LIMITS.maxBytes) {
    throw badRequest("Module source is outside the allowed size range");
  }
  const nonce = crypto.randomBytes(16).toString("base64url");
  const key = moduleSessionKey(input.sessionKey, input.moduleKey, input.version, nonce);
  const padding = randomPadding();
  const plaintext = Buffer.concat([input.source, padding]);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  let body: Buffer = Buffer.concat([iv, tag, encrypted]);
  const header: PolymorphicHeader = {
    v: HEADER_VERSION,
    k: input.moduleKey,
    n: nonce,
    p: input.profile === "aggressive" ? 2 : 1,
    pad: padding.length,
    s: crypto.createHash("sha256").update(input.source).digest("hex"),
    e: new Date(Date.now() + (input.ttlSeconds ?? 600) * 1000).toISOString(),
  };
  if (input.profile === "aggressive") {
    const shuffled = splitAndShuffle(body);
    body = shuffled.body;
    header.l = shuffled.layout;
  }
  key.fill(0);
  plaintext.fill(0);
  const headerBytes = Buffer.from(JSON.stringify(header), "utf8");
  const headerLength = Buffer.alloc(2);
  headerLength.writeUInt16BE(headerBytes.length, 0);
  return Buffer.concat([MAGIC, Buffer.from([HEADER_VERSION]), headerLength, headerBytes, body]);
}

export function parsePolymorphicEnvelope(envelope: Buffer): {
  header: PolymorphicHeader;
  body: Buffer;
} {
  if (envelope.length < MAGIC.length + 3 || !envelope.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw badRequest("Invalid polymorphic envelope");
  }
  if (envelope[MAGIC.length] !== HEADER_VERSION) throw badRequest("Unsupported polymorphic version");
  const headerLength = envelope.readUInt16BE(MAGIC.length + 1);
  const headerStart = MAGIC.length + 3;
  const headerEnd = headerStart + headerLength;
  if (headerEnd > envelope.length) throw badRequest("Truncated polymorphic header");
  let header: PolymorphicHeader;
  try {
    header = JSON.parse(envelope.subarray(headerStart, headerEnd).toString("utf8"));
  } catch {
    throw badRequest("Invalid polymorphic header");
  }
  return { header, body: envelope.subarray(headerEnd) };
}

/** Server-side helper used by tests and diagnostics; clients implement the same steps in the SDK. */
export function decryptPolymorphicEnvelope(
  envelope: Buffer,
  sessionKey: string,
  moduleKey: string,
  version: number
): Buffer {
  const { header, body } = parsePolymorphicEnvelope(envelope);
  if (header.k !== moduleKey) throw badRequest("Envelope belongs to another module");
  const key = moduleSessionKey(sessionKey, moduleKey, version, header.n);
  const clearBody = header.l ? restoreShuffled(body, header.l) : body;
  if (clearBody.length < 28) throw badRequest("Truncated polymorphic body");
  const iv = clearBody.subarray(0, 12);
  const tag = clearBody.subarray(12, 28);
  const ciphertext = clearBody.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  let plain: Buffer;
  try {
    plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw badRequest("Unable to decrypt polymorphic payload");
  }
  key.fill(0);
  const source = plain.subarray(0, plain.length - header.pad);
  if (header.pad < 0 || header.pad > plain.length) throw badRequest("Invalid polymorphic padding");
  const hash = crypto.createHash("sha256").update(source).digest("hex");
  if (hash !== header.s) throw badRequest("Polymorphic payload checksum mismatch");
  return Buffer.from(source);
}

export async function listRuntimeModules(appId: number): Promise<ModuleMeta[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeModules)
    .where(eq(runtimeModules.appId, appId))
    .orderBy(asc(runtimeModules.key));
  return rows.map(moduleMeta);
}

export async function getRuntimeModule(appId: number, key: string): Promise<RuntimeModule> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeModules)
    .where(and(eq(runtimeModules.appId, appId), eq(runtimeModules.key, normalizeModuleKey(key))))
    .limit(1);
  if (rows.length === 0) throw notFound(`Module "${key}" not found`);
  return rows[0];
}

export type UpsertModuleInput = {
  appId: number;
  key: string;
  name?: string;
  description?: string | null;
  sourceBase64: string;
  loader?: ModuleLoader;
  mime?: string;
  obfuscation?: ModuleObfuscation;
  enabled?: boolean;
  actor?: string;
};

export async function upsertRuntimeModule(input: UpsertModuleInput): Promise<ModuleMeta> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const key = normalizeModuleKey(input.key);
  if (!key) throw badRequest("Module key is required");
  let source: Buffer;
  try {
    source = Buffer.from(input.sourceBase64, "base64");
  } catch {
    throw badRequest("Invalid module base64");
  }
  if (source.length < MODULE_LIMITS.minBytes || source.length > MODULE_LIMITS.maxBytes) {
    throw badRequest(`Module must be between 1 byte and ${MODULE_LIMITS.maxBytes} bytes`);
  }
  const sha256 = crypto.createHash("sha256").update(source).digest("hex");
  const canonical = source.toString("base64");
  const name = (input.name?.trim() || key).slice(0, 160);
  const description =
    input.description === undefined
      ? undefined
      : input.description === null
        ? null
        : input.description.trim().slice(0, 255) || null;
  const loader: ModuleLoader = input.loader ?? "js";
  const obfuscation: ModuleObfuscation = input.obfuscation ?? "aggressive";
  const mime = (input.mime?.trim() || "application/octet-stream").slice(0, 120);
  const existing = await db
    .select()
    .from(runtimeModules)
    .where(and(eq(runtimeModules.appId, input.appId), eq(runtimeModules.key, key)))
    .limit(1);
  if (existing.length > 0) {
    await db
      .update(runtimeModules)
      .set({
        ...(input.name !== undefined ? { name } : {}),
        ...(description !== undefined ? { description } : {}),
        sourceBase64: canonical,
        size: source.length,
        sha256,
        loader,
        mime,
        obfuscation,
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
        version: sql`${runtimeModules.version} + 1`,
      })
      .where(eq(runtimeModules.id, existing[0].id));
    const refreshed = await db
      .select()
      .from(runtimeModules)
      .where(eq(runtimeModules.id, existing[0].id))
      .limit(1);
    return moduleMeta(refreshed[0]);
  }
  const result = await db.insert(runtimeModules).values({
    appId: input.appId,
    key,
    name,
    description: description ?? null,
    sourceBase64: canonical,
    size: source.length,
    sha256,
    loader,
    mime,
    obfuscation,
    enabled: input.enabled ?? true,
    version: 1,
    createdBy: input.actor?.slice(0, 120) ?? null,
  });
  const created = await db
    .select()
    .from(runtimeModules)
    .where(eq(runtimeModules.id, Number(result[0].insertId)))
    .limit(1);
  return moduleMeta(created[0]);
}

export async function removeRuntimeModule(appId: number, key: string): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(runtimeModules)
    .where(and(eq(runtimeModules.appId, appId), eq(runtimeModules.key, normalizeModuleKey(key))));
}

export async function setRuntimeModuleEnabled(
  appId: number,
  key: string,
  enabled: boolean
): Promise<ModuleMeta> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const current = await getRuntimeModule(appId, key);
  await db
    .update(runtimeModules)
    .set({ enabled })
    .where(eq(runtimeModules.id, current.id));
  return moduleMeta({ ...current, enabled });
}

export async function buildModulePayload(
  app: App,
  security: AppSecurity,
  module: RuntimeModule,
  hwid: string | null,
  ttlSeconds = 600
) {
  if (!module.enabled) throw badRequest("This module is disabled");
  let source: Buffer;
  try {
    source = Buffer.from(module.sourceBase64, "base64");
  } catch {
    throw badRequest("Stored module source is invalid");
  }
  const actual = crypto.createHash("sha256").update(source).digest("hex");
  if (actual !== module.sha256 || source.length !== module.size) {
    throw badRequest("Stored module failed its integrity check");
  }
  const session = issueSessionToken(app, security, hwid, ttlSeconds);
  const envelope = buildPolymorphicEnvelope({
    source,
    sessionKey: session.sessionKey,
    moduleKey: module.key,
    version: module.version,
    profile: module.obfuscation,
    ttlSeconds,
  });
  source.fill(0);
  /*
   * A assinatura cobre o manifesto mínimo que o cliente precisa para decidir
   * se pode consumir o payload: chave, versão, tamanho, hash e expiração.
   * O envelope em si já é autenticado pelo AES-GCM; esta camada autentica a
   * origem e impede que um MITM troque módulo + hash de forma consistente.
   */
  const moduleManifest = {
    key: module.key,
    version: module.version,
    size: module.size,
    sha256: module.sha256,
    obfuscation: module.obfuscation,
    expiresAt: session.expiresAt,
  };
  const moduleSignature = signProtectionPayload(moduleManifest);
  return {
    token: session.token,
    expiresAt: session.expiresAt,
    module: moduleMeta(module),
    moduleManifest,
    moduleSignature,
    envelope: envelope.toString("base64"),
    protection: "aes-256-gcm" as const,
  };
}
