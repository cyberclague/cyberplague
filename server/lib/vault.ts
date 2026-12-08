import crypto from "node:crypto";
import { and, asc, eq } from "drizzle-orm";
import {
  runtimeSecrets,
  type App,
  type AppSecurity,
  type RuntimeSecret,
} from "../../drizzle/schema";
import { ENV } from "../_core/env";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { decryptPayload, encryptPayload } from "./security";

const MAX_SECRET_BYTES = 64 * 1024;

export type SecretMetadata = {
  id: number;
  key: string;
  name: string;
  description: string | null;
  version: number;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
};

export type VaultEntry = {
  key: string;
  name: string;
  version: number;
  protection: "aes-256-gcm";
  envelope: string;
};

export function normalizeSecretKey(value: unknown): string {
  return String(value ?? "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/[^A-Za-z0-9._-]/g, "")
    .slice(0, 80);
}

function masterSecret(): string {
  const secret = ENV.vaultMasterKey;
  if (!secret) {
    throw new Error(
      "Vault master key is not configured. Set CYBER_PLAGUE_MASTER_KEY or CYBER_PLAGUE_VAULT_MASTER_KEY in the server environment."
    );
  }
  return secret;
}

/** Derive the at-rest key from the environment master secret plus a per-app salt. */
export function vaultKeyFromMaster(master: string, appId: number, salt: string): Buffer {
  return crypto
    .createHmac("sha256", master)
    .update("cyberplague:vault:v1")
    .update(String(appId))
    .update(salt || "")
    .digest();
}

export function vaultKeyForApp(app: App, security: AppSecurity): Buffer {
  return vaultKeyFromMaster(masterSecret(), app.id, security.vaultSalt ?? "");
}

/** Derive the one-session key the SDK uses for a single secret. */
export function vaultKeyForSession(sessionKey: string, secretKey: string, version: number): Buffer {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(sessionKey, "base64url"))
    .update(secretKey)
    .update(String(version))
    .digest();
}

export function encryptSecretAtRest(value: string, key: Buffer): string {
  const bytes = Buffer.from(value, "utf8");
  if (bytes.length > MAX_SECRET_BYTES) throw badRequest("Secret is too large");
  return encryptPayload(bytes, key).toString("base64");
}

export function decryptSecretAtRest(ciphertext: string, key: Buffer): string {
  try {
    return decryptPayload(Buffer.from(ciphertext, "base64"), key).toString("utf8");
  } catch {
    throw badRequest("Unable to decrypt this secret; check the vault master key");
  }
}

function metadata(row: RuntimeSecret): SecretMetadata {
  return {
    id: row.id,
    key: row.key,
    name: row.name,
    description: row.description,
    version: row.version,
    enabled: row.enabled,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export function vaultRevision(rows: Array<Pick<RuntimeSecret, "key" | "version" | "enabled">>): string {
  const material = rows
    .filter(row => row.enabled)
    .sort((a, b) => a.key.localeCompare(b.key))
    .map(row => [row.key, row.version]);
  return crypto.createHash("sha1").update(JSON.stringify(material)).digest("hex").slice(0, 20);
}

export async function listSecrets(appId: number, includeDisabled = true): Promise<SecretMetadata[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeSecrets)
    .where(
      and(eq(runtimeSecrets.appId, appId), includeDisabled ? undefined : eq(runtimeSecrets.enabled, true))
    )
    .orderBy(asc(runtimeSecrets.key));
  return rows.map(metadata);
}

export type UpsertSecretInput = {
  key: string;
  name?: string;
  description?: string | null;
  value?: string;
  enabled?: boolean;
  actor?: string;
};

export async function upsertSecret(
  app: App,
  security: AppSecurity,
  input: UpsertSecretInput
): Promise<SecretMetadata> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const key = normalizeSecretKey(input.key);
  if (!key) throw badRequest("Secret key is required");
  const providedName = input.name?.trim();
  const description =
    input.description === undefined
      ? undefined
      : input.description === null
        ? null
        : input.description.trim().slice(0, 255) || null;
  const value = input.value === undefined ? undefined : String(input.value);
  if (value !== undefined && Buffer.byteLength(value, "utf8") > MAX_SECRET_BYTES) {
    throw badRequest("Secret is too large");
  }

  const existing = await db
    .select()
    .from(runtimeSecrets)
    .where(and(eq(runtimeSecrets.appId, app.id), eq(runtimeSecrets.key, key)))
    .limit(1);

  if (existing.length > 0) {
    if (value === undefined && input.enabled === undefined && input.name === undefined && description === undefined) {
      return metadata(existing[0]);
    }
    const ciphertext =
      value === undefined
        ? existing[0].ciphertext
        : encryptSecretAtRest(value, vaultKeyForApp(app, security));
    await db
      .update(runtimeSecrets)
      .set({
        ...(providedName ? { name: providedName.slice(0, 160) } : {}),
        ...(description !== undefined ? { description } : {}),
        ciphertext,
        ...(value !== undefined ? { version: existing[0].version + 1 } : {}),
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
      })
      .where(eq(runtimeSecrets.id, existing[0].id));
    const refreshed = await db
      .select()
      .from(runtimeSecrets)
      .where(eq(runtimeSecrets.id, existing[0].id))
      .limit(1);
    return metadata(refreshed[0]);
  }

  if (value === undefined) throw badRequest("Secret value is required on create");
  const name = (providedName || key).slice(0, 160);
  const ciphertext = encryptSecretAtRest(value, vaultKeyForApp(app, security));
  const result = await db.insert(runtimeSecrets).values({
    appId: app.id,
    key,
    name,
    description: description ?? null,
    ciphertext,
    version: 1,
    enabled: input.enabled ?? true,
    createdBy: input.actor?.slice(0, 120) ?? null,
  });
  const created = await db
    .select()
    .from(runtimeSecrets)
    .where(eq(runtimeSecrets.id, Number(result[0].insertId)))
    .limit(1);
  return metadata(created[0]);
}

export async function removeSecret(appId: number, key: string): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(runtimeSecrets)
    .where(and(eq(runtimeSecrets.appId, appId), eq(runtimeSecrets.key, normalizeSecretKey(key))));
}

/** Uso exclusivo server-side; nunca retorna este valor por uma rota de painel. */
export async function readSecretValue(
  app: App,
  security: AppSecurity,
  key: string
): Promise<string | null> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const normalized = normalizeSecretKey(key);
  const rows = await db
    .select()
    .from(runtimeSecrets)
    .where(and(eq(runtimeSecrets.appId, app.id), eq(runtimeSecrets.key, normalized), eq(runtimeSecrets.enabled, true)))
    .limit(1);
  if (!rows[0]) return null;
  return decryptSecretAtRest(rows[0].ciphertext, vaultKeyForApp(app, security));
}

export type VaultPayload = {
  revision: string;
  count: number;
  entries: VaultEntry[];
};

export async function vaultPayloadForSession(
  app: App,
  security: AppSecurity,
  sessionKey: string
): Promise<VaultPayload> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeSecrets)
    .where(and(eq(runtimeSecrets.appId, app.id), eq(runtimeSecrets.enabled, true)))
    .orderBy(asc(runtimeSecrets.key));

  const atRestKey = vaultKeyForApp(app, security);
  const entries: VaultEntry[] = rows.map(row => {
    const plaintext = decryptSecretAtRest(row.ciphertext, atRestKey);
    const sessionKeyBytes = vaultKeyForSession(sessionKey, row.key, row.version);
    const envelope = encryptPayload(Buffer.from(plaintext, "utf8"), sessionKeyBytes);
    return {
      key: row.key,
      name: row.name,
      version: row.version,
      protection: "aes-256-gcm",
      envelope: envelope.toString("base64"),
    };
  });

  return {
    revision: vaultRevision(rows),
    count: entries.length,
    entries,
  };
}
