import crypto from "node:crypto";
import { and, eq, isNull, or, gt } from "drizzle-orm";
import { appSecurity, hwidBans, type App, type AppSecurity, type Asset } from "../../drizzle/schema";
import { ENV } from "../_core/env";
import { getDb } from "../db";
import { badRequest, forbidden, notFound, unauthorized } from "./http-error";

/** Sessões de runtime são credenciais de curta duração; renovação ocorre via heartbeat. */
const SESSION_TTL_SEC = 5 * 60;
const MAGIC = Buffer.from("NXPAY1", "ascii");

export function normalizeHwid(value: unknown): string {
  return String(value ?? "")
    .trim()
    .replace(/[^A-Za-z0-9._:-]/g, "")
    .slice(0, 128);
}

export function normalizeTag(value: unknown): string {
  return String(value ?? "")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
}

export function normalizeTags(value: unknown): string[] {
  const raw = Array.isArray(value) ? value : [];
  return Array.from(new Set(raw.map(normalizeTag).filter(Boolean))).slice(0, 20);
}

export function hasAnyTag(required: string[] | null | undefined, available: string[] | null | undefined) {
  const needed = (required ?? []).map(normalizeTag).filter(Boolean);
  if (needed.length === 0) return true;
  const owned = new Set((available ?? []).map(normalizeTag));
  return needed.some(tag => owned.has(tag));
}

function secretFor(app: App, security: AppSecurity): string {
  if (security.payloadKey) return security.payloadKey;
  const fallback = ENV.payloadSecret;
  if (!fallback) {
    throw new Error(
      "Payload secret is not configured. Set CYBER_PLAGUE_MASTER_KEY or CYBER_PLAGUE_PAYLOAD_SECRET in the server environment."
    );
  }
  return `${app.id}:${fallback}`;
}

function newPayloadKey(): string {
  return crypto.randomBytes(32).toString("hex");
}

function newVaultSalt(): string {
  return crypto.randomBytes(16).toString("hex");
}

export async function getSecurity(appId: number): Promise<AppSecurity> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const existing = await db.select().from(appSecurity).where(eq(appSecurity.appId, appId)).limit(1);
  if (existing.length > 0) {
    if (!existing[0].payloadKey || !existing[0].vaultSalt) {
      await db
        .update(appSecurity)
        .set({
          ...(existing[0].payloadKey ? {} : { payloadKey: newPayloadKey() }),
          ...(existing[0].vaultSalt ? {} : { vaultSalt: newVaultSalt() }),
        })
        .where(eq(appSecurity.id, existing[0].id));
      const refreshed = await db.select().from(appSecurity).where(eq(appSecurity.id, existing[0].id)).limit(1);
      return refreshed[0];
    }
    return existing[0];
  }

  await db
    .insert(appSecurity)
    .values({ appId, payloadKey: newPayloadKey(), vaultSalt: newVaultSalt() })
    .onDuplicateKeyUpdate({ set: { appId } });
  const created = await db.select().from(appSecurity).where(eq(appSecurity.appId, appId)).limit(1);
  return created[0];
}

export type SecurityPatch = {
  heartbeatEnabled?: boolean;
  heartbeatIntervalSec?: number;
  heartbeatGraceSec?: number;
  payloadProtection?: boolean;
  forceUpdate?: boolean;
  minAppVersion?: string | null;
  forceUpdateMessage?: string;
  latestAppVersion?: string | null;
  updateUrl?: string | null;
  updateTitle?: string;
  updateMessage?: string;
  updateButtonLabel?: string;
  updateSplashImageUrl?: string | null;
  licenseRequired?: boolean;
  hwidEnforcement?: boolean;
};

export async function updateSecurity(appId: number, patch: SecurityPatch): Promise<AppSecurity> {
  const current = await getSecurity(appId);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  if (
    patch.heartbeatIntervalSec !== undefined &&
    (patch.heartbeatIntervalSec < 30 || patch.heartbeatIntervalSec > 86400)
  ) {
    throw badRequest("heartbeatIntervalSec must be between 30 and 86400");
  }
  if (
    patch.heartbeatGraceSec !== undefined &&
    (patch.heartbeatGraceSec < 0 || patch.heartbeatGraceSec > 3600)
  ) {
    throw badRequest("heartbeatGraceSec must be between 0 and 3600");
  }
  const validateUrl = (value: string | null | undefined, field: string) => {
    const text = String(value ?? "").trim();
    if (!text) return null;
    let parsed: URL;
    try {
      parsed = new URL(text);
    } catch {
      throw badRequest(`${field} must be a valid absolute URL`);
    }
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw badRequest(`${field} must use http or https`);
    }
    return parsed.toString().slice(0, 1024);
  };
  const nextLatest =
    patch.latestAppVersion !== undefined
      ? patch.latestAppVersion?.trim().slice(0, 40) || null
      : current.latestAppVersion;

  const values: Partial<typeof appSecurity.$inferInsert> = {
    ...(patch.heartbeatEnabled !== undefined ? { heartbeatEnabled: patch.heartbeatEnabled } : {}),
    ...(patch.heartbeatIntervalSec !== undefined
      ? { heartbeatIntervalSec: patch.heartbeatIntervalSec }
      : {}),
    ...(patch.heartbeatGraceSec !== undefined ? { heartbeatGraceSec: patch.heartbeatGraceSec } : {}),
    ...(patch.payloadProtection !== undefined ? { payloadProtection: patch.payloadProtection } : {}),
    ...(patch.forceUpdate !== undefined ? { forceUpdate: patch.forceUpdate } : {}),
    ...(patch.minAppVersion !== undefined
      ? { minAppVersion: patch.minAppVersion?.trim().slice(0, 40) || null }
      : {}),
    ...(patch.forceUpdateMessage !== undefined
      ? { forceUpdateMessage: patch.forceUpdateMessage.trim().slice(0, 255) || "Atualize o aplicativo." }
      : {}),
    ...(patch.latestAppVersion !== undefined ? { latestAppVersion: nextLatest } : {}),
    ...(patch.latestAppVersion !== undefined && nextLatest && nextLatest !== current.latestAppVersion
      ? { updatePublishedAt: new Date() }
      : {}),
    ...(patch.latestAppVersion !== undefined && !nextLatest ? { updatePublishedAt: null } : {}),
    ...(patch.updateUrl !== undefined ? { updateUrl: validateUrl(patch.updateUrl, "updateUrl") } : {}),
    ...(patch.updateTitle !== undefined
      ? { updateTitle: patch.updateTitle.trim().slice(0, 160) || "Atualização disponível" }
      : {}),
    ...(patch.updateMessage !== undefined
      ? {
          updateMessage:
            patch.updateMessage.trim().slice(0, 255) ||
            "Uma nova versão está disponível. Atualize para continuar.",
        }
      : {}),
    ...(patch.updateButtonLabel !== undefined
      ? { updateButtonLabel: patch.updateButtonLabel.trim().slice(0, 64) || "Atualizar agora" }
      : {}),
    ...(patch.updateSplashImageUrl !== undefined
      ? { updateSplashImageUrl: validateUrl(patch.updateSplashImageUrl, "updateSplashImageUrl") }
      : {}),
    ...(patch.licenseRequired !== undefined ? { licenseRequired: patch.licenseRequired } : {}),
    ...(patch.hwidEnforcement !== undefined ? { hwidEnforcement: patch.hwidEnforcement } : {}),
  };

  if (
    (patch.heartbeatEnabled || patch.payloadProtection) &&
    !current.payloadKey
  ) {
    values.payloadKey = newPayloadKey();
  }

  await db.update(appSecurity).set(values).where(eq(appSecurity.id, current.id));
  return getSecurity(appId);
}

export function publicSecurity(security: AppSecurity) {
  return {
    heartbeatEnabled: security.heartbeatEnabled,
    heartbeatIntervalSec: security.heartbeatIntervalSec,
    heartbeatGraceSec: security.heartbeatGraceSec,
    payloadProtection: security.payloadProtection,
    forceUpdate: security.forceUpdate,
    minAppVersion: security.minAppVersion,
    forceUpdateMessage: security.forceUpdateMessage,
    latestAppVersion: security.latestAppVersion,
    updateUrl: security.updateUrl,
    updateTitle: security.updateTitle,
    updateMessage: security.updateMessage,
    updateButtonLabel: security.updateButtonLabel,
    updateSplashImageUrl: security.updateSplashImageUrl,
    updatePublishedAt: security.updatePublishedAt?.toISOString() ?? null,
    licenseRequired: security.licenseRequired,
    hwidEnforcement: security.hwidEnforcement,
    updatedAt: security.updatedAt.toISOString(),
  };
}

export function compareVersions(a: string, b: string): number {
  const parse = (value: string) =>
    String(value)
      .split(/[^0-9]+/)
      .filter(Boolean)
      .map(Number);
  const left = parse(a);
  const right = parse(b);
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    const diff = (left[index] ?? 0) - (right[index] ?? 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  return 0;
}

export function forceUpdateState(security: AppSecurity, appVersion: string | null | undefined) {
  if (!security.forceUpdate) return { required: false as const };
  const minimum = security.minAppVersion?.trim();
  if (!minimum) return { required: false as const };
  if (!appVersion || !appVersion.trim()) {
    return {
      required: true as const,
      minVersion: minimum,
      message: security.forceUpdateMessage,
      reason: "missing_version" as const,
    };
  }
  if (compareVersions(appVersion, minimum) < 0) {
    return {
      required: true as const,
      minVersion: minimum,
      message: security.forceUpdateMessage,
      reason: "outdated" as const,
    };
  }
  return { required: false as const };
}

export type AppUpdateState = {
  available: boolean;
  required: boolean;
  mandatory: boolean;
  latestVersion: string | null;
  minVersion: string | null;
  currentVersion: string | null;
  url: string | null;
  title: string;
  message: string;
  forceMessage: string;
  buttonLabel: string;
  splashImageUrl: string | null;
  publishedAt: string | null;
};

/**
 * Resolve the update splash from live security settings. `required` preserves
 * the force-update contract; `available` is the broader "new build exists"
 * signal used by the SDK to show the update splash.
 */
export function appUpdateState(
  security: AppSecurity,
  appVersion: string | null | undefined
): AppUpdateState {
  const current = appVersion?.trim() || null;
  const latest = security.latestAppVersion?.trim() || null;
  const force = forceUpdateState(security, current);
  const required = Boolean(force.required);
  const baseline = current ?? "0";
  const available = required || Boolean(latest && compareVersions(baseline, latest) < 0);
  return {
    available,
    required,
    mandatory: required,
    latestVersion: latest ?? (required ? security.minAppVersion : null),
    minVersion: security.minAppVersion?.trim() || null,
    currentVersion: current,
    url: security.updateUrl?.trim() || null,
    title: security.updateTitle || "Atualização disponível",
    message: required
      ? security.forceUpdateMessage
      : security.updateMessage || "Uma nova versão está disponível. Atualize para continuar.",
    forceMessage: security.forceUpdateMessage,
    buttonLabel: security.updateButtonLabel || "Atualizar agora",
    splashImageUrl: security.updateSplashImageUrl?.trim() || null,
    publishedAt: security.updatePublishedAt?.toISOString() ?? null,
  };
}

export async function isHwidBanned(appId: number, hwid: string | null | undefined): Promise<boolean> {
  const normalized = normalizeHwid(hwid);
  if (!normalized) return false;
  const db = await getDb();
  if (!db) return false;
  const now = new Date();
  const rows = await db
    .select({ id: hwidBans.id })
    .from(hwidBans)
    .where(
      and(
        eq(hwidBans.appId, appId),
        eq(hwidBans.hwid, normalized),
        eq(hwidBans.active, true),
        or(isNull(hwidBans.expiresAt), gt(hwidBans.expiresAt, now))
      )
    )
    .limit(1);
  return rows.length > 0;
}

export type SessionTokenPayload = {
  appId: number;
  hwid: string | null;
  expiresAt: number;
  sessionKey: string;
  sessionId?: string | null;
  keyEpoch?: number;
};

export function issueSessionToken(
  app: App,
  security: AppSecurity,
  hwid: string | null,
  ttlSeconds = SESSION_TTL_SEC,
  extra?: { sessionId?: string; keyEpoch?: number }
): { token: string; expiresAt: string; sessionKey: string; interval: number } {
  const expiresAt = Math.floor(Date.now() / 1000) + Math.min(Math.max(ttlSeconds, 60), 86400);
  const sessionKey = crypto.randomBytes(32).toString("base64url");
  const body = Buffer.from(
    JSON.stringify({
      a: app.id,
      h: hwid,
      e: expiresAt,
      k: sessionKey,
      ...(extra?.sessionId ? { sid: extra.sessionId } : {}),
      ...(extra?.keyEpoch !== undefined ? { ke: extra.keyEpoch } : {}),
    })
  ).toString("base64url");
  const signature = crypto.createHmac("sha256", secretFor(app, security)).update(body).digest("base64url");
  return {
    token: `${body}.${signature}`,
    expiresAt: new Date(expiresAt * 1000).toISOString(),
    sessionKey,
    interval: security.heartbeatIntervalSec,
  };
}

export function verifySessionTokenWithSecret(
  app: App,
  security: AppSecurity,
  token: string | null | undefined
): SessionTokenPayload | null {
  const raw = String(token ?? "").trim();
  const [body, signature] = raw.split(".");
  if (!body || !signature) return null;
  const expected = crypto.createHmac("sha256", secretFor(app, security)).update(body).digest("base64url");
  const left = Buffer.from(signature);
  const right = Buffer.from(expected);
  if (left.length !== right.length || !crypto.timingSafeEqual(left, right)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as {
      a?: number;
      h?: string | null;
      e?: number;
      k?: string;
      sid?: string;
      ke?: number;
    };
    if (parsed.a !== app.id || !parsed.e || !parsed.k) return null;
    if (parsed.e * 1000 < Date.now()) return null;
    return {
      appId: parsed.a,
      hwid: parsed.h ?? null,
      expiresAt: parsed.e * 1000,
      sessionKey: parsed.k,
      sessionId: parsed.sid ?? null,
      keyEpoch: Number.isInteger(parsed.ke) ? parsed.ke : 0,
    };
  } catch {
    return null;
  }
}

/** Sign an arbitrary short-lived app payload (asset grants, job receipts). */
export function signAppPayload(
  app: App,
  security: AppSecurity,
  payload: Record<string, unknown>
): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = crypto.createHmac("sha256", secretFor(app, security)).update(body).digest("base64url");
  return `${body}.${signature}`;
}

export function verifyAppPayload(
  app: App,
  security: AppSecurity,
  token: string | null | undefined
): Record<string, unknown> | null {
  const raw = String(token ?? "").trim();
  const [body, signature] = raw.split(".");
  if (!body || !signature) return null;
  const expected = crypto.createHmac("sha256", secretFor(app, security)).update(body).digest("base64url");
  const left = Buffer.from(signature);
  const right = Buffer.from(expected);
  if (left.length !== right.length || !crypto.timingSafeEqual(left, right)) return null;
  try {
    const parsed = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as Record<string, unknown>;
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

/** Derive the AES key both the server and the SDK use for one asset/session. */
export function payloadKeyForSession(
  sessionKey: string,
  asset: Pick<Asset, "key" | "version">,
  keyEpoch = 0
): Buffer {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(sessionKey, "base64url"))
    .update(asset.key)
    .update(String(asset.version))
    .update(String(keyEpoch))
    .digest();
}

/**
 * Binary envelope: NXPAY1 | IV(12) | AUTH TAG(16) | ciphertext.
 * AES-256-GCM keeps the asset opaque in transit and at rest in the response.
 */
export function encryptPayload(data: Buffer, key: Buffer): Buffer {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([MAGIC, iv, tag, encrypted]);
}

export function decryptPayload(envelope: Buffer, key: Buffer): Buffer {
  if (envelope.length < MAGIC.length + 28 || !envelope.subarray(0, MAGIC.length).equals(MAGIC)) {
    throw badRequest("Invalid protected payload envelope");
  }
  const iv = envelope.subarray(MAGIC.length, MAGIC.length + 12);
  const tag = envelope.subarray(MAGIC.length + 12, MAGIC.length + 28);
  const ciphertext = envelope.subarray(MAGIC.length + 28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function assertHeartbeatSession(
  app: App,
  security: AppSecurity,
  token: string | null | undefined,
  hwid: string | null | undefined
): SessionTokenPayload {
  const session = verifySessionTokenWithSecret(app, security, token);
  if (!session) throw unauthorized("A valid heartbeat session is required");
  if (security.hwidEnforcement && hwid && session.hwid && normalizeHwid(hwid) !== session.hwid) {
    throw forbidden("Heartbeat session does not match this HWID");
  }
  return session;
}
