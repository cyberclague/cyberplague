import crypto from "node:crypto";
import { eq } from "drizzle-orm";
import { appIdentity, type App, type AppIdentity, type AppSecurity } from "../../drizzle/schema";
import { ENV } from "../_core/env";
import { getDb } from "../db";
import { ApiError, badRequest, notFound } from "./http-error";

export type IdentityPatch = {
  displayName?: string;
  tagline?: string | null;
  description?: string | null;
  logoUrl?: string | null;
  splashImageUrl?: string | null;
  splashBackgroundColor?: string;
  splashTitle?: string | null;
  splashSubtitle?: string | null;
  supportUrl?: string | null;
  websiteUrl?: string | null;
  termsUrl?: string | null;
  privacyUrl?: string | null;
};

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const IDENTITY_SCHEMA = "cyberplague.identity.v1" as const;

type IdentityKeyMaterial = {
  fingerprint: string;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
  publicKeyBase64: string;
  keyId: string;
};

let cachedKey: IdentityKeyMaterial | null = null;

function masterSecret(): string {
  const value = ENV.masterKey;
  if (!value) {
    throw new ApiError(
      503,
      "identity_key_unavailable",
      "CYBER_PLAGUE_MASTER_KEY is required to sign app identity payloads."
    );
  }
  return value;
}

/**
 * Ed25519 keys are deterministic for a given master secret, so every server
 * instance verifies the same signatures without storing private key material.
 * The app pins the public key and verifies every identity/update payload.
 */
export function identityKeyMaterial(): IdentityKeyMaterial {
  const master = masterSecret();
  const fingerprint = crypto.createHash("sha256").update(master).digest("hex").slice(0, 16);
  if (cachedKey && cachedKey.fingerprint === fingerprint) return cachedKey;
  const seed = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(master, "utf8"),
      Buffer.from("cyberplague-identity-salt-v1", "utf8"),
      Buffer.from("cyberplague-identity-ed25519-v1", "utf8"),
      32
    )
  );
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const publicDer = publicKey.export({ type: "spki", format: "der" });
  cachedKey = {
    fingerprint,
    privateKey,
    publicKey,
    publicKeyBase64: Buffer.from(publicDer).toString("base64"),
    keyId: crypto.createHash("sha256").update(publicDer).digest("hex").slice(0, 16),
  };
  return cachedKey;
}

/** Deterministic JSON: sorted object keys, stable array order. */
export function canonicalize(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  if (typeof value === "object") {
    const object = value as Record<string, unknown>;
    const keys = Object.keys(object)
      .filter(key => object[key] !== undefined)
      .sort();
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalize(object[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function defaultIdentity(app: App): typeof appIdentity.$inferInsert {
  return {
    appId: app.id,
    displayName: app.name,
    tagline: app.description?.trim().slice(0, 180) || "Software de alta performance",
    description: app.description,
    splashBackgroundColor: "#0B0F14",
    splashTitle: app.name,
    splashSubtitle: app.description?.trim().slice(0, 255) || null,
    version: 1,
  };
}

export async function getAppIdentity(app: App): Promise<AppIdentity> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const existing = await db.select().from(appIdentity).where(eq(appIdentity.appId, app.id)).limit(1);
  if (existing.length > 0) return existing[0];
  await db
    .insert(appIdentity)
    .values(defaultIdentity(app))
    .onDuplicateKeyUpdate({ set: { appId: app.id } });
  const created = await db.select().from(appIdentity).where(eq(appIdentity.appId, app.id)).limit(1);
  if (created.length === 0) throw notFound("Identity not found");
  return created[0];
}

function httpUrl(value: string | null | undefined, field: string): string | null {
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
}

function text(value: string | null | undefined, max: number): string | null {
  const normalized = String(value ?? "").trim();
  return normalized ? normalized.slice(0, max) : null;
}

export async function updateAppIdentity(
  app: App,
  patch: IdentityPatch,
  updatedBy?: string | null
): Promise<AppIdentity> {
  const current = await getAppIdentity(app);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const color = patch.splashBackgroundColor?.trim();
  if (color && !/^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$/.test(color)) {
    throw badRequest("splashBackgroundColor must be a hex color such as #0B0F14");
  }
  const displayName = text(patch.displayName, 120) ?? current.displayName;
  const values: Partial<typeof appIdentity.$inferInsert> = {
    displayName,
    ...(patch.tagline !== undefined ? { tagline: text(patch.tagline, 180) } : {}),
    ...(patch.description !== undefined
      ? { description: text(patch.description, 4000) }
      : {}),
    ...(patch.logoUrl !== undefined ? { logoUrl: httpUrl(patch.logoUrl, "logoUrl") } : {}),
    ...(patch.splashImageUrl !== undefined
      ? { splashImageUrl: httpUrl(patch.splashImageUrl, "splashImageUrl") }
      : {}),
    ...(patch.splashBackgroundColor !== undefined
      ? { splashBackgroundColor: color || "#0B0F14" }
      : {}),
    ...(patch.splashTitle !== undefined ? { splashTitle: text(patch.splashTitle, 120) } : {}),
    ...(patch.splashSubtitle !== undefined
      ? { splashSubtitle: text(patch.splashSubtitle, 255) }
      : {}),
    ...(patch.supportUrl !== undefined
      ? { supportUrl: httpUrl(patch.supportUrl, "supportUrl") }
      : {}),
    ...(patch.websiteUrl !== undefined
      ? { websiteUrl: httpUrl(patch.websiteUrl, "websiteUrl") }
      : {}),
    ...(patch.termsUrl !== undefined ? { termsUrl: httpUrl(patch.termsUrl, "termsUrl") } : {}),
    ...(patch.privacyUrl !== undefined
      ? { privacyUrl: httpUrl(patch.privacyUrl, "privacyUrl") }
      : {}),
    version: current.version + 1,
    updatedBy: text(updatedBy, 120),
  };
  await db.update(appIdentity).set(values).where(eq(appIdentity.id, current.id));
  return getAppIdentity(app);
}

export type SignedIdentity = {
  schema: typeof IDENTITY_SCHEMA;
  algorithm: "Ed25519";
  keyId: string;
  signedAt: string;
  version: number;
  app: { slug: string; name: string };
  identity: {
    displayName: string;
    tagline: string | null;
    description: string | null;
    logoUrl: string | null;
    splashImageUrl: string | null;
    splashBackgroundColor: string;
    splashTitle: string | null;
    splashSubtitle: string | null;
    supportUrl: string | null;
    websiteUrl: string | null;
    termsUrl: string | null;
    privacyUrl: string | null;
  };
  update: IdentityUpdatePolicy | null;
  signature: string;
  publicKeyUrl: string;
  etag: string;
};

export type IdentityUpdatePolicy = {
  latestVersion: string | null;
  minVersion: string | null;
  forceUpdate: boolean;
  url: string | null;
  title: string;
  message: string;
  forceMessage: string;
  buttonLabel: string;
  splashImageUrl: string | null;
  publishedAt: string | null;
};

/**
 * The identity payload is the canonical branding endpoint. When the panel has
 * not saved a custom logo yet, expose the official emblem served by this API so
 * every app receives a signed, stable URL instead of a null field.
 */
function brandingLogoUrl(identity: AppIdentity): string | null {
  const explicit = identity.logoUrl?.trim();
  if (explicit) return explicit;
  const base = process.env.PUBLIC_BASE_URL?.trim().replace(/\/+$/, "");
  return base ? `${base}/branding/cyberplague-logo.png` : null;
}

/**
 * The signed identity carries the update policy (not the availability flag,
 * which depends on the installed version). The app verifies the policy before
 * trusting the link, splash image and copy.
 */
export function identityUpdatePolicy(security: AppSecurity): IdentityUpdatePolicy {
  return {
    latestVersion: security.latestAppVersion?.trim() || null,
    minVersion: security.minAppVersion?.trim() || null,
    forceUpdate: security.forceUpdate,
    url: security.updateUrl?.trim() || null,
    title: security.updateTitle || "Atualização disponível",
    message: security.updateMessage || "Uma nova versão está disponível. Atualize para continuar.",
    forceMessage: security.forceUpdateMessage,
    buttonLabel: security.updateButtonLabel || "Atualizar agora",
    splashImageUrl: security.updateSplashImageUrl?.trim() || null,
    publishedAt: security.updatePublishedAt?.toISOString() ?? null,
  };
}

function identityBody(
  app: App,
  identity: AppIdentity,
  keyId: string,
  update: IdentityUpdatePolicy | null
) {
  return {
    schema: IDENTITY_SCHEMA,
    app: { slug: app.slug, name: app.name },
    version: identity.version,
    signedAt: identity.updatedAt.toISOString(),
    keyId,
    identity: {
      displayName: identity.displayName,
      tagline: identity.tagline,
      description: identity.description,
      logoUrl: brandingLogoUrl(identity),
      splashImageUrl: identity.splashImageUrl,
      splashBackgroundColor: identity.splashBackgroundColor,
      splashTitle: identity.splashTitle,
      splashSubtitle: identity.splashSubtitle,
      supportUrl: identity.supportUrl,
      websiteUrl: identity.websiteUrl,
      termsUrl: identity.termsUrl,
      privacyUrl: identity.privacyUrl,
    },
    update,
  };
}

export function signAppIdentity(
  app: App,
  identity: AppIdentity,
  update: IdentityUpdatePolicy | null = null
): SignedIdentity {
  const key = identityKeyMaterial();
  const body = identityBody(app, identity, key.keyId, update);
  const canonical = Buffer.from(canonicalize(body), "utf8");
  const signature = crypto.sign(null, canonical, key.privateKey).toString("base64url");
  const etag = crypto.createHash("sha256").update(canonical).update(signature).digest("hex").slice(0, 20);
  return {
    ...body,
    algorithm: "Ed25519",
    signature,
    publicKeyUrl: `/api/v1/apps/${encodeURIComponent(app.slug)}/identity/key`,
    etag,
  };
}

export function publicIdentityKey() {
  const key = identityKeyMaterial();
  return {
    algorithm: "Ed25519" as const,
    keyId: key.keyId,
    format: "spki-der-base64" as const,
    publicKey: key.publicKeyBase64,
    note: "Pin this key in the app. Rotate only with a new app build that trusts the new key.",
  };
}

/** Verification helper used by tests and native parity checks. */
export function verifyAppIdentity(
  payload: SignedIdentity,
  publicKeyBase64?: string
): boolean {
  const key = publicKeyBase64
    ? crypto.createPublicKey({
        key: Buffer.from(publicKeyBase64, "base64"),
        format: "der",
        type: "spki",
      })
    : identityKeyMaterial().publicKey;
  const {
    signature,
    etag: _etag,
    publicKeyUrl: _publicKeyUrl,
    algorithm: _algorithm,
    ...body
  } = payload;
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalize(body), "utf8"),
      key,
      Buffer.from(signature, "base64url")
    );
  } catch {
    return false;
  }
}
