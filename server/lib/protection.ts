import crypto from "node:crypto";
import { eq } from "drizzle-orm";
import { appProtection, type AppProtection } from "../../drizzle/schema";
import { ENV } from "../_core/env";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { normalizeHwid } from "./security";

const HASH_RE = /^[a-f0-9]{64}$/i;
const ED25519_PKCS8_PREFIX = Buffer.from(
  "302e020100300506032b657004220420",
  "hex"
);

export type ProtectionMode = "quarantine" | "purge";
export type ProtectionAction = "none" | "lock" | ProtectionMode;

export type ProtectionPatch = {
  selfDestructEnabled?: boolean;
  selfDestructMode?: ProtectionMode;
  selfDestructOnLicense?: boolean;
  selfDestructGraceSec?: number;
  expectedBinarySha256?: string | null;
  expectedSignatureSha256?: string | null;
  memoryOnlyAssets?: boolean;
  memoryOnlyMaxBytes?: number;
  endpointDiscovery?: boolean;
  endpointTtlSec?: number;
};

export type SignedEnvelope = {
  payload: string;
  signature: string;
  keyId: string;
};

export type ProtectionAttestationInput = {
  policy: Pick<
    AppProtection,
    | "selfDestructEnabled"
    | "selfDestructMode"
    | "selfDestructOnLicense"
    | "selfDestructGraceSec"
    | "expectedBinarySha256"
    | "expectedSignatureSha256"
  >;
  licenseRequired: boolean;
  licenseValid: boolean | null;
  binarySha256: string | null;
  signatureSha256: string | null;
};

export type ProtectionDecision = {
  valid: boolean;
  action: ProtectionAction;
  reasons: string[];
  graceSec: number;
  tamper: boolean;
};

export function normalizeSha256(value: unknown): string | null {
  if (value === null || value === undefined || value === "") return null;
  const text = String(value).trim().toLowerCase();
  if (!HASH_RE.test(text)) throw badRequest("sha256 must be 64 hexadecimal characters");
  return text;
}

function assertOptionalBoolean(value: unknown, label: string): void {
  if (value !== undefined && typeof value !== "boolean") {
    throw badRequest(`${label} must be a boolean`);
  }
}

function assertIntegerRange(
  value: unknown,
  label: string,
  min: number,
  max: number
): void {
  if (!Number.isInteger(value) || (value as number) < min || (value as number) > max) {
    throw badRequest(`${label} must be between ${min} and ${max}`);
  }
}

export function protectionDeviceHash(appId: number, hwid: unknown): string {
  const normalized = normalizeHwid(hwid);
  return crypto
    .createHash("sha256")
    .update(`cyberplague:protection:${appId}:${normalized}`, "utf8")
    .digest("hex");
}

/** Stable JSON used for signatures. Arrays keep order; object keys are sorted. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys
    .map(key => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}

function decodeKeyMaterial(raw: string): Buffer {
  const compact = raw.trim();
  const normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function asEd25519PrivateKey(key: crypto.KeyObject): crypto.KeyObject | null {
  return key.asymmetricKeyType === "ed25519" ? key : null;
}

/**
 * Resolve the Ed25519 key used for endpoint manifests and destructive
 * commands. Production should set CYBER_PLAGUE_ENDPOINT_SIGNING_KEY to a PKCS#8 DER or
 * a 32-byte seed. In development, a purpose key is derived from CYBER_PLAGUE_MASTER_KEY.
 * The private key never leaves the server.
 */
export function endpointSigningPrivateKey(
  env: NodeJS.ProcessEnv = process.env
): crypto.KeyObject | null {
  const explicit = String(env.CYBER_PLAGUE_ENDPOINT_SIGNING_KEY ?? "").trim();
  if (explicit) {
    try {
      if (explicit.includes("BEGIN")) {
        return asEd25519PrivateKey(crypto.createPrivateKey({ key: explicit, format: "pem" }));
      }
      const material = decodeKeyMaterial(explicit);
      if (material.length === 32) {
        return asEd25519PrivateKey(
          crypto.createPrivateKey({
            key: Buffer.concat([ED25519_PKCS8_PREFIX, material]),
            format: "der",
            type: "pkcs8",
          })
        );
      }
      return asEd25519PrivateKey(
        crypto.createPrivateKey({ key: material, format: "der", type: "pkcs8" })
      );
    } catch {
      return null;
    }
  }
  const master = String(env.CYBER_PLAGUE_MASTER_KEY ?? "").trim();
  if (!master) return null;
  const seed = crypto
    .createHmac("sha256", master)
    .update("cyberplague:endpoint-signing:v1")
    .digest();
  try {
    return asEd25519PrivateKey(
      crypto.createPrivateKey({
        key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
        format: "der",
        type: "pkcs8",
      })
    );
  } catch {
    return null;
  }
}

export function endpointSigningPublicKey(
  env: NodeJS.ProcessEnv = process.env
): { keyId: string; publicKey: string } | null {
  const privateKey = endpointSigningPrivateKey(env);
  if (!privateKey) return null;
  const spki = crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const raw = spki.subarray(spki.length - 32);
  return {
    keyId: crypto.createHash("sha256").update(raw).digest("hex").slice(0, 16),
    publicKey: raw.toString("base64url"),
  };
}

export function signProtectionPayload(
  payload: unknown,
  env: NodeJS.ProcessEnv = process.env
): SignedEnvelope | null {
  const privateKey = endpointSigningPrivateKey(env);
  const publicInfo = endpointSigningPublicKey(env);
  if (!privateKey || !publicInfo) return null;
  const bytes = Buffer.from(canonicalJson(payload), "utf8");
  return {
    payload: bytes.toString("base64url"),
    signature: crypto.sign(null, bytes, privateKey).toString("base64url"),
    keyId: publicInfo.keyId,
  };
}

export function verifyProtectionEnvelope(
  envelope: SignedEnvelope,
  publicKeyBase64: string
): unknown | null {
  try {
    const raw = Buffer.from(publicKeyBase64, "base64url");
    const spki = Buffer.concat([
      Buffer.from("302a300506032b6570032100", "hex"),
      raw,
    ]);
    const publicKey = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
    const bytes = Buffer.from(envelope.payload, "base64url");
    const signature = Buffer.from(envelope.signature, "base64url");
    if (!crypto.verify(null, bytes, publicKey, signature)) return null;
    return JSON.parse(bytes.toString("utf8"));
  } catch {
    return null;
  }
}

export function buildEndpointManifest(input: {
  appSlug: string;
  apiBase: string;
  mirrors: string[];
  ttlSec: number;
  policy: Pick<
    AppProtection,
    "memoryOnlyAssets" | "memoryOnlyMaxBytes" | "selfDestructEnabled" | "selfDestructMode" | "selfDestructGraceSec"
  >;
  env?: NodeJS.ProcessEnv;
}): SignedEnvelope | null {
  const now = Math.floor(Date.now() / 1000);
  const requestedTtl = Number(input.ttlSec);
  const ttl = Math.min(
    Math.max(Number.isFinite(requestedTtl) ? Math.trunc(requestedTtl) : 300, 30),
    3600
  );
  return signProtectionPayload(
    {
      v: 1,
      type: "cyberplague.endpoint-manifest",
      app: input.appSlug,
      apiBase: input.apiBase,
      mirrors: input.mirrors,
      iat: now,
      exp: now + ttl,
      nonce: crypto.randomBytes(12).toString("base64url"),
      memoryOnlyAssets: input.policy.memoryOnlyAssets,
      memoryOnlyMaxBytes: input.policy.memoryOnlyMaxBytes,
      selfDestruct: {
        enabled: input.policy.selfDestructEnabled,
        mode: input.policy.selfDestructMode,
        graceSec: input.policy.selfDestructGraceSec,
      },
    },
    input.env
  );
}

export function issueDestructCommand(input: {
  appSlug: string;
  appId: number;
  hwid: string;
  policy: Pick<
    AppProtection,
    "selfDestructMode" | "selfDestructGraceSec"
  >;
  reasons: string[];
  env?: NodeJS.ProcessEnv;
}): SignedEnvelope | null {
  const now = Math.floor(Date.now() / 1000);
  const requestedGrace = Number(input.policy.selfDestructGraceSec);
  const grace = Math.min(
    Math.max(Number.isFinite(requestedGrace) ? Math.trunc(requestedGrace) : 300, 30),
    86_400
  );
  return signProtectionPayload(
    {
      v: 1,
      type: "cyberplague.self-destruct",
      app: input.appSlug,
      deviceHash: protectionDeviceHash(input.appId, input.hwid),
      action: input.policy.selfDestructMode,
      reasons: input.reasons,
      iat: now,
      exp: now + grace,
      nonce: crypto.randomBytes(16).toString("base64url"),
      keyId: endpointSigningPublicKey(input.env)?.keyId ?? null,
    },
    input.env
  );
}

export function evaluateProtectionAttestation(
  input: ProtectionAttestationInput
): ProtectionDecision {
  const reasons: string[] = [];
  const binary = normalizeSha256(input.binarySha256);
  const signature = normalizeSha256(input.signatureSha256);

  if (input.licenseRequired && input.licenseValid !== true) {
    reasons.push("license_invalid");
  }
  if (!binary) {
    reasons.push("binary_hash_missing");
  } else if (
    input.policy.expectedBinarySha256 &&
    binary !== input.policy.expectedBinarySha256.toLowerCase()
  ) {
    reasons.push("binary_mismatch");
  }
  if (input.policy.expectedSignatureSha256) {
    if (!signature) reasons.push("signature_hash_missing");
    else if (signature !== input.policy.expectedSignatureSha256.toLowerCase()) {
      reasons.push("signature_mismatch");
    }
  }

  const tamper = reasons.some(
    reason => reason === "binary_mismatch" || reason === "signature_mismatch"
  );
  const licenseFailure = reasons.includes("license_invalid");
  const destructive =
    input.policy.selfDestructEnabled &&
    (tamper || (licenseFailure && input.policy.selfDestructOnLicense));
  const action: ProtectionAction = destructive
    ? input.policy.selfDestructMode
    : reasons.length > 0
      ? "lock"
      : "none";

  return {
    valid: reasons.length === 0,
    action,
    reasons,
    graceSec: input.policy.selfDestructGraceSec,
    tamper,
  };
}

export async function getProtectionPolicy(appId: number): Promise<AppProtection> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const existing = await db
    .select()
    .from(appProtection)
    .where(eq(appProtection.appId, appId))
    .limit(1);
  if (existing.length > 0) return existing[0];
  await db.insert(appProtection).values({ appId }).onDuplicateKeyUpdate({ set: { appId } });
  const created = await db
    .select()
    .from(appProtection)
    .where(eq(appProtection.appId, appId))
    .limit(1);
  if (!created[0]) throw notFound("Protection policy unavailable");
  return created[0];
}

export async function updateProtectionPolicy(
  appId: number,
  patch: ProtectionPatch
): Promise<AppProtection> {
  assertOptionalBoolean(patch.selfDestructEnabled, "selfDestructEnabled");
  assertOptionalBoolean(patch.selfDestructOnLicense, "selfDestructOnLicense");
  assertOptionalBoolean(patch.memoryOnlyAssets, "memoryOnlyAssets");
  assertOptionalBoolean(patch.endpointDiscovery, "endpointDiscovery");
  if (patch.selfDestructGraceSec !== undefined) {
    assertIntegerRange(patch.selfDestructGraceSec, "selfDestructGraceSec", 30, 86_400);
  }
  if (patch.memoryOnlyMaxBytes !== undefined) {
    assertIntegerRange(patch.memoryOnlyMaxBytes, "memoryOnlyMaxBytes", 1_048_576, 536_870_912);
  }
  if (patch.endpointTtlSec !== undefined) {
    assertIntegerRange(patch.endpointTtlSec, "endpointTtlSec", 30, 3600);
  }
  if (
    patch.selfDestructMode !== undefined &&
    patch.selfDestructMode !== "quarantine" &&
    patch.selfDestructMode !== "purge"
  ) {
    throw badRequest("selfDestructMode must be quarantine or purge");
  }
  if (patch.expectedBinarySha256 !== undefined) {
    normalizeSha256(patch.expectedBinarySha256);
  }
  if (patch.expectedSignatureSha256 !== undefined) {
    normalizeSha256(patch.expectedSignatureSha256);
  }

  const current = await getProtectionPolicy(appId);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  await db
    .update(appProtection)
    .set({
      ...(patch.selfDestructEnabled !== undefined
        ? { selfDestructEnabled: patch.selfDestructEnabled }
        : {}),
      ...(patch.selfDestructMode !== undefined
        ? { selfDestructMode: patch.selfDestructMode }
        : {}),
      ...(patch.selfDestructOnLicense !== undefined
        ? { selfDestructOnLicense: patch.selfDestructOnLicense }
        : {}),
      ...(patch.selfDestructGraceSec !== undefined
        ? { selfDestructGraceSec: patch.selfDestructGraceSec }
        : {}),
      ...(patch.expectedBinarySha256 !== undefined
        ? { expectedBinarySha256: normalizeSha256(patch.expectedBinarySha256) }
        : {}),
      ...(patch.expectedSignatureSha256 !== undefined
        ? { expectedSignatureSha256: normalizeSha256(patch.expectedSignatureSha256) }
        : {}),
      ...(patch.memoryOnlyAssets !== undefined
        ? { memoryOnlyAssets: patch.memoryOnlyAssets }
        : {}),
      ...(patch.memoryOnlyMaxBytes !== undefined
        ? { memoryOnlyMaxBytes: patch.memoryOnlyMaxBytes }
        : {}),
      ...(patch.endpointDiscovery !== undefined
        ? { endpointDiscovery: patch.endpointDiscovery }
        : {}),
      ...(patch.endpointTtlSec !== undefined ? { endpointTtlSec: patch.endpointTtlSec } : {}),
    })
    .where(eq(appProtection.id, current.id));
  return getProtectionPolicy(appId);
}

export function publicProtectionPolicy(policy: AppProtection) {
  return {
    selfDestructEnabled: policy.selfDestructEnabled,
    selfDestructMode: policy.selfDestructMode,
    selfDestructOnLicense: policy.selfDestructOnLicense,
    selfDestructGraceSec: policy.selfDestructGraceSec,
    expectedBinarySha256: policy.expectedBinarySha256,
    expectedSignatureSha256: policy.expectedSignatureSha256,
    memoryOnlyAssets: policy.memoryOnlyAssets,
    memoryOnlyMaxBytes: policy.memoryOnlyMaxBytes,
    endpointDiscovery: policy.endpointDiscovery,
    endpointTtlSec: policy.endpointTtlSec,
    endpointKeyEpoch: policy.endpointKeyEpoch,
    signingConfigured: Boolean(endpointSigningPublicKey()),
    updatedAt: policy.updatedAt.toISOString(),
  };
}
