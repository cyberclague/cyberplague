import crypto from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import {
  trustAnchors,
  trustChallenges,
  trustLeases,
  type App,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { ApiError, badRequest, forbidden, notFound } from "./http-error";
import {
  normalizeApkCertSha256,
  normalizePackageName,
  resolvePackagePin,
} from "./package-pins";
import {
  binaryPolicyError,
  resolveBinaryPolicy,
  type BinaryPolicy,
  type BinaryStatus,
} from "./binaries";
import { signProtectionPayload, type SignedEnvelope } from "./protection";
import { normalizeHwid } from "./security";
import { resolveVersionPolicy } from "./version-guard";
import {
  issueHardwareChallenge,
  verifyHardwareAttestation,
} from "./hardware-attestation";
import {
  deriveHardwareFingerprint,
  formatHardwareFingerprintShort,
  resolveTrustFingerprintSecret,
  TRUST_FINGERPRINT_VERSION,
} from "./trust-fingerprint";
import {
  deriveSiliconFingerprint,
  formatSiliconFingerprintShort,
  resolveTrustSiliconSecret,
  TRUST_SILICON_VERSION,
} from "./trust-silicon";

export const TRUST_LIMITS = {
  challengeTtlSec: 60,
  leaseTtlSec: 600,
  maxLeaseTtlSec: 3600,
  maxAnchorsPerDevice: 8,
} as const;

export const TRUST_CAPABILITIES = ["shell", "modules"] as const;

/**
 * The Key Attestation challenge is baked into the key certificate at
 * generation time, before the server has created the anchorId. The challenge
 * therefore carries this purpose label instead. The actual anchor binding is
 * enforced later by the leaf-key fingerprint, device hash and application
 * proof checks in `attestTrustAnchor`.
 */
export const TRUST_ANCHOR_CHALLENGE_SUBJECT = "trust-anchor-pending";

export type TrustSecurityLevel = "strongbox" | "tee" | "software" | "unknown";
export type TrustLevel = "basic" | "attested" | "strongbox" | "untrusted";
export type TrustPinStatus = "matched" | "missing";

export type TrustPublicKey = {
  /** Canonical SPKI DER, base64url. */
  publicKey: string;
  publicKeySha256: string;
  keyObject: crypto.KeyObject;
};

export type TrustLeasePayload = {
  typ: "cyberplague.trust.lease";
  ver: 1;
  leaseId: string;
  appId: number;
  appSlug: string;
  packageName: string;
  apkCertSha256: string;
  binaryId: number | null;
  binaryStatus: BinaryStatus;
  deviceHash: string;
  anchorId: string;
  hardwareFingerprint: string | null;
  /**
   * Silicon-anchored identity of the attested key. Optional on the wire for
   * compatibility with clients that predate this field; always populated by
   * the current server when the anchor has an attested key.
   */
  siliconFingerprint?: string | null;
  version: string;
  versionCode: number | null;
  trustLevel: TrustLevel;
  capabilities: string[];
  issuedAt: number;
  expiresAt: number;
};

export type TrustPolicyResult = {
  allowed: boolean;
  trustLevel: TrustLevel;
  pinStatus: TrustPinStatus;
  binaryStatus: BinaryStatus;
  binaryId: number | null;
  reasons: string[];
};

function randomId(bytes = 16): string {
  return crypto.randomBytes(bytes).toString("hex");
}

function sha256Hex(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function decodeBase64(value: string): Buffer {
  const normalized = value.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function encodeBase64Url(value: Buffer): string {
  return value.toString("base64url");
}

/**
 * Accepts an Android Keystore EC P-256 public key as SPKI DER (base64url or
 * standard base64) or PEM. Rejects RSA, Ed25519 and non-P-256 curves so a
 * client cannot downgrade the anchor to a weaker key type.
 */
export function normalizeTrustPublicKey(value: unknown): TrustPublicKey {
  const raw = String(value ?? "").trim();
  if (!raw) throw badRequest("publicKey is required");
  if (raw.length > 2048) throw badRequest("publicKey is too large");

  let keyObject: crypto.KeyObject;
  try {
    if (raw.includes("BEGIN PUBLIC KEY")) {
      keyObject = crypto.createPublicKey({ key: raw, format: "pem" });
    } else {
      const der = decodeBase64(raw);
      keyObject = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
    }
  } catch {
    throw badRequest("publicKey must be a valid SPKI public key");
  }

  if (keyObject.asymmetricKeyType !== "ec") {
    throw badRequest("publicKey must be an EC P-256 key");
  }
  const curve = String(
    (keyObject.asymmetricKeyDetails as { namedCurve?: string } | undefined)?.namedCurve ?? ""
  ).toLowerCase();
  if (curve !== "prime256v1" && curve !== "secp256r1") {
    throw badRequest("publicKey must use the P-256 curve");
  }

  const der = keyObject.export({ format: "der", type: "spki" });
  return {
    publicKey: encodeBase64Url(der),
    publicKeySha256: sha256Hex(der),
    keyObject,
  };
}

export function normalizeTrustSecurityLevel(value: unknown): TrustSecurityLevel {
  const level = String(value ?? "").trim().toLowerCase();
  if (level === "strongbox" || level === "tee" || level === "software") return level;
  return "unknown";
}

export function trustDeviceHash(appId: number, hwid: unknown): string {
  const normalized = normalizeHwid(hwid);
  if (!normalized) throw badRequest("hwid is required");
  return sha256Hex(`cyberplague:trust:${appId}:${normalized}`);
}

export function createTrustChallengeContext(input: {
  appId: number;
  anchorId: string;
  nonce: string;
  expiresAt: number;
}): string {
  return [
    "cyberplague.trust.v1",
    `app=${input.appId}`,
    `anchor=${input.anchorId}`,
    `nonce=${input.nonce}`,
    `exp=${input.expiresAt}`,
  ].join("|");
}

export function verifyTrustSignature(input: {
  publicKey: crypto.KeyObject | string;
  context: string;
  signature: string;
}): boolean {
  let key = input.publicKey;
  if (typeof key === "string") {
    key = normalizeTrustPublicKey(key).keyObject;
  }
  const signature = decodeBase64(String(input.signature ?? ""));
  if (signature.length < 64 || signature.length > 80) return false;
  try {
    return crypto.verify(
      "sha256",
      Buffer.from(input.context, "utf8"),
      key,
      signature
    );
  } catch {
    return false;
  }
}

export function assertTrustChallengeUsable(input: {
  status: "pending" | "passed" | "failed" | "expired";
  expiresAt: Date | number;
  now?: number;
}): void {
  if (input.status !== "pending") {
    throw new ApiError(409, "challenge_replayed", "This challenge was already used");
  }
  const expiresAt =
    input.expiresAt instanceof Date ? input.expiresAt.getTime() : Number(input.expiresAt);
  if (!Number.isFinite(expiresAt) || expiresAt <= (input.now ?? Date.now())) {
    throw new ApiError(410, "challenge_expired", "Trust challenge expired");
  }
}

export function isTrustLeaseFresh(
  payload: Pick<TrustLeasePayload, "expiresAt">,
  now = Math.floor(Date.now() / 1000)
): boolean {
  return Number.isFinite(payload.expiresAt) && payload.expiresAt > now;
}

export function evaluateTrustPolicy(input: {
  anchor: {
    status: "active" | "revoked" | "expired";
    trustLevel: TrustLevel;
    deviceHash: string;
    packageName: string;
    apkCertSha256: string;
  };
  packageName: string;
  apkCertSha256: string;
  deviceHash: string;
  pinStatus: TrustPinStatus;
  binaryPolicy?: BinaryPolicy;
  versionBlocked: boolean;
  requireAttested?: boolean;
  now?: number;
}): TrustPolicyResult {
  const binaryPolicy: BinaryPolicy = input.binaryPolicy ?? {
    allowed: true,
    status: "legacy_pin",
    binaryId: null,
    source: "legacy_pin",
    reason: null,
    enforced: false,
  };
  const reasons: string[] = [];
  if (input.anchor.status !== "active") reasons.push(`anchor_${input.anchor.status}`);
  if (input.anchor.trustLevel === "untrusted") reasons.push("anchor_untrusted");
  if (input.anchor.deviceHash !== input.deviceHash) reasons.push("anchor_device_mismatch");
  if (input.anchor.packageName !== input.packageName) reasons.push("anchor_package_mismatch");
  if (input.anchor.apkCertSha256 !== input.apkCertSha256) reasons.push("anchor_certificate_mismatch");
  if (input.pinStatus === "missing") reasons.push("package_pin_missing");
  if (input.versionBlocked) reasons.push("version_blocked");
  if (input.requireAttested && input.anchor.trustLevel === "basic") {
    reasons.push("anchor_not_attested");
  }
  if (input.binaryPolicy && binaryPolicy.status === "legacy_pin") reasons.push("legacy_pin");
  if (!binaryPolicy.allowed) {
    reasons.push(
      binaryPolicy.status === "revoked"
        ? "binary_revoked"
        : binaryPolicy.status === "cert_mismatch"
          ? "binary_cert_mismatch"
          : binaryPolicy.status === "version_mismatch"
            ? "binary_version_mismatch"
            : binaryPolicy.status === "superseded"
              ? "binary_superseded"
              : "binary_not_registered"
    );
  }

  const hardFailure = reasons.some(reason =>
    [
      "anchor_revoked",
      "anchor_expired",
      "anchor_untrusted",
      "anchor_device_mismatch",
      "anchor_package_mismatch",
      "anchor_certificate_mismatch",
      "anchor_not_attested",
      "version_blocked",
      "binary_not_registered",
      "binary_revoked",
      "binary_cert_mismatch",
      "binary_version_mismatch",
      "binary_superseded",
    ].includes(reason)
  );

  const trustLevel: TrustLevel = hardFailure
    ? "untrusted"
    : input.pinStatus === "missing"
      ? "basic"
      : input.anchor.trustLevel;

  return {
    allowed: !hardFailure,
    trustLevel,
    pinStatus: input.pinStatus,
    binaryStatus: binaryPolicy.status,
    binaryId: binaryPolicy.binaryId,
    reasons,
  };
}

export function buildTrustLeasePayload(input: {
  app: Pick<App, "id" | "slug">;
  leaseId: string;
  anchorId: string;
  packageName: string;
  apkCertSha256: string;
  binaryId?: number | null;
  binaryStatus?: BinaryStatus;
  deviceHash: string;
  hardwareFingerprint?: string | null;
  siliconFingerprint?: string | null;
  version: string;
  versionCode?: number | null;
  trustLevel: TrustLevel;
  capabilities?: string[];
  issuedAt?: number;
  ttlSec?: number;
}): TrustLeasePayload {
  const issuedAt = input.issuedAt ?? Math.floor(Date.now() / 1000);
  const requestedTtl = Number.isFinite(input.ttlSec)
    ? Number(input.ttlSec)
    : TRUST_LIMITS.leaseTtlSec;
  const ttlSec = Math.min(
    Math.max(requestedTtl, 60),
    TRUST_LIMITS.maxLeaseTtlSec
  );
  return {
    typ: "cyberplague.trust.lease",
    ver: 1,
    leaseId: input.leaseId,
    appId: input.app.id,
    appSlug: input.app.slug,
    packageName: input.packageName,
    apkCertSha256: input.apkCertSha256,
    binaryId: input.binaryId ?? null,
    binaryStatus: input.binaryStatus ?? "missing",
    deviceHash: input.deviceHash,
    anchorId: input.anchorId,
    hardwareFingerprint: input.hardwareFingerprint ?? null,
    siliconFingerprint: input.siliconFingerprint ?? null,
    version: input.version,
    versionCode: input.versionCode ?? null,
    trustLevel: input.trustLevel,
    capabilities: input.capabilities ?? [...TRUST_CAPABILITIES],
    issuedAt,
    expiresAt: issuedAt + ttlSec,
  };
}

export function signTrustLease(payload: TrustLeasePayload): SignedEnvelope {
  const envelope = signProtectionPayload(payload);
  if (!envelope) {
    throw new ApiError(
      503,
      "signing_key_unavailable",
      "The server signing key is not configured"
    );
  }
  return envelope;
}

export type AnchorSiliconIdentity = {
  fingerprint: string | null;
  short: string | null;
  classFingerprint: string | null;
  classShort: string | null;
  version: number;
  boundAt: Date | null;
  /** True when the value was recomputed because the row predates the column. */
  derived: boolean;
};

/**
 * Reads the silicon identity of an anchor. Anchors created before migration
 * 0021 have no stored value; for those the per-key fingerprint is recomputed
 * from the public key and attested security level. The hardware class cannot
 * be recomputed without the RootOfTrust boot key, so it stays null until the
 * anchor is re-attested or rotated.
 */
export function resolveAnchorSiliconIdentity(anchor: {
  siliconFingerprint: string | null;
  siliconClassFingerprint: string | null;
  siliconFingerprintVersion: number | null;
  siliconFingerprintBoundAt: Date | null;
  publicKeySha256: string;
  securityLevel: TrustSecurityLevel;
}): AnchorSiliconIdentity {
  if (anchor.siliconFingerprint) {
    return {
      fingerprint: anchor.siliconFingerprint,
      short: formatSiliconFingerprintShort(anchor.siliconFingerprint),
      classFingerprint: anchor.siliconClassFingerprint,
      classShort: anchor.siliconClassFingerprint
        ? formatSiliconFingerprintShort(anchor.siliconClassFingerprint)
        : null,
      version: anchor.siliconFingerprintVersion ?? TRUST_SILICON_VERSION,
      boundAt: anchor.siliconFingerprintBoundAt,
      derived: false,
    };
  }

  try {
    const silicon = deriveSiliconFingerprint(
      {
        publicKeySha256: anchor.publicKeySha256,
        securityLevel: anchor.securityLevel,
      },
      resolveTrustSiliconSecret()
    );
    return {
      fingerprint: silicon.fingerprint,
      short: silicon.short,
      classFingerprint: null,
      classShort: null,
      version: silicon.version,
      boundAt: anchor.siliconFingerprintBoundAt,
      derived: true,
    };
  } catch {
    return {
      fingerprint: null,
      short: null,
      classFingerprint: null,
      classShort: null,
      version: anchor.siliconFingerprintVersion ?? TRUST_SILICON_VERSION,
      boundAt: anchor.siliconFingerprintBoundAt,
      derived: false,
    };
  }
}

async function getAnchor(appId: number, anchorId: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(trustAnchors)
    .where(and(eq(trustAnchors.appId, appId), eq(trustAnchors.anchorId, anchorId)))
    .limit(1);
  return rows[0] ?? null;
}

export async function registerTrustAnchor(input: {
  app: App;
  packageName: unknown;
  apkCertSha256: unknown;
  publicKey: unknown;
  hwid: unknown;
  securityLevel?: unknown;
  appVersion?: unknown;
}) {
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  const publicKey = normalizeTrustPublicKey(input.publicKey);
  const deviceHash = trustDeviceHash(input.app.id, input.hwid);
  const securityLevel = normalizeTrustSecurityLevel(input.securityLevel);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const pin = await resolvePackagePin(input.app.id, packageName);
  if (pin && pin.apkCertSha256 !== apkCertSha256) {
    throw new ApiError(403, "package_mismatch", "The APK certificate does not match the active pin");
  }
  const binaryPolicy = await resolveBinaryPolicy({
    appId: input.app.id,
    packageName,
    apkCertSha256,
  });
  if (!binaryPolicy.allowed) throw binaryPolicyError(binaryPolicy);

  // Revocation is device-bound, not key-bound. Without this check a client
  // could delete its Keystore key and register a fresh anchor with the same
  // deviceHash to escape a revoked anchor.
  const revokedDevice = await db
    .select({ id: trustAnchors.id })
    .from(trustAnchors)
    .where(
      and(
        eq(trustAnchors.appId, input.app.id),
        eq(trustAnchors.deviceHash, deviceHash),
        eq(trustAnchors.status, "revoked")
      )
    )
    .limit(1);
  if (revokedDevice.length > 0) {
    throw new ApiError(403, "device_revoked", "This device has a revoked trust anchor");
  }

  const existing = await db
    .select()
    .from(trustAnchors)
    .where(
      and(
        eq(trustAnchors.appId, input.app.id),
        eq(trustAnchors.publicKeySha256, publicKey.publicKeySha256)
      )
    )
    .limit(1);

  if (existing.length > 0) {
    const anchor = existing[0];
    if (anchor.deviceHash !== deviceHash) {
      throw new ApiError(
        403,
        "anchor_device_mismatch",
        "This trust anchor belongs to another device"
      );
    }
    if (anchor.status !== "active") {
      throw new ApiError(403, `anchor_${anchor.status}`, "This trust anchor is not active");
    }
    await db
      .update(trustAnchors)
      .set({
        packageName,
        apkCertSha256,
        securityLevel,
        lastSeenAt: new Date(),
      })
      .where(eq(trustAnchors.id, anchor.id));
    return {
      anchorId: anchor.anchorId,
      packageName,
      apkCertSha256,
      deviceHash,
      securityLevel,
      trustLevel: anchor.trustLevel,
      pinStatus: pin ? ("matched" as const) : ("missing" as const),
      binaryStatus: binaryPolicy.status,
      binaryId: binaryPolicy.binaryId,
      createdAt: anchor.createdAt.toISOString(),
      existing: true,
    };
  }

  const deviceAnchors = await db
    .select({ id: trustAnchors.id })
    .from(trustAnchors)
    .where(and(eq(trustAnchors.appId, input.app.id), eq(trustAnchors.deviceHash, deviceHash)))
    .limit(TRUST_LIMITS.maxAnchorsPerDevice + 1);
  if (deviceAnchors.length >= TRUST_LIMITS.maxAnchorsPerDevice) {
    throw new ApiError(429, "anchor_limit", "Too many trust anchors for this device");
  }

  const anchorId = randomId(16);
  await db.insert(trustAnchors).values({
    appId: input.app.id,
    anchorId,
    packageName,
    apkCertSha256,
    publicKey: publicKey.publicKey,
    publicKeySha256: publicKey.publicKeySha256,
    securityLevel,
    deviceHash,
    trustLevel: "basic",
  });

  return {
    anchorId,
    packageName,
    apkCertSha256,
    deviceHash,
    securityLevel,
    trustLevel: "basic" as const,
    pinStatus: pin ? ("matched" as const) : ("missing" as const),
    binaryStatus: binaryPolicy.status,
    binaryId: binaryPolicy.binaryId,
    createdAt: new Date().toISOString(),
    existing: false,
  };
}

/**
 * Promotes an existing trust anchor only when the Key Attestation leaf is the
 * same key as the anchor and its `attestationApplicationId` matches an active
 * binary. This is the bridge between Phase 2B's application proof and the
 * short-lived lease policy.
 */
export async function attestTrustAnchor(input: {
  app: App;
  anchorId: string;
  hwid: unknown;
  challengeId: string;
  attestation: unknown;
}) {
  console.log(
    "[trust] attest start",
    JSON.stringify({
      anchorId: input.anchorId,
      challengeId: input.challengeId,
      hasAttestation: input.attestation !== undefined && input.attestation !== null,
    })
  );
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const deviceHash = trustDeviceHash(input.app.id, input.hwid);
  const anchor = await getAnchor(input.app.id, input.anchorId);
  if (!anchor) throw notFound("Trust anchor not found");
  if (anchor.status !== "active") {
    throw new ApiError(403, `anchor_${anchor.status}`, "This trust anchor is not active");
  }
  if (anchor.deviceHash !== deviceHash) {
    throw new ApiError(403, "anchor_device_mismatch", "This trust anchor belongs to another device");
  }

  const hardwareDeviceHash = sha256Hex(String(input.hwid ?? "").trim());
  const report = await verifyHardwareAttestation({
    app: input.app,
    challengeId: input.challengeId,
    subject: TRUST_ANCHOR_CHALLENGE_SUBJECT,
    deviceHash: hardwareDeviceHash,
    attestation: input.attestation,
  });
  if (!report.accepted) {
    throw new ApiError(403, "attestation_not_accepted", "Hardware attestation was not accepted", {
      reasons: report.reasons,
      applicationProof: report.applicationProof,
    });
  }
  if (!report.applicationProof.verified) {
    throw new ApiError(403, "attestation_app_id_required", "The attested app is not an active binary", {
      reasons: report.applicationProof.reasons,
      applicationProof: report.applicationProof,
    });
  }
  if (!report.keyFingerprint || report.keyFingerprint !== anchor.publicKeySha256) {
    throw new ApiError(
      403,
      "anchor_key_mismatch",
      "The attestation key is not the registered trust anchor key"
    );
  }
  if (
    report.packageName !== anchor.packageName ||
    report.apkCertSha256 !== anchor.apkCertSha256
  ) {
    throw new ApiError(
      403,
      "anchor_package_mismatch",
      "The attested package does not match the registered anchor"
    );
  }

  const trustLevel: TrustLevel =
    report.applicationTrustLevel === "strongbox" ? "strongbox" : "attested";
  const securityLevel: TrustSecurityLevel =
    report.trustLevel === "none" ? "unknown" : report.trustLevel;
  const fingerprint = deriveHardwareFingerprint(
    {
      appId: input.app.id,
      deviceHash,
      publicKeySha256: anchor.publicKeySha256,
      packageName: anchor.packageName,
      apkCertSha256: anchor.apkCertSha256,
      securityLevel,
      verifiedBootState: report.verifiedBootState,
      deviceLocked: report.deviceLocked,
      verifiedBootKeySha256: report.verifiedBootKeySha256,
    },
    resolveTrustFingerprintSecret()
  );
  const hardwareFingerprint = anchor.hardwareFingerprint ?? fingerprint.fingerprint;
  const fingerprintStable =
    !anchor.hardwareFingerprint || anchor.hardwareFingerprint === fingerprint.fingerprint;
  const fingerprintBoundAt = anchor.fingerprintBoundAt ?? new Date();
  const silicon = deriveSiliconFingerprint(
    {
      publicKeySha256: anchor.publicKeySha256,
      securityLevel,
      verifiedBootKeySha256: report.verifiedBootKeySha256,
    },
    resolveTrustSiliconSecret()
  );
  const siliconFingerprint = anchor.siliconFingerprint ?? silicon.fingerprint;
  const siliconClassFingerprint =
    anchor.siliconClassFingerprint ?? silicon.classFingerprint;
  const siliconStable =
    !anchor.siliconFingerprint || anchor.siliconFingerprint === silicon.fingerprint;
  const siliconFingerprintBoundAt = anchor.siliconFingerprintBoundAt ?? new Date();
  await db
    .update(trustAnchors)
    .set({
      trustLevel,
      securityLevel,
      lastSeenAt: new Date(),
      ...(anchor.hardwareFingerprint
        ? {}
        : {
            hardwareFingerprint: fingerprint.fingerprint,
            fingerprintVersion: fingerprint.version,
            fingerprintBoundAt,
          }),
      ...(anchor.siliconFingerprint
        ? {}
        : {
            siliconFingerprint: silicon.fingerprint,
            siliconFingerprintVersion: silicon.version,
            siliconFingerprintBoundAt,
          }),
      ...(anchor.siliconClassFingerprint
        ? {}
        : { siliconClassFingerprint: silicon.classFingerprint }),
    })
    .where(eq(trustAnchors.id, anchor.id));

  console.log(
    "[trust] attest accepted",
    JSON.stringify({
      anchorId: anchor.anchorId,
      trustLevel,
      securityLevel,
      hardwareFingerprintShort: formatHardwareFingerprintShort(hardwareFingerprint),
      siliconFingerprintShort: silicon.short,
      siliconClassFingerprintShort: silicon.classShort,
      siliconFingerprintStable: siliconStable,
    })
  );

  return {
    anchorId: anchor.anchorId,
    packageName: anchor.packageName,
    apkCertSha256: anchor.apkCertSha256,
    deviceHash,
    securityLevel,
    trustLevel,
    applicationTrustLevel: report.applicationTrustLevel,
    applicationProof: report.applicationProof,
    binaryId: report.applicationProof.binaryId,
    keyFingerprint: report.keyFingerprint,
    hardwareFingerprint,
    hardwareFingerprintShort: formatHardwareFingerprintShort(hardwareFingerprint),
    fingerprintVersion: anchor.fingerprintVersion ?? TRUST_FINGERPRINT_VERSION,
    fingerprintBoundAt: fingerprintBoundAt.toISOString(),
    fingerprintStable,
    siliconFingerprint,
    siliconFingerprintShort: formatSiliconFingerprintShort(siliconFingerprint),
    siliconClassFingerprint,
    siliconClassFingerprintShort: siliconClassFingerprint
      ? formatSiliconFingerprintShort(siliconClassFingerprint)
      : null,
    siliconFingerprintVersion: anchor.siliconFingerprintVersion ?? silicon.version,
    siliconFingerprintBoundAt: siliconFingerprintBoundAt.toISOString(),
    siliconFingerprintStable: siliconStable,
    reasons: report.reasons,
    verifiedAt: new Date().toISOString(),
  };
}

/**
 * Issues the hardware challenge that must exist before the Android Keystore
 * key is generated. The client passes the challenge bytes to
 * `KeyGenParameterSpec.setAttestationChallenge`, registers the resulting
 * public key as a trust anchor, then calls `/trust/anchor/attest`.
 */
export function trustAnchorChallengeBinding<T extends Pick<App, "id" | "slug">>(
  app: T,
  hwid: unknown
) {
  const rawHwid = String(hwid ?? "").trim();
  if (!rawHwid) throw badRequest("hwid is required");
  return {
    app,
    subject: TRUST_ANCHOR_CHALLENGE_SUBJECT,
    deviceHash: sha256Hex(rawHwid),
  };
}

export async function issueTrustAnchorChallenge(input: {
  app: App;
  hwid: unknown;
}) {
  return issueHardwareChallenge(trustAnchorChallengeBinding(input.app, input.hwid));
}

export async function issueTrustChallenge(input: {
  app: App;
  anchorId: string;
  hwid: unknown;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const anchor = await getAnchor(input.app.id, input.anchorId);
  if (!anchor) throw notFound("Trust anchor not found");
  if (anchor.status !== "active") {
    throw new ApiError(403, `anchor_${anchor.status}`, "This trust anchor is not active");
  }
  const deviceHash = trustDeviceHash(input.app.id, input.hwid);
  if (anchor.deviceHash !== deviceHash) {
    throw new ApiError(403, "anchor_device_mismatch", "This trust anchor belongs to another device");
  }

  const now = Date.now();
  await db
    .update(trustChallenges)
    .set({ status: "expired" })
    .where(
      and(
        eq(trustChallenges.appId, input.app.id),
        eq(trustChallenges.anchorId, input.anchorId),
        eq(trustChallenges.status, "pending")
      )
    );

  const challengeId = randomId(16);
  const nonce = randomId(24);
  const expiresAtMs = now + TRUST_LIMITS.challengeTtlSec * 1000;
  const context = createTrustChallengeContext({
    appId: input.app.id,
    anchorId: input.anchorId,
    nonce,
    expiresAt: expiresAtMs,
  });
  await db.insert(trustChallenges).values({
    appId: input.app.id,
    anchorId: input.anchorId,
    challengeId,
    context,
    expiresAt: new Date(expiresAtMs),
  });
  await db
    .update(trustAnchors)
    .set({ lastSeenAt: new Date() })
    .where(eq(trustAnchors.id, anchor.id));

  return {
    challengeId,
    nonce,
    context,
    algorithm: "ECDSA-P256-SHA256",
    expiresAt: new Date(expiresAtMs).toISOString(),
    ttlSec: TRUST_LIMITS.challengeTtlSec,
  };
}

export async function issueTrustLease(input: {
  app: App;
  anchorId: string;
  challengeId: string;
  signature: string;
  hwid: unknown;
  packageName: unknown;
  apkCertSha256: unknown;
  version: unknown;
  versionCode?: unknown;
  ttlSec?: number;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  const deviceHash = trustDeviceHash(input.app.id, input.hwid);
  const anchor = await getAnchor(input.app.id, input.anchorId);
  if (!anchor) throw notFound("Trust anchor not found");
  if (anchor.status !== "active") {
    throw new ApiError(403, `anchor_${anchor.status}`, "This trust anchor is not active");
  }
  if (anchor.deviceHash !== deviceHash) {
    throw new ApiError(403, "anchor_device_mismatch", "This trust anchor belongs to another device");
  }

  const challengeRows = await db
    .select()
    .from(trustChallenges)
    .where(
      and(
        eq(trustChallenges.appId, input.app.id),
        eq(trustChallenges.anchorId, input.anchorId),
        eq(trustChallenges.challengeId, input.challengeId)
      )
    )
    .limit(1);
  const challenge = challengeRows[0];
  if (!challenge) throw notFound("Trust challenge not found");
  try {
    assertTrustChallengeUsable({
      status: challenge.status,
      expiresAt: challenge.expiresAt,
    });
  } catch (error) {
    if (error instanceof ApiError && error.code === "challenge_expired") {
      await db
        .update(trustChallenges)
        .set({ status: "expired" })
        .where(eq(trustChallenges.id, challenge.id));
    }
    throw error;
  }
  if (
    !verifyTrustSignature({
      publicKey: anchor.publicKey,
      context: challenge.context,
      signature: input.signature,
    })
  ) {
    await db
      .update(trustChallenges)
      .set({ status: "failed", verifiedAt: new Date() })
      .where(eq(trustChallenges.id, challenge.id));
    throw new ApiError(403, "signature_invalid", "Trust challenge signature did not verify");
  }

  if (anchor.packageName !== packageName || anchor.apkCertSha256 !== apkCertSha256) {
    throw new ApiError(
      403,
      "anchor_package_mismatch",
      "The lease request does not match the registered anchor"
    );
  }

  const pin = await resolvePackagePin(input.app.id, packageName);
  if (pin && pin.apkCertSha256 !== apkCertSha256) {
    throw new ApiError(403, "package_mismatch", "The APK certificate does not match the active pin");
  }

  const version = String(input.version ?? "").trim();
  if (!version) throw badRequest("version is required");
  const versionCodeRaw = Number(input.versionCode);
  const versionCode = Number.isFinite(versionCodeRaw) ? Math.trunc(versionCodeRaw) : null;
  const binaryPolicy = await resolveBinaryPolicy({
    appId: input.app.id,
    packageName,
    apkCertSha256,
    versionCode,
  });
  if (!binaryPolicy.allowed) throw binaryPolicyError(binaryPolicy);
  const versionPolicy = await resolveVersionPolicy({
    appId: input.app.id,
    version,
    platform: "android",
    channel: "stable",
  });

  const policy = evaluateTrustPolicy({
    anchor: {
      status: anchor.status,
      trustLevel: anchor.trustLevel,
      deviceHash: anchor.deviceHash,
      packageName: anchor.packageName,
      apkCertSha256: anchor.apkCertSha256,
    },
    packageName,
    apkCertSha256,
    deviceHash,
    pinStatus: pin ? "matched" : "missing",
    binaryPolicy,
    versionBlocked: versionPolicy.blocked,
    requireAttested:
      String(process.env.CYBER_TRUST_REQUIRE_ATTESTED ?? "0").trim() === "1",
  });

  if (!policy.allowed) {
    throw new ApiError(403, "trust_denied", "Trust policy denied the lease", {
      reasons: policy.reasons,
      trustLevel: policy.trustLevel,
      version: versionPolicy,
    });
  }

  await db
    .update(trustChallenges)
    .set({ status: "passed", verifiedAt: new Date() })
    .where(eq(trustChallenges.id, challenge.id));

  const silicon = resolveAnchorSiliconIdentity(anchor);
  const leaseId = randomId(16);
  const payload = buildTrustLeasePayload({
    app: input.app,
    leaseId,
    anchorId: anchor.anchorId,
    packageName,
    apkCertSha256,
    binaryId: binaryPolicy.binaryId,
    binaryStatus: binaryPolicy.status,
    deviceHash,
    hardwareFingerprint: anchor.hardwareFingerprint,
    siliconFingerprint: silicon.fingerprint,
    version,
    versionCode,
    trustLevel: policy.trustLevel,
    capabilities: [...TRUST_CAPABILITIES],
    ttlSec: input.ttlSec,
  });
  const envelope = signTrustLease(payload);

  await db
    .update(trustLeases)
    .set({ status: "rotated" })
    .where(
      and(
        eq(trustLeases.appId, input.app.id),
        eq(trustLeases.anchorId, anchor.anchorId),
        eq(trustLeases.status, "active")
      )
    );

  await db.insert(trustLeases).values({
    appId: input.app.id,
    leaseId,
    anchorId: anchor.anchorId,
    binaryId: binaryPolicy.binaryId,
    packageName,
    apkCertSha256,
    deviceHash,
    hardwareFingerprint: anchor.hardwareFingerprint,
    siliconFingerprint: silicon.fingerprint,
    version,
    versionCode,
    trustLevel: policy.trustLevel,
    capabilitiesJson: payload.capabilities,
    envelopeJson: envelope as unknown as Record<string, unknown>,
    expiresAt: new Date(payload.expiresAt * 1000),
  });

  await db
    .update(trustAnchors)
    .set({ lastSeenAt: new Date() })
    .where(eq(trustAnchors.id, anchor.id));

  return {
    leaseId,
    anchorId: anchor.anchorId,
    trustLevel: policy.trustLevel,
    pinStatus: policy.pinStatus,
    binaryStatus: policy.binaryStatus,
    binaryId: policy.binaryId,
    siliconFingerprint: silicon.fingerprint,
    siliconFingerprintShort: silicon.short,
    siliconClassFingerprint: silicon.classFingerprint,
    siliconClassFingerprintShort: silicon.classShort,
    siliconFingerprintVersion: silicon.version,
    capabilities: payload.capabilities,
    issuedAt: new Date(payload.issuedAt * 1000).toISOString(),
    expiresAt: new Date(payload.expiresAt * 1000).toISOString(),
    lease: envelope,
    reasons: policy.reasons,
  };
}

export async function getTrustStatus(input: {
  app: App;
  anchorId?: string | null;
  leaseId?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const anchor = input.anchorId ? await getAnchor(input.app.id, input.anchorId) : null;
  const lease = input.leaseId
    ? (
        await db
          .select()
          .from(trustLeases)
          .where(
            and(eq(trustLeases.appId, input.app.id), eq(trustLeases.leaseId, input.leaseId))
          )
          .limit(1)
      )[0] ?? null
    : null;
  const anchorSilicon = anchor ? resolveAnchorSiliconIdentity(anchor) : null;
  return {
    anchor: anchor
      ? {
          anchorId: anchor.anchorId,
          status: anchor.status,
          trustLevel: anchor.trustLevel,
          securityLevel: anchor.securityLevel,
          hardwareFingerprint: anchor.hardwareFingerprint,
          hardwareFingerprintShort: anchor.hardwareFingerprint
            ? formatHardwareFingerprintShort(anchor.hardwareFingerprint)
            : null,
          fingerprintVersion: anchor.fingerprintVersion,
          fingerprintBoundAt: anchor.fingerprintBoundAt?.toISOString() ?? null,
          siliconFingerprint: anchorSilicon?.fingerprint ?? null,
          siliconFingerprintShort: anchorSilicon?.short ?? null,
          siliconClassFingerprint: anchorSilicon?.classFingerprint ?? null,
          siliconClassFingerprintShort: anchorSilicon?.classShort ?? null,
          siliconFingerprintVersion: anchorSilicon?.version ?? TRUST_SILICON_VERSION,
          siliconFingerprintBoundAt:
            anchorSilicon?.boundAt?.toISOString() ?? null,
          siliconFingerprintDerived: anchorSilicon?.derived ?? false,
          packageName: anchor.packageName,
          lastSeenAt: anchor.lastSeenAt.toISOString(),
          createdAt: anchor.createdAt.toISOString(),
          revokedAt: anchor.revokedAt?.toISOString() ?? null,
        }
      : null,
    lease: lease
      ? {
          leaseId: lease.leaseId,
          status: lease.status,
          trustLevel: lease.trustLevel,
          hardwareFingerprint: lease.hardwareFingerprint,
          siliconFingerprint:
            lease.siliconFingerprint ?? anchorSilicon?.fingerprint ?? null,
          siliconFingerprintShort: lease.siliconFingerprint
            ? formatSiliconFingerprintShort(lease.siliconFingerprint)
            : (anchorSilicon?.short ?? null),
          capabilities: lease.capabilitiesJson ?? [],
          issuedAt: lease.issuedAt.toISOString(),
          expiresAt: lease.expiresAt.toISOString(),
          revokedAt: lease.revokedAt?.toISOString() ?? null,
        }
      : null,
  };
}

export async function revokeTrustAnchor(input: {
  appId: number;
  anchorId: string;
  reason?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const anchor = await getAnchor(input.appId, input.anchorId);
  if (!anchor) throw notFound("Trust anchor not found");
  const reason = String(input.reason ?? "manual_revoke").trim().slice(0, 255);
  await db
    .update(trustAnchors)
    .set({ status: "revoked", revokedAt: new Date(), revokedReason: reason })
    .where(eq(trustAnchors.id, anchor.id));
  const activeLeases = await db
    .select({ id: trustLeases.id })
    .from(trustLeases)
    .where(
      and(
        eq(trustLeases.appId, input.appId),
        eq(trustLeases.anchorId, input.anchorId),
        eq(trustLeases.status, "active")
      )
    );
  await db
    .update(trustLeases)
    .set({ status: "revoked", revokedAt: new Date(), revokedReason: reason })
    .where(
      and(
        eq(trustLeases.appId, input.appId),
        eq(trustLeases.anchorId, input.anchorId),
        eq(trustLeases.status, "active")
      )
    );
  return {
    ok: true,
    anchorId: input.anchorId,
    revokedLeases: activeLeases.length,
  };
}

export async function revokeTrustLease(input: {
  appId: number;
  leaseId: string;
  reason?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const reason = String(input.reason ?? "manual_revoke").trim().slice(0, 255);
  const rows = await db
    .select()
    .from(trustLeases)
    .where(and(eq(trustLeases.appId, input.appId), eq(trustLeases.leaseId, input.leaseId)))
    .limit(1);
  if (rows.length === 0) throw notFound("Trust lease not found");
  await db
    .update(trustLeases)
    .set({ status: "revoked", revokedAt: new Date(), revokedReason: reason })
    .where(eq(trustLeases.id, rows[0].id));
  return { ok: true, leaseId: input.leaseId };
}

export async function listTrustAnchors(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) return [];
  const rows = await db
    .select({
      id: trustAnchors.id,
      anchorId: trustAnchors.anchorId,
      packageName: trustAnchors.packageName,
      apkCertSha256: trustAnchors.apkCertSha256,
      publicKeySha256: trustAnchors.publicKeySha256,
      securityLevel: trustAnchors.securityLevel,
      trustLevel: trustAnchors.trustLevel,
      hardwareFingerprint: trustAnchors.hardwareFingerprint,
      fingerprintVersion: trustAnchors.fingerprintVersion,
      fingerprintBoundAt: trustAnchors.fingerprintBoundAt,
      siliconFingerprint: trustAnchors.siliconFingerprint,
      siliconClassFingerprint: trustAnchors.siliconClassFingerprint,
      siliconFingerprintVersion: trustAnchors.siliconFingerprintVersion,
      siliconFingerprintBoundAt: trustAnchors.siliconFingerprintBoundAt,
      status: trustAnchors.status,
      deviceHash: trustAnchors.deviceHash,
      lastSeenAt: trustAnchors.lastSeenAt,
      createdAt: trustAnchors.createdAt,
      revokedAt: trustAnchors.revokedAt,
    })
    .from(trustAnchors)
    .where(eq(trustAnchors.appId, appId))
    .orderBy(desc(trustAnchors.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
  return rows.map(row => {
    const silicon = resolveAnchorSiliconIdentity(row);
    return {
      ...row,
      hardwareFingerprintShort: row.hardwareFingerprint
        ? formatHardwareFingerprintShort(row.hardwareFingerprint)
        : null,
      siliconFingerprint: silicon.fingerprint,
      siliconFingerprintShort: silicon.short,
      siliconClassFingerprint: silicon.classFingerprint,
      siliconClassFingerprintShort: silicon.classShort,
      siliconFingerprintVersion: silicon.version,
      siliconFingerprintBoundAt: silicon.boundAt,
      siliconFingerprintDerived: silicon.derived,
    };
  });
}

export async function listTrustLeases(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) return [];
  const rows = await db
    .select({
      id: trustLeases.id,
      leaseId: trustLeases.leaseId,
      anchorId: trustLeases.anchorId,
      packageName: trustLeases.packageName,
      version: trustLeases.version,
      versionCode: trustLeases.versionCode,
      trustLevel: trustLeases.trustLevel,
      hardwareFingerprint: trustLeases.hardwareFingerprint,
      siliconFingerprint: trustLeases.siliconFingerprint,
      capabilitiesJson: trustLeases.capabilitiesJson,
      status: trustLeases.status,
      issuedAt: trustLeases.issuedAt,
      expiresAt: trustLeases.expiresAt,
      revokedAt: trustLeases.revokedAt,
    })
    .from(trustLeases)
    .where(eq(trustLeases.appId, appId))
    .orderBy(desc(trustLeases.issuedAt))
    .limit(Math.min(Math.max(limit, 1), 200));
  return rows.map(row => ({
    ...row,
    siliconFingerprintShort: row.siliconFingerprint
      ? formatSiliconFingerprintShort(row.siliconFingerprint)
      : null,
  }));
}
