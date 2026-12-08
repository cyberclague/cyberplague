import crypto from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import { hardwareAttestations, type App } from "../../drizzle/schema";
import { getDb } from "../db";
import { ANDROID_ATTESTATION_ROOTS } from "./android-attestation-roots";
import { ApiError, badRequest, notFound } from "./http-error";
import {
  resolveBinaryPolicy,
  type BinaryPolicy,
  type BinaryStatus,
} from "./binaries";
import { resolvePackagePin } from "./package-pins";
import {
  isPlayIntegrityConfigured,
  playIntegrityPublicConfig,
  playIntegrityRequestHash,
  verifyPlayIntegrityVerdict,
  type PlayIntegrityReport,
  type PlayIntegrityStatus,
} from "./play-integrity";

/**
 * Android Key Attestation, verified server-side.
 *
 * This validates that the signing key lives in TEE/StrongBox, that the
 * attestation challenge is the one the server issued, that the certificate
 * chain terminates at a pinned Android root, and that the device boot state is
 * trustworthy. It does not prove the hash of an arbitrary native library: that
 * requires Play Integrity or an app-level integrity manifest.
 */

const KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
const OID_BYTES = encodeOid(KEY_ATTESTATION_OID);
const MAX_CHAIN_LENGTH = 6;
const CHALLENGE_TTL_SEC = 300;
const CLOCK_SKEW_MS = 5 * 60 * 1000;

type DerNode = {
  tagClass: number;
  tagNumber: number;
  constructed: boolean;
  value: Buffer;
  children: DerNode[];
};

type HardwareTrustLevel = "strongbox" | "tee" | "software" | "none";
type HardwareVerdict = "trusted" | "degraded" | "untrusted" | "unknown";

export type AttestationPackageInfo = {
  packageName: string;
  versionCode: number;
};

/**
 * The Android `attestationApplicationId` structure embedded in the Key
 * Attestation extension. `signatureDigests` are SHA-256 digests of the APK
 * signing certificate(s), not of the APK file.
 */
export type AttestationApplicationId = {
  packages: AttestationPackageInfo[];
  signatureDigests: string[];
};

export type ApplicationProofStatus =
  | "verified"
  | "missing"
  | "package_mismatch"
  | "cert_mismatch"
  | "version_mismatch"
  | "not_registered"
  | "revoked"
  | "superseded"
  | "legacy_pin";

export type ApplicationProof = {
  status: ApplicationProofStatus;
  verified: boolean;
  attestedPackageName: string | null;
  attestedVersionCode: number | null;
  signatureDigests: string[];
  binaryId: number | null;
  binaryStatus: BinaryStatus | null;
  reasons: string[];
};

export type HardwareAttestationPayload = {
  nonce: string;
  appSlug: string;
  subject: string;
  appVersion: string;
  packageName: string;
  apkCertSha256: string;
  apkSha256: string;
  deviceHash: string;
  runtimeMapDigest: string;
  hookMapDigest: string;
  installerPackage: string;
  issuedAt: number;
};

export type HardwareAttestationReport = {
  verified: boolean;
  accepted: boolean;
  trustLevel: HardwareTrustLevel;
  applicationTrustLevel: "strongbox" | "attested" | "basic" | "untrusted";
  verdict: HardwareVerdict;
  reasons: string[];
  securityLevel: number;
  strongBox: boolean;
  deviceLocked: boolean | null;
  verifiedBootState: number | null;
  /** SHA-256 of the verified-boot public key from RootOfTrust. */
  verifiedBootKeySha256: string | null;
  keyFingerprint: string | null;
  packageName: string | null;
  appVersion: string | null;
  apkCertSha256: string | null;
  apkSha256: string | null;
  appIntegrity: "pinned" | "unpinned";
  binaryIntegrity:
    | "key_attestation_application_id"
    | "key_attestation_application_id+play_integrity"
    | "play_integrity_recognized"
    | "not_proven_by_key_attestation";
  applicationId: AttestationApplicationId | null;
  applicationProof: ApplicationProof;
  challengeExpiresAt: string;
  playIntegrity: PlayIntegrityStatus;
  playIntegrityDetails: PlayIntegrityReport | null;
};

function envBool(name: string, fallback: boolean): boolean {
  const raw = String(process.env[name] ?? "").trim().toLowerCase();
  if (!raw) return fallback;
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

function encodeOid(oid: string): Buffer {
  const parts = oid.split(".").map(Number);
  if (parts.length < 2 || parts.some(part => !Number.isInteger(part) || part < 0)) {
    throw new Error(`invalid OID: ${oid}`);
  }
  const bytes: number[] = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const stack = [part & 0x7f];
    let value = part >>> 7;
    while (value > 0) {
      stack.unshift((value & 0x7f) | 0x80);
      value >>>= 7;
    }
    bytes.push(...stack);
  }
  return Buffer.from(bytes);
}

function readDerLength(buf: Buffer, offset: number): { length: number; next: number } {
  if (offset >= buf.length) throw new Error("truncated DER length");
  const first = buf[offset];
  if (first < 0x80) return { length: first, next: offset + 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 4 || offset + 1 + count > buf.length) {
    throw new Error("unsupported DER length");
  }
  let length = 0;
  for (let i = 0; i < count; i += 1) length = (length << 8) | buf[offset + 1 + i];
  return { length, next: offset + 1 + count };
}

function parseDerNode(buf: Buffer, offset: number, limit: number): { node: DerNode; next: number } {
  if (offset >= limit) throw new Error("truncated DER node");
  const first = buf[offset];
  const tagClass = first >> 6;
  const constructed = (first & 0x20) !== 0;
  let tagNumber = first & 0x1f;
  let cursor = offset + 1;
  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let read = 0;
    while (cursor < limit) {
      const byte = buf[cursor++];
      tagNumber = (tagNumber << 7) | (byte & 0x7f);
      read += 1;
      if ((byte & 0x80) === 0) break;
      if (read > 4) throw new Error("DER tag too large");
    }
    if (read === 0) throw new Error("truncated DER tag");
  }
  const lengthInfo = readDerLength(buf, cursor);
  const start = lengthInfo.next;
  const end = start + lengthInfo.length;
  if (end > limit) throw new Error("DER value exceeds container");
  const value = buf.subarray(start, end);
  const children: DerNode[] = [];
  if (constructed) {
    let childOffset = start;
    while (childOffset < end) {
      const parsed = parseDerNode(buf, childOffset, end);
      children.push(parsed.node);
      childOffset = parsed.next;
    }
    if (childOffset !== end) throw new Error("DER children do not fill container");
  }
  return {
    node: { tagClass, tagNumber, constructed, value, children },
    next: end,
  };
}

function parseDer(buf: Buffer): DerNode {
  return parseDerNode(buf, 0, buf.length).node;
}

function readInteger(node: DerNode | undefined): number | null {
  if (!node || node.tagClass !== 0 || (node.tagNumber !== 2 && node.tagNumber !== 10)) return null;
  let value = 0;
  for (const byte of node.value) {
    value = value * 256 + byte;
    if (!Number.isSafeInteger(value)) return null;
  }
  return value;
}

function findContext(node: DerNode | null | undefined, tagNumber: number): DerNode | null {
  if (!node) return null;
  if (node.tagClass === 2 && node.tagNumber === tagNumber) return node;
  for (const child of node.children) {
    const found = findContext(child, tagNumber);
    if (found) return found;
  }
  return null;
}

function findExtension(node: DerNode, oid: Buffer): Buffer | null {
  for (let i = 0; i < node.children.length; i += 1) {
    const child = node.children[i];
    if (
      child.tagClass === 0 &&
      child.tagNumber === 6 &&
      child.value.length === oid.length &&
      child.value.equals(oid)
    ) {
      for (let j = i + 1; j < node.children.length; j += 1) {
        const sibling = node.children[j];
        if (sibling.tagClass === 0 && sibling.tagNumber === 4) return sibling.value;
      }
    }
    const nested = findExtension(child, oid);
    if (nested) return nested;
  }
  return null;
}

function expectNode(
  node: DerNode | undefined,
  tagClass: number,
  tagNumber: number,
  label: string
): DerNode {
  if (!node || node.tagClass !== tagClass || node.tagNumber !== tagNumber) {
    throw new Error(`invalid attestationApplicationId: ${label}`);
  }
  return node;
}

/**
 * Parses the `AttestationApplicationId` payload inside the
 * `[709] EXPLICIT` context of an Android KeyDescription.
 *
 * Schema (Android keystore attestation):
 *   AttestationApplicationId ::= SEQUENCE {
 *     packageInfos     SET OF AttestationPackageInfo,
 *     signatureDigests SET OF OCTET STRING
 *   }
 *   AttestationPackageInfo ::= SEQUENCE {
 *     packageName OCTET STRING,
 *     versionCode INTEGER
 *   }
 */
function parseApplicationIdNode(node: DerNode): AttestationApplicationId {
  const sequenceLike =
    (node.tagClass === 0 && node.tagNumber === 16) ||
    // Some Android 16 / Samsung builds encode the EXPLICIT [709] wrapper
    // directly over the two SET fields instead of adding an inner SEQUENCE.
    (node.tagClass === 2 && node.tagNumber === 709);
  if (!sequenceLike) {
    throw new Error("invalid attestationApplicationId: expected sequence");
  }
  const packageSet = expectNode(
    node.children[0],
    0,
    17,
    "packageInfos must be a SET"
  );
  const digestSet = expectNode(
    node.children[1],
    0,
    17,
    "signatureDigests must be a SET"
  );

  const packages = packageSet.children.map(packageNode => {
    const sequence = expectNode(packageNode, 0, 16, "package info must be a sequence");
    const nameNode = expectNode(sequence.children[0], 0, 4, "package name must be OCTET STRING");
    const versionNode = expectNode(sequence.children[1], 0, 2, "versionCode must be INTEGER");
    const packageName = nameNode.value.toString("utf8");
    if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
      throw new Error("invalid attestationApplicationId: invalid package name");
    }
    const versionCode = readInteger(versionNode);
    if (versionCode === null || versionCode < 0 || versionCode > 2_147_483_647) {
      throw new Error("invalid attestationApplicationId: invalid versionCode");
    }
    return { packageName, versionCode };
  });

  const signatureDigests = digestSet.children.map(digestNode => {
    const digest = expectNode(digestNode, 0, 4, "signature digest must be OCTET STRING");
    if (digest.value.length !== 32) {
      throw new Error("invalid attestationApplicationId: signature digest is not SHA-256");
    }
    return digest.value.toString("hex");
  });

  if (packages.length === 0) {
    throw new Error("invalid attestationApplicationId: no package info");
  }
  if (signatureDigests.length === 0) {
    throw new Error("invalid attestationApplicationId: no signature digest");
  }
  return { packages, signatureDigests };
}

function describeDerNode(node: DerNode, depth = 0): string {
  const indent = "  ".repeat(depth);
  const head = `${indent}class=${node.tagClass} tag=${node.tagNumber} constructed=${node.constructed} len=${node.value.length}`;
  if (node.children.length === 0) return head;
  return [head, ...node.children.map(child => describeDerNode(child, depth + 1))].join("\n");
}

function unwrapApplicationId(context: DerNode): DerNode {
  const first = context.children[0];
  if (!first) throw new Error("invalid attestationApplicationId: missing payload");

  // Standard Android encoding: [709] EXPLICIT SEQUENCE { SET, SET }.
  if (first.tagClass === 0 && first.tagNumber === 16) return first;

  // Samsung/Android 16 variant: [709] carries the two SET fields directly.
  if (
    context.children.length >= 2 &&
    context.children[0].tagClass === 0 &&
    context.children[0].tagNumber === 17 &&
    context.children[1].tagClass === 0 &&
    context.children[1].tagNumber === 17
  ) {
    console.warn("[trust] attestationApplicationId uses implicit [709] tagging");
    return context;
  }

  // Defensive fallback: some vendors wrap the DER payload in an OCTET STRING.
  if (first.tagClass === 0 && first.tagNumber === 4) {
    console.warn("[trust] attestationApplicationId wrapped in OCTET STRING");
    return parseDer(first.value);
  }

  throw new Error(
    `invalid attestationApplicationId: unexpected payload tag ${first.tagClass}:${first.tagNumber}`
  );
}

function readApplicationId(
  teeEnforced: DerNode | undefined,
  softwareEnforced: DerNode | undefined
): AttestationApplicationId | null {
  const context =
    findContext(teeEnforced, 709) ?? findContext(softwareEnforced, 709);
  if (!context) return null;
  const payload = unwrapApplicationId(context);
  try {
    return parseApplicationIdNode(payload);
  } catch (error) {
    console.error(
      "[trust] attestationApplicationId parse failed",
      JSON.stringify({
        error: error instanceof Error ? error.message : String(error),
        structure: describeDerNode(context),
      })
    );
    throw error;
  }
}

type ParsedKeyDescription = {
  securityLevel: number;
  challenge: Buffer;
  verifiedBootKey: Buffer | null;
  deviceLocked: boolean | null;
  verifiedBootState: number | null;
  osVersion: number | null;
  osPatchLevel: number | null;
  attestationApplicationId: AttestationApplicationId | null;
};

function parseKeyDescription(extension: Buffer): ParsedKeyDescription {
  const root = parseDer(extension);
  if (root.tagClass !== 0 || root.tagNumber !== 16 || root.children.length < 8) {
    throw new Error("invalid KeyDescription");
  }
  const securityLevel = readInteger(root.children[1]) ?? 0;
  const challenge = root.children[4]?.value;
  if (!challenge) throw new Error("KeyDescription challenge missing");
  const teeEnforced = root.children[7];
  const softwareEnforced = root.children[6];
  const rootOfTrust =
    findContext(teeEnforced, 704)?.children[0] ?? findContext(softwareEnforced, 704)?.children[0];
  if (!rootOfTrust || rootOfTrust.tagClass !== 0 || rootOfTrust.tagNumber !== 16) {
    throw new Error("KeyDescription rootOfTrust missing");
  }
  const fields = rootOfTrust.children;
  const verifiedBootKey =
    fields[0] && fields[0].tagClass === 0 && fields[0].tagNumber === 4
      ? fields[0].value
      : null;
  const deviceLocked =
    fields[1] && fields[1].tagClass === 0 && fields[1].tagNumber === 1
      ? fields[1].value.some(byte => byte !== 0)
      : null;
  const verifiedBootState = readInteger(fields[2]);
  const osVersion = readInteger(findContext(rootOfTrust, 705)?.children[0]);
  const osPatchLevel = readInteger(findContext(rootOfTrust, 706)?.children[0]);
  const attestationApplicationId = readApplicationId(teeEnforced, softwareEnforced);
  return {
    securityLevel,
    challenge,
    verifiedBootKey,
    deviceLocked,
    verifiedBootState,
    osVersion,
    osPatchLevel,
    attestationApplicationId,
  };
}

function loadCertificate(raw: string): crypto.X509Certificate {
  const trimmed = raw.trim();
  const bytes = trimmed.includes("BEGIN CERTIFICATE")
    ? Buffer.from(trimmed, "utf8")
    : Buffer.from(trimmed, "base64");
  return new crypto.X509Certificate(bytes);
}

function verifyCertificateChain(
  certificateChain: string[],
  roots: crypto.X509Certificate[]
): { leaf: crypto.X509Certificate; fingerprints: string[] } {
  if (certificateChain.length < 2 || certificateChain.length > MAX_CHAIN_LENGTH) {
    throw new Error(`certificate chain must contain 2..${MAX_CHAIN_LENGTH} certificates`);
  }
  const certs = certificateChain.map(loadCertificate);
  const now = Date.now();
  for (const cert of certs) {
    const from = Date.parse(cert.validFrom);
    const to = Date.parse(cert.validTo);
    if (Number.isFinite(from) && from > now) throw new Error("certificate is not valid yet");
    if (Number.isFinite(to) && to < now) throw new Error("certificate expired");
  }
  for (let i = 0; i < certs.length - 1; i += 1) {
    if (!certs[i].verify(certs[i + 1].publicKey)) {
      throw new Error(`certificate ${i} is not signed by its issuer`);
    }
  }
  const last = certs[certs.length - 1];
  const anchored = roots.some(root => {
    if (last.raw.equals(root.raw)) return true;
    try {
      return last.verify(root.publicKey);
    } catch {
      return false;
    }
  });
  if (!anchored) throw new Error("certificate chain does not terminate at a trusted root");
  return {
    leaf: certs[0],
    fingerprints: certs.map(cert => cert.fingerprint256.replace(/:/g, "").toLowerCase()),
  };
}

/** Test/inspection helper: validates a chain and returns the parsed leaf. */
export function inspectAttestationCertificate(certificate: string) {
  const leaf = loadCertificate(certificate);
  const extension = findExtension(parseDer(leaf.raw), OID_BYTES);
  if (!extension) throw new Error("Android Key Attestation extension not found");
  return {
    leaf,
    keyDescription: parseKeyDescription(extension),
    fingerprint: leaf.fingerprint256.replace(/:/g, "").toLowerCase(),
  };
}

/** Test/diagnostic helper for a raw KeyDescription extension. */
export function inspectAttestationExtension(extension: Buffer) {
  return parseKeyDescription(extension);
}

/**
 * Turns the attested application identity into an explicit policy decision.
 *
 * A valid Key Attestation only proves that the key was created by the app
 * identified in `attestationApplicationId`. It does not, by itself, prove that
 * the APK file on disk is the registered build. The binary registry closes
 * that gap by requiring an active `appBinaries` row for the attested package,
 * certificate digest and versionCode.
 */
export function evaluateApplicationProof(input: {
  applicationId: AttestationApplicationId | null;
  packageName: string;
  apkCertSha256: string;
  binaryPolicy: BinaryPolicy | null;
}): ApplicationProof {
  const base: ApplicationProof = {
    status: "missing",
    verified: false,
    attestedPackageName: null,
    attestedVersionCode: null,
    signatureDigests: input.applicationId?.signatureDigests ?? [],
    binaryId: null,
    binaryStatus: null,
    reasons: [],
  };

  if (!input.applicationId) {
    return { ...base, reasons: ["attestation_app_id_missing"] };
  }

  const packageInfo = input.applicationId.packages.find(
    item => item.packageName === input.packageName
  );
  if (!packageInfo) {
    return {
      ...base,
      status: "package_mismatch",
      attestedPackageName: input.applicationId.packages[0]?.packageName ?? null,
      attestedVersionCode: input.applicationId.packages[0]?.versionCode ?? null,
      reasons: ["attestation_app_id_mismatch"],
    };
  }

  const attested = {
    ...base,
    attestedPackageName: packageInfo.packageName,
    attestedVersionCode: packageInfo.versionCode,
  };
  if (!input.applicationId.signatureDigests.includes(input.apkCertSha256)) {
    return {
      ...attested,
      status: "cert_mismatch",
      reasons: ["attestation_cert_mismatch"],
    };
  }

  const policy = input.binaryPolicy;
  if (!policy) {
    return {
      ...attested,
      status: "not_registered",
      reasons: ["binary_not_registered"],
    };
  }

  const policyReason = policy.reason ? [policy.reason] : [];
  const withPolicy = {
    ...attested,
    binaryId: policy.binaryId,
    binaryStatus: policy.status,
  };
  if (policy.status === "active") {
    return {
      ...withPolicy,
      status: "verified",
      verified: true,
      reasons: ["attestation_app_id_match", "binary_registry_match"],
    };
  }

  const status: ApplicationProofStatus =
    policy.status === "revoked"
      ? "revoked"
      : policy.status === "superseded"
        ? "superseded"
        : policy.status === "version_mismatch"
          ? "version_mismatch"
          : policy.status === "cert_mismatch"
            ? "cert_mismatch"
            : policy.status === "legacy_pin"
              ? "legacy_pin"
              : "not_registered";
  const reason =
    status === "revoked"
      ? "binary_revoked"
      : status === "superseded"
        ? "binary_superseded"
        : status === "version_mismatch"
          ? "attestation_version_mismatch"
          : status === "cert_mismatch"
            ? "binary_cert_mismatch"
            : status === "legacy_pin"
              ? "binary_legacy_pin"
              : "binary_not_registered";
  return {
    ...withPolicy,
    status,
    reasons: [reason, ...policyReason],
  };
}

function applicationTrustLevel(input: {
  proof: ApplicationProof;
  securityLevel: number;
  verdict: HardwareVerdict;
}): HardwareAttestationReport["applicationTrustLevel"] {
  if (input.verdict === "untrusted") return "untrusted";
  if (!input.proof.verified) return "basic";
  if (input.securityLevel >= 2) return "strongbox";
  if (input.securityLevel >= 1) return "attested";
  return "basic";
}

/** Test helper: validates a chain against an explicit set of PEM roots. */
export function verifyAttestationChain(chain: string[], roots: string[]) {
  return verifyCertificateChain(chain, roots.map(loadCertificate));
}

export function canonicalAttestationPayload(payload: HardwareAttestationPayload): string {
  return [
    payload.nonce,
    payload.appSlug,
    payload.subject,
    payload.appVersion,
    payload.packageName,
    payload.apkCertSha256,
    payload.apkSha256,
    payload.deviceHash,
    payload.runtimeMapDigest,
    payload.hookMapDigest,
    payload.installerPackage,
    String(payload.issuedAt),
  ].join("|");
}

function asString(value: unknown, max: number): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function isHex64(value: string): boolean {
  return /^[a-f0-9]{64}$/i.test(value);
}

export function normalizeHardwareAttestationPayload(input: unknown): HardwareAttestationPayload {
  return normalizePayload(input);
}

function normalizePayload(input: unknown): HardwareAttestationPayload {
  const source = (input ?? {}) as Record<string, unknown>;
  const payload: HardwareAttestationPayload = {
    nonce: asString(source.nonce, 64),
    appSlug: asString(source.appSlug, 64),
    subject: asString(source.subject, 120),
    appVersion: asString(source.appVersion, 64),
    packageName: asString(source.packageName, 255),
    apkCertSha256: asString(source.apkCertSha256, 64).toLowerCase(),
    apkSha256: asString(source.apkSha256, 64).toLowerCase(),
    deviceHash: asString(source.deviceHash, 64).toLowerCase(),
    runtimeMapDigest: asString(source.runtimeMapDigest, 128),
    hookMapDigest: asString(source.hookMapDigest, 128),
    installerPackage: asString(source.installerPackage, 255),
    issuedAt: Number(source.issuedAt ?? 0),
  };
  if (!payload.nonce) throw badRequest("attestation payload nonce is required");
  if (!payload.appSlug) throw badRequest("attestation payload appSlug is required");
  if (!payload.packageName) throw badRequest("attestation payload packageName is required");
  if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(payload.packageName)) {
    throw badRequest("attestation payload packageName is invalid");
  }
  if (!isHex64(payload.apkCertSha256)) {
    throw badRequest("apkCertSha256 must be a 64-character sha256 hex string");
  }
  if (!isHex64(payload.deviceHash)) {
    throw badRequest("deviceHash must be a 64-character sha256 hex string");
  }
  if (payload.apkSha256 && !isHex64(payload.apkSha256)) {
    throw badRequest("apkSha256 must be a 64-character sha256 hex string");
  }
  if (!Number.isFinite(payload.issuedAt) || payload.issuedAt <= 0) {
    throw badRequest("attestation payload issuedAt is required");
  }
  return payload;
}

export function attestationChallengePayload(app: App, subject: string, deviceHash: string | null) {
  const nonce = crypto.randomBytes(24).toString("base64url");
  const now = Date.now();
  return {
    nonce,
    subject: subject.slice(0, 120),
    deviceHash,
    expiresAt: new Date(now + CHALLENGE_TTL_SEC * 1000),
    ttlSec: CHALLENGE_TTL_SEC,
    appSlug: app.slug,
  };
}

export async function issueHardwareChallenge(input: {
  app: App;
  subject: string;
  deviceHash?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const subject = input.subject.trim().slice(0, 120) || "anonymous";
  if (!input.deviceHash || !isHex64(input.deviceHash)) {
    throw badRequest("deviceHash must be a 64-character sha256 hex string");
  }
  const deviceHash = input.deviceHash.toLowerCase();
  const challenge = attestationChallengePayload(input.app, subject, deviceHash);
  await db.insert(hardwareAttestations).values({
    appId: input.app.id,
    subject,
    nonce: challenge.nonce,
    deviceHash,
    expiresAt: challenge.expiresAt,
  });
  return {
    challengeId: challenge.nonce,
    nonce: challenge.nonce,
    appSlug: input.app.slug,
    subject,
    algorithm: "ANDROID_KEYSTORE_ATTESTATION",
    keyScheme: "EC-P256-SHA256",
    expiresAt: challenge.expiresAt.toISOString(),
    ttlSec: challenge.ttlSec,
    playIntegrityRequestHash: playIntegrityRequestHash(challenge.nonce),
  };
}

export async function verifyHardwareAttestation(input: {
  app: App;
  challengeId: string;
  subject: string;
  deviceHash?: string | null;
  attestation: unknown;
}): Promise<HardwareAttestationReport> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const challengeId = String(input.challengeId ?? "").trim();
  if (challengeId.length < 16 || challengeId.length > 64) {
    throw badRequest("challengeId is invalid");
  }
  const rows = await db
    .select()
    .from(hardwareAttestations)
    .where(
      and(
        eq(hardwareAttestations.appId, input.app.id),
        eq(hardwareAttestations.nonce, challengeId)
      )
    )
    .limit(1);
  const challenge = rows[0];
  if (!challenge) throw notFound("Attestation challenge not found");
  if (challenge.status !== "pending") throw badRequest("Attestation challenge was already used");
  if (challenge.expiresAt.getTime() <= Date.now()) {
    await db
      .update(hardwareAttestations)
      .set({ status: "expired", verifiedAt: new Date() })
      .where(eq(hardwareAttestations.id, challenge.id));
    throw new ApiError(410, "attestation_challenge_expired", "Attestation challenge expired");
  }

  const reasons: string[] = [];
  let payload: HardwareAttestationPayload | null = null;
  try {
    const record = (input.attestation ?? {}) as Record<string, unknown>;
    payload = normalizePayload(record.payload);
    if (payload.nonce !== challengeId) throw new Error("challenge nonce mismatch");
    if (payload.appSlug !== input.app.slug) throw new Error("app slug mismatch");
    const expectedSubject = input.subject.trim().slice(0, 120) || "anonymous";
    if (payload.subject !== expectedSubject) throw new Error("subject mismatch");
    const expectedDeviceHash = input.deviceHash?.toLowerCase() || challenge.deviceHash;
    if (expectedDeviceHash && payload.deviceHash !== expectedDeviceHash) {
      throw new Error("device hash mismatch");
    }
    if (Math.abs(Date.now() - payload.issuedAt) > CLOCK_SKEW_MS) {
      throw new Error("attestation timestamp outside the accepted window");
    }
    const playConfig = playIntegrityPublicConfig();
    const pinRequired = playConfig.pinRequired;
    const packagePin = await resolvePackagePin(
      input.app.id,
      payload.packageName,
      "android"
    );
    if (packagePin && packagePin.apkCertSha256 !== payload.apkCertSha256) {
      throw new Error("apk certificate pin mismatch");
    }
    if (!packagePin && pinRequired) {
      reasons.push("apk_cert_pin_missing");
    }
    const signature = Buffer.from(asString(record.signature, 4096), "base64");
    if (signature.length < 32) throw new Error("signature is missing or truncated");
    const chain = Array.isArray(record.certificateChain)
      ? record.certificateChain.map(item => String(item ?? "")).filter(Boolean)
      : [];
    if (chain.length < 2) throw new Error("certificate chain is missing");
    const roots = [
      ...ANDROID_ATTESTATION_ROOTS,
      ...(process.env.CYBER_PLAGUE_ATTESTATION_ROOTS ?? "")
        .split("-----END CERTIFICATE-----")
        .filter(part => part.includes("BEGIN CERTIFICATE"))
        .map(part => `${part}-----END CERTIFICATE-----`),
    ].map(loadCertificate);
    const { leaf, fingerprints } = verifyCertificateChain(chain, roots);
    const extension = findExtension(parseDer(leaf.raw), OID_BYTES);
    if (!extension) throw new Error("Android Key Attestation extension not found");
    const description = parseKeyDescription(extension);
    if (!description.challenge.equals(Buffer.from(challengeId, "utf8"))) {
      throw new Error("hardware attestation challenge mismatch");
    }
    const canonical = canonicalAttestationPayload(payload);
    const signatureValid = crypto.verify(
      "sha256",
      Buffer.from(canonical, "utf8"),
      leaf.publicKey,
      signature
    );
    if (!signatureValid) throw new Error("attestation signature is invalid");

    const securityLevel = description.securityLevel;
    const strongBox = securityLevel === 2;
    const hardware = securityLevel >= 1;
    const trustLevel: HardwareTrustLevel = strongBox ? "strongbox" : hardware ? "tee" : "software";
    const bootVerified = description.verifiedBootState === 0;
    const locked = description.deviceLocked === true;
    const verdict: HardwareVerdict =
      hardware && bootVerified && locked ? "trusted" : hardware ? "degraded" : "untrusted";
    reasons.push("challenge_match", "chain_valid", "signature_valid");
    reasons.push(strongBox ? "strongbox" : hardware ? "tee" : "software_key");
    reasons.push(locked ? "device_locked" : "device_unlocked");
    reasons.push(
      description.verifiedBootState === 0
        ? "verified_boot"
        : `boot_state_${description.verifiedBootState ?? "unknown"}`
    );
    reasons.push(packagePin ? "apk_cert_pinned" : "apk_cert_unpinned");
    if (payload.installerPackage && payload.installerPackage !== "com.android.vending") {
      reasons.push("sideload");
    }

    // Phase 2B: the attestation certificate carries the package, versionCode
    // and signing-certificate digests of the app that created the key. Compare
    // that attested identity with the binary registry, never with client JSON.
    const payloadPackageName = payload.packageName;
    const payloadCertSha256 = payload.apkCertSha256;
    const applicationId = description.attestationApplicationId;
    const attestedPackage = applicationId?.packages.find(
      item => item.packageName === payloadPackageName
    );
    let binaryPolicy: BinaryPolicy | null = null;
    if (
      applicationId &&
      attestedPackage &&
      applicationId.signatureDigests.includes(payloadCertSha256)
    ) {
      binaryPolicy = await resolveBinaryPolicy({
        appId: input.app.id,
        packageName: attestedPackage.packageName,
        apkCertSha256: payloadCertSha256,
        versionCode: attestedPackage.versionCode,
        platform: "android",
      });
    }
    const applicationProof = evaluateApplicationProof({
      applicationId,
      packageName: payloadPackageName,
      apkCertSha256: payloadCertSha256,
      binaryPolicy,
    });
    applicationProof.reasons.forEach(reason => reasons.push(reason));

    const playToken = asString(record.playIntegrityToken, 20000);
    const expectedVersionCodes = String(process.env.CYBER_PLAGUE_PLAY_INTEGRITY_VERSION_CODES ?? "")
      .split(",")
      .map(item => item.trim())
      .filter(Boolean);
    const playReport = playToken
      ? await verifyPlayIntegrityVerdict({
          token: playToken,
          packageName: payload.packageName,
          expectedCertSha256: payload.apkCertSha256,
          expectedRequestHash: playIntegrityRequestHash(challengeId),
          expectedVersionCodes,
          requireLicense: playConfig.requireLicense,
          minDeviceIntegrity: playConfig.minDeviceIntegrity,
        })
      : null;
    if (playReport) {
      reasons.push(`play_integrity_${playReport.status}`);
      playReport.reasons.slice(0, 4).forEach(reason => reasons.push(`play_integrity_${reason}`));
    } else if (isPlayIntegrityConfigured()) {
      reasons.push("play_integrity_not_provided");
    }

    const playRequired = envBool(
      "CYBER_PLAGUE_PLAY_INTEGRITY_REQUIRED",
      playConfig.configured
    );
    const playAccepted = playReport ? playReport.verified : !playRequired;
    const applicationIdRequired = envBool("CYBER_ATTESTATION_REQUIRE_APP_ID", true);
    const applicationAccepted = applicationProof.verified || !applicationIdRequired;
    if (!applicationProof.verified) {
      reasons.push(
        applicationIdRequired
          ? "attestation_app_id_required"
          : "attestation_app_id_not_required"
      );
    }
    const accepted =
      verdict === "trusted" &&
      (!pinRequired || Boolean(packagePin)) &&
      playAccepted &&
      applicationAccepted;
    if (!accepted) reasons.push("integrity_policy_not_satisfied");

    const keyFingerprint = crypto
      .createHash("sha256")
      .update(leaf.publicKey.export({ type: "spki", format: "der" }))
      .digest("hex");
    const verifiedBootKeySha256 = description.verifiedBootKey
      ? crypto.createHash("sha256").update(description.verifiedBootKey).digest("hex")
      : null;
    const appTrustLevel = applicationTrustLevel({
      proof: applicationProof,
      securityLevel,
      verdict,
    });
    const binaryIntegrity: HardwareAttestationReport["binaryIntegrity"] =
      applicationProof.verified && playReport?.verified
        ? "key_attestation_application_id+play_integrity"
        : applicationProof.verified
          ? "key_attestation_application_id"
          : playReport?.verified
            ? "play_integrity_recognized"
            : "not_proven_by_key_attestation";
    const report: HardwareAttestationReport = {
      verified: true,
      accepted,
      trustLevel,
      applicationTrustLevel: appTrustLevel,
      verdict,
      reasons,
      securityLevel,
      strongBox,
      deviceLocked: description.deviceLocked,
      verifiedBootState: description.verifiedBootState,
      verifiedBootKeySha256,
      keyFingerprint,
      packageName: payload.packageName,
      appVersion: payload.appVersion || null,
      apkCertSha256: payload.apkCertSha256,
      apkSha256: payload.apkSha256 || null,
      appIntegrity: packagePin ? "pinned" : "unpinned",
      binaryIntegrity,
      applicationId,
      applicationProof,
      challengeExpiresAt: challenge.expiresAt.toISOString(),
      playIntegrity: playReport
        ? playReport.status
        : isPlayIntegrityConfigured()
          ? "not_provided"
          : "not_configured",
      playIntegrityDetails: playReport,
    };
    await db
      .update(hardwareAttestations)
      .set({
        status: accepted ? "passed" : "failed",
        trustLevel,
        verdict,
        deviceHash: payload.deviceHash,
        packageName: payload.packageName,
        appVersion: payload.appVersion || null,
        apkCertSha256: payload.apkCertSha256,
        keyFingerprint: keyFingerprint.slice(0, 64),
        securityLevel,
        deviceLocked: description.deviceLocked,
        verifiedBootState: description.verifiedBootState,
        reasonsJson: reasons,
        reportJson: {
          payload,
          certificateFingerprints: fingerprints,
          securityLevel,
          strongBox,
          deviceLocked: description.deviceLocked,
          verifiedBootState: description.verifiedBootState,
          verifiedBootKeySha256,
          osVersion: description.osVersion,
          osPatchLevel: description.osPatchLevel,
          applicationId,
          applicationProof,
          applicationTrustLevel: appTrustLevel,
          packagePin: packagePin
            ? {
                packageName: packagePin.packageName,
                apkCertSha256: packagePin.apkCertSha256,
              }
            : null,
          appIntegrity: packagePin ? "pinned" : "unpinned",
          accepted,
          playIntegrity: playReport,
        },
        verifiedAt: new Date(),
      })
      .where(eq(hardwareAttestations.id, challenge.id));
    return report;
  } catch (error) {
    const message = error instanceof Error ? error.message : "attestation failed";
    reasons.push(message);
    await db
      .update(hardwareAttestations)
      .set({
        status: "failed",
        verdict: "untrusted",
        reasonsJson: reasons,
        reportJson: payload ? { payload } : {},
        verifiedAt: new Date(),
      })
      .where(eq(hardwareAttestations.id, challenge.id));
    if (error instanceof ApiError) throw error;
    throw new ApiError(403, "hardware_attestation_failed", message, { reasons });
  }
}

export async function listHardwareAttestations(appId: number, limit = 40) {
  const db = await getDb();
  if (!db) return [];
  const rows = await db
    .select({
      id: hardwareAttestations.id,
      subject: hardwareAttestations.subject,
      status: hardwareAttestations.status,
      trustLevel: hardwareAttestations.trustLevel,
      verdict: hardwareAttestations.verdict,
      packageName: hardwareAttestations.packageName,
      appVersion: hardwareAttestations.appVersion,
      securityLevel: hardwareAttestations.securityLevel,
      deviceLocked: hardwareAttestations.deviceLocked,
      verifiedBootState: hardwareAttestations.verifiedBootState,
      reasonsJson: hardwareAttestations.reasonsJson,
      reportJson: hardwareAttestations.reportJson,
      createdAt: hardwareAttestations.createdAt,
      verifiedAt: hardwareAttestations.verifiedAt,
    })
    .from(hardwareAttestations)
    .where(eq(hardwareAttestations.appId, appId))
    .orderBy(desc(hardwareAttestations.createdAt))
    .limit(Math.min(Math.max(limit, 1), 100));
  return rows.map(({ reportJson, ...row }) => {
    const report = reportJson ?? {};
    const play = report.playIntegrity as
      | { status?: unknown; verified?: unknown }
      | null
      | undefined;
    const proof = report.applicationProof as
      | { status?: unknown; verified?: unknown }
      | null
      | undefined;
    return {
      ...row,
      appIntegrity:
        typeof report.appIntegrity === "string" ? report.appIntegrity : "unpinned",
      applicationProofStatus:
        typeof proof?.status === "string" ? proof.status : "missing",
      applicationProofVerified: proof?.verified === true,
      applicationTrustLevel:
        typeof report.applicationTrustLevel === "string"
          ? report.applicationTrustLevel
          : "basic",
      playIntegrity:
        typeof play?.status === "string" ? play.status : "not_configured",
      playIntegrityVerified: play?.verified === true,
      accepted: report.accepted === true,
    };
  });
}
