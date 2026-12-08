import crypto from "node:crypto";

/**
 * Silicon-anchored identity.
 *
 * Android does not expose a factory silicon serial to apps. What it does expose
 * is a non-exportable EC P-256 private key generated inside TEE/StrongBox and a
 * Key Attestation certificate proving the key's security level. This module
 * derives an opaque identity from exactly those hardware facts:
 *
 *   - SHA-256 of the public key (the public half of a key whose private half
 *     never leaves the secure hardware);
 *   - the attested security level (`strongbox`, `tee`, `software`, `unknown`).
 *
 * It deliberately excludes `deviceHash`, `appId`, package name, APK
 * certificate, boot state, OS version and any client-provided value. Those
 * belong to the broader trust fingerprint and to policy, not to the silicon
 * identity.
 *
 * The result is unique per hardware-backed key, stable for the lifetime of that
 * key, and changes on a deliberate key rotation. It is not a factory serial and
 * does not survive a factory reset or uninstall that destroys the Keystore key.
 * Those limits are documented in `docs/SILICON-IDENTITY.md`.
 */
export const TRUST_SILICON_VERSION = 1;
export const TRUST_SILICON_PURPOSE = "trust-silicon";

export type TrustSiliconInput = {
  publicKeySha256: string;
  securityLevel: string;
  /**
   * Optional RootOfTrust verified-boot key. It is used only for the hardware
   * class fingerprint, never for the per-key silicon identity.
   */
  verifiedBootKeySha256?: string | null;
};

export type TrustSiliconResult = {
  /** Unique per hardware-backed key. */
  fingerprint: string;
  /** Hardware class: security level + verified-boot key, when available. */
  classFingerprint: string | null;
  short: string;
  classShort: string | null;
  version: number;
  canonical: string;
  classCanonical: string | null;
};

function normalizedHex(value: string | null | undefined): string {
  return String(value ?? "").trim().toLowerCase();
}

function normalizedSecurityLevel(value: string): string {
  const level = String(value ?? "unknown").trim().toLowerCase();
  if (level === "strongbox" || level === "tee" || level === "software") {
    return level;
  }
  return "unknown";
}

/**
 * Resolve the HMAC key. An explicit purpose secret wins; otherwise derive a
 * purpose-bound key from the application master key. The purpose label avoids
 * reusing the trust-fingerprint key for a different domain.
 */
export function resolveTrustSiliconSecret(
  env: NodeJS.ProcessEnv = process.env
): string {
  const explicit = String(env.CYBER_TRUST_SILICON_SECRET ?? "").trim();
  if (explicit) return explicit;

  const master =
    String(env.CYBER_PLAGUE_MASTER_KEY ?? "").trim() ||
    String(env.MANUS_JWT_SECRET ?? "").trim();
  if (!master) {
    throw new Error(
      "trust silicon secret is not configured (set CYBER_TRUST_SILICON_SECRET or CYBER_PLAGUE_MASTER_KEY)"
    );
  }
  return crypto
    .createHmac("sha256", master)
    .update(`cyberplague:${TRUST_SILICON_PURPOSE}:v1`)
    .digest("base64url");
}

/**
 * Canonical bytes for the per-key identity. Every field is labelled and
 * newline-delimited, so values containing separators cannot collide.
 */
export function canonicalTrustSiliconInput(input: TrustSiliconInput): string {
  return [
    `cyberplague.silicon-identity.v${TRUST_SILICON_VERSION}`,
    `key=${normalizedHex(input.publicKeySha256)}`,
    `security=${normalizedSecurityLevel(input.securityLevel)}`,
  ].join("\n");
}

/**
 * Canonical bytes for the hardware class. This is intentionally not unique:
 * many devices of the same model and boot key share a class. It is useful for
 * risk grouping and for detecting an unexpected hardware change.
 */
export function canonicalTrustSiliconClassInput(input: TrustSiliconInput): string {
  return [
    `cyberplague.silicon-class.v${TRUST_SILICON_VERSION}`,
    `security=${normalizedSecurityLevel(input.securityLevel)}`,
    `bootKey=${
      input.verifiedBootKeySha256
        ? normalizedHex(input.verifiedBootKeySha256)
        : "unknown"
    }`,
  ].join("\n");
}

export function formatSiliconFingerprintShort(fingerprint: string): string {
  const hex = String(fingerprint ?? "").replace(/[^a-f0-9]/gi, "").toUpperCase();
  if (hex.length < 16) return hex;
  return `SI-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`;
}

export function deriveSiliconFingerprint(
  input: TrustSiliconInput,
  secret: string
): TrustSiliconResult {
  if (!secret) throw new Error("trust silicon secret is empty");
  const key = normalizedHex(input.publicKeySha256);
  if (!/^[a-f0-9]{64}$/.test(key)) {
    throw new Error("publicKeySha256 must be a 64-character hex string");
  }

  const canonical = canonicalTrustSiliconInput(input);
  const fingerprint = crypto
    .createHmac("sha256", secret)
    .update(canonical)
    .digest("hex");

  const classCanonical = canonicalTrustSiliconClassInput(input);
  const classFingerprint = input.verifiedBootKeySha256
    ? crypto.createHmac("sha256", secret).update(classCanonical).digest("hex")
    : null;

  return {
    fingerprint,
    classFingerprint,
    short: formatSiliconFingerprintShort(fingerprint),
    classShort: classFingerprint
      ? formatSiliconFingerprintShort(classFingerprint)
      : null,
    version: TRUST_SILICON_VERSION,
    canonical,
    classCanonical: classFingerprint ? classCanonical : null,
  };
}
