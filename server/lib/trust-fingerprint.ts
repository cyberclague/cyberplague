import crypto from "node:crypto";

/**
 * Hardware-bound identity fingerprint.
 *
 * Android Key Attestation does not expose a factory serial number. What it does
 * prove is that a specific EC P-256 private key lives inside TEE/StrongBox and
 * that the attested package, certificate, boot state and verified-boot key are
 * the ones the server saw. This module seals those attestation facts into a
 * purpose-specific HMAC so the control plane can refer to one opaque, stable
 * identity without storing or exposing raw hardware identifiers.
 *
 * The fingerprint is bound once per trust anchor. A new Keystore key creates a
 * new anchor and therefore a new fingerprint; the old identity is never
 * rewritten. That is deliberate: key rotation must be visible, not silent.
 *
 * This is the trust fingerprint used for policy, not the narrower silicon
 * identity. It intentionally includes `deviceHash`, `appId`, package and
 * certificate so a clone cannot reuse an anchor. For the hardware-only value
 * see `trust-silicon.ts`.
 */
export const TRUST_FINGERPRINT_VERSION = 1;
export const TRUST_FINGERPRINT_PURPOSE = "trust-fingerprint";

export type TrustFingerprintInput = {
  appId: number;
  deviceHash: string;
  publicKeySha256: string;
  packageName: string;
  apkCertSha256: string;
  securityLevel: string;
  verifiedBootState: number | null;
  deviceLocked: boolean | null;
  verifiedBootKeySha256: string | null;
};

export type TrustFingerprintResult = {
  fingerprint: string;
  short: string;
  version: number;
  canonical: string;
};

function normalizedHex(value: string): string {
  return String(value ?? "").trim().toLowerCase();
}

/**
 * Resolve the HMAC key. An explicit purpose secret wins; otherwise derive one
 * from the application master key. Production must have a master key because
 * the boot check already requires it.
 */
export function resolveTrustFingerprintSecret(
  env: NodeJS.ProcessEnv = process.env
): string {
  const explicit = String(env.CYBER_TRUST_FINGERPRINT_SECRET ?? "").trim();
  if (explicit) return explicit;

  const master =
    String(env.CYBER_PLAGUE_MASTER_KEY ?? "").trim() ||
    String(env.MANUS_JWT_SECRET ?? "").trim();
  if (!master) {
    throw new Error(
      "trust fingerprint secret is not configured (set CYBER_TRUST_FINGERPRINT_SECRET or CYBER_PLAGUE_MASTER_KEY)"
    );
  }
  return crypto
    .createHmac("sha256", master)
    .update(`cyberplague:${TRUST_FINGERPRINT_PURPOSE}:v1`)
    .digest("base64url");
}

/**
 * Canonical byte string. Every field is length-delimited by a newline and
 * labelled, so values containing separators cannot collide with another field.
 */
export function canonicalTrustFingerprintInput(input: TrustFingerprintInput): string {
  return [
    `cyberplague.hardware-fingerprint.v${TRUST_FINGERPRINT_VERSION}`,
    `app=${input.appId}`,
    `device=${normalizedHex(input.deviceHash)}`,
    `key=${normalizedHex(input.publicKeySha256)}`,
    `package=${String(input.packageName ?? "").trim()}`,
    `cert=${normalizedHex(input.apkCertSha256)}`,
    `security=${String(input.securityLevel ?? "unknown").trim().toLowerCase()}`,
    `bootState=${input.verifiedBootState === null ? "unknown" : input.verifiedBootState}`,
    `deviceLocked=${
      input.deviceLocked === null ? "unknown" : input.deviceLocked ? "1" : "0"
    }`,
    `bootKey=${
      input.verifiedBootKeySha256
        ? normalizedHex(input.verifiedBootKeySha256)
        : "unknown"
    }`,
  ].join("\n");
}

export function formatHardwareFingerprintShort(fingerprint: string): string {
  const hex = String(fingerprint ?? "").replace(/[^a-f0-9]/gi, "").toUpperCase();
  if (hex.length < 16) return hex;
  return `CP-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}`;
}

export function deriveHardwareFingerprint(
  input: TrustFingerprintInput,
  secret: string
): TrustFingerprintResult {
  if (!secret) throw new Error("trust fingerprint secret is empty");
  const canonical = canonicalTrustFingerprintInput(input);
  const fingerprint = crypto
    .createHmac("sha256", secret)
    .update(canonical)
    .digest("hex");
  return {
    fingerprint,
    short: formatHardwareFingerprintShort(fingerprint),
    version: TRUST_FINGERPRINT_VERSION,
    canonical,
  };
}
