import crypto from "node:crypto";
import { readFileSync } from "node:fs";
import { badRequest } from "./http-error";

/**
 * Google Play Integrity API, decoded and verified on the server.
 *
 * The client only transports the encrypted token. The backend authenticates to
 * Google with a service account, calls decodeIntegrityToken, and validates the
 * returned tokenPayloadExternal against the package, certificate pin, challenge
 * hash, timestamp and device verdict. The client cannot choose the verdict.
 */

const PLAY_INTEGRITY_SCOPE = "https://www.googleapis.com/auth/playintegrity";
const DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token";
const DEFAULT_API_BASE = "https://playintegrity.googleapis.com";
const DEFAULT_MAX_AGE_MS = 5 * 60 * 1000;

type ServiceAccount = {
  client_email: string;
  private_key: string;
  token_uri?: string;
};

export type PlayIntegrityStatus =
  | "verified"
  | "rejected"
  | "not_configured"
  | "not_provided"
  | "error";

export type PlayIntegrityReport = {
  verified: boolean;
  status: PlayIntegrityStatus;
  reasons: string[];
  appRecognitionVerdict: string | null;
  packageName: string | null;
  versionCode: string | null;
  certificateSha256Digests: string[];
  certificateSha256Hex: string[];
  deviceRecognitionVerdict: string[];
  appLicensingVerdict: string | null;
  requestPackageName: string | null;
  requestHash: string | null;
  timestampMillis: number | null;
  checkedAt: string;
};

type VerifyInput = {
  token?: string | null;
  packageName: string;
  expectedCertSha256?: string | null;
  expectedRequestHash?: string | null;
  expectedVersionCodes?: string[];
  maxAgeMs?: number;
  requireLicense?: boolean;
  minDeviceIntegrity?: "MEETS_BASIC_INTEGRITY" | "MEETS_DEVICE_INTEGRITY";
};

let cachedServiceAccount: ServiceAccount | null | undefined;
let cachedAccessToken: { token: string; expiresAt: number } | null = null;

function env(name: string): string {
  return String(process.env[name] ?? "").trim();
}

function envBool(name: string, fallback: boolean): boolean {
  const raw = env(name).toLowerCase();
  if (!raw) return fallback;
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

function parseServiceAccount(raw: string): ServiceAccount | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let json = trimmed;
  if (!trimmed.startsWith("{")) {
    try {
      json = Buffer.from(trimmed, "base64").toString("utf8");
    } catch {
      return null;
    }
  }
  try {
    const parsed = JSON.parse(json) as Partial<ServiceAccount>;
    if (!parsed.client_email || !parsed.private_key) return null;
    return {
      client_email: parsed.client_email,
      private_key: parsed.private_key,
      token_uri: parsed.token_uri || DEFAULT_TOKEN_URI,
    };
  } catch {
    return null;
  }
}

export function loadPlayIntegrityServiceAccount(): ServiceAccount | null {
  if (cachedServiceAccount !== undefined) return cachedServiceAccount;
  const inline =
    env("GOOGLE_PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON") ||
    env("GOOGLE_PLAY_INTEGRITY_SERVICE_ACCOUNT") ||
    env("GOOGLE_SERVICE_ACCOUNT_JSON");
  if (inline) {
    cachedServiceAccount = parseServiceAccount(inline);
    return cachedServiceAccount;
  }
  const file = env("GOOGLE_APPLICATION_CREDENTIALS");
  if (file) {
    try {
      cachedServiceAccount = parseServiceAccount(readFileSync(file, "utf8"));
      return cachedServiceAccount;
    } catch {
      cachedServiceAccount = null;
      return null;
    }
  }
  cachedServiceAccount = null;
  return null;
}

export function isPlayIntegrityConfigured(): boolean {
  return Boolean(env("GOOGLE_PLAY_INTEGRITY_ACCESS_TOKEN") || loadPlayIntegrityServiceAccount());
}

export function playIntegrityPublicConfig() {
  return {
    configured: isPlayIntegrityConfigured(),
    packageName:
      env("CYBER_PLAGUE_PLAY_INTEGRITY_PACKAGE_NAME") || "com.cyberplague.official",
    requireLicense: envBool("CYBER_PLAGUE_PLAY_INTEGRITY_REQUIRE_LICENSE", false),
    pinRequired: envBool("CYBER_PLAGUE_APK_PIN_REQUIRED", isPlayIntegrityConfigured()),
    minDeviceIntegrity:
      env("CYBER_PLAGUE_PLAY_INTEGRITY_MIN_DEVICE") === "MEETS_BASIC_INTEGRITY"
        ? ("MEETS_BASIC_INTEGRITY" as const)
        : ("MEETS_DEVICE_INTEGRITY" as const),
  };
}

function base64Url(input: string | Buffer): string {
  return Buffer.from(input).toString("base64url");
}

async function fetchAccessToken(fetchImpl: typeof fetch = fetch): Promise<string> {
  const staticToken = env("GOOGLE_PLAY_INTEGRITY_ACCESS_TOKEN");
  if (staticToken) return staticToken;
  if (cachedAccessToken && cachedAccessToken.expiresAt > Date.now() + 60_000) {
    return cachedAccessToken.token;
  }
  const serviceAccount = loadPlayIntegrityServiceAccount();
  if (!serviceAccount) {
    throw new Error("Play Integrity service account is not configured");
  }
  const tokenUri = serviceAccount.token_uri || DEFAULT_TOKEN_URI;
  const now = Math.floor(Date.now() / 1000);
  const header = base64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = base64Url(
    JSON.stringify({
      iss: serviceAccount.client_email,
      scope: PLAY_INTEGRITY_SCOPE,
      aud: tokenUri,
      iat: now,
      exp: now + 3600,
    })
  );
  const signature = crypto.sign(
    "RSA-SHA256",
    Buffer.from(`${header}.${claims}`, "utf8"),
    serviceAccount.private_key
  );
  const assertion = `${header}.${claims}.${base64Url(signature)}`;
  const response = await fetchImpl(tokenUri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok || typeof body.access_token !== "string") {
    throw new Error(
      `Google OAuth failed (${response.status}): ${String(body.error_description ?? body.error ?? "unknown")}`
    );
  }
  const expiresIn = Number(body.expires_in) || 3600;
  cachedAccessToken = {
    token: body.access_token,
    expiresAt: Date.now() + Math.max(60, expiresIn) * 1000,
  };
  return body.access_token;
}

export async function decodePlayIntegrityToken(input: {
  packageName: string;
  token: string;
  accessToken?: string;
  fetchImpl?: typeof fetch;
}): Promise<Record<string, unknown>> {
  const packageName = String(input.packageName ?? "").trim();
  const token = String(input.token ?? "").trim();
  if (!packageName || !/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)) {
    throw badRequest("packageName is invalid");
  }
  if (!token || token.length > 20_000) throw badRequest("playIntegrityToken is invalid");
  const accessToken = input.accessToken || (await fetchAccessToken(input.fetchImpl));
  const baseUrl = env("CYBER_PLAGUE_PLAY_INTEGRITY_API_BASE") || DEFAULT_API_BASE;
  const fetchImpl = input.fetchImpl || fetch;
  const response = await fetchImpl(
    `${baseUrl.replace(/\/+$/, "")}/v1/${encodeURIComponent(packageName)}:decodeIntegrityToken`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${accessToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ integrity_token: token }),
      signal: AbortSignal.timeout(12_000),
    }
  );
  const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    throw new Error(
      `Play Integrity decode failed (${response.status}): ${String(body.error ?? "unknown")}`
    );
  }
  const payload = body.tokenPayloadExternal;
  if (!payload || typeof payload !== "object") {
    throw new Error("Play Integrity response has no tokenPayloadExternal");
  }
  return payload as Record<string, unknown>;
}

export function playIntegrityRequestHash(nonce: string): string {
  return crypto
    .createHash("sha256")
    .update(`cyberplague-play-integrity:${String(nonce)}`, "utf8")
    .digest("hex");
}

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" ? (value as Record<string, unknown>) : {};
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function asStringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === "string" && Boolean(item))
    : [];
}

function digestToHex(value: string): string | null {
  const trimmed = value.trim();
  if (/^[a-f0-9]{64}$/i.test(trimmed)) return trimmed.toLowerCase();
  try {
    const bytes = Buffer.from(trimmed, "base64url");
    return bytes.length === 32 ? bytes.toString("hex") : null;
  } catch {
    return null;
  }
}

export function verifyPlayIntegrityPayload(
  payload: unknown,
  input: VerifyInput
): PlayIntegrityReport {
  const root = asRecord(payload);
  const requestDetails = asRecord(root.requestDetails);
  const appIntegrity = asRecord(root.appIntegrity);
  const deviceIntegrity = asRecord(root.deviceIntegrity);
  const accountDetails = asRecord(root.accountDetails);
  const reasons: string[] = [];
  const expectedPackage = String(input.packageName ?? "").trim();
  const expectedCert = input.expectedCertSha256
    ? String(input.expectedCertSha256).trim().toLowerCase()
    : null;
  const expectedHash = input.expectedRequestHash
    ? String(input.expectedRequestHash).trim()
    : null;
  const maxAgeMs = Math.max(30_000, Number(input.maxAgeMs) || DEFAULT_MAX_AGE_MS);
  const appRecognitionVerdict = asString(appIntegrity.appRecognitionVerdict);
  const packageName = asString(appIntegrity.packageName);
  const versionCode = asString(appIntegrity.versionCode);
  const certificateSha256Digests = asStringArray(appIntegrity.certificateSha256Digest);
  const certificateSha256Hex = certificateSha256Digests
    .map(digestToHex)
    .filter((item): item is string => Boolean(item));
  const deviceRecognitionVerdict = asStringArray(deviceIntegrity.deviceRecognitionVerdict);
  const appLicensingVerdict = asString(accountDetails.appLicensingVerdict);
  const requestPackageName = asString(requestDetails.requestPackageName);
  const requestHash = asString(requestDetails.requestHash);
  const timestampMillis = Number(requestDetails.timestampMillis);
  const tokenAgeMs = Date.now() - timestampMillis;

  if (requestPackageName !== expectedPackage) reasons.push("request_package_mismatch");
  if (!requestHash || (expectedHash && requestHash !== expectedHash)) {
    reasons.push("request_hash_mismatch");
  }
  // Reject stale tokens and tokens dated in the future. A small future skew is
  // tolerated because device and Google clocks are not perfectly synchronized.
  if (!Number.isFinite(timestampMillis) || tokenAgeMs > maxAgeMs || tokenAgeMs < -60_000) {
    reasons.push("token_expired");
  }
  if (appRecognitionVerdict !== "PLAY_RECOGNIZED") {
    reasons.push(`app_recognition_${appRecognitionVerdict ?? "missing"}`);
  }
  if (!packageName || packageName !== expectedPackage) reasons.push("app_package_mismatch");
  if (expectedCert && !certificateSha256Hex.includes(expectedCert)) {
    reasons.push("certificate_mismatch");
  }
  const minDevice = input.minDeviceIntegrity || "MEETS_DEVICE_INTEGRITY";
  const requiredDevices =
    minDevice === "MEETS_BASIC_INTEGRITY"
      ? ["MEETS_BASIC_INTEGRITY", "MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"]
      : ["MEETS_DEVICE_INTEGRITY", "MEETS_STRONG_INTEGRITY"];
  if (!deviceRecognitionVerdict.some(label => requiredDevices.includes(label))) {
    reasons.push("device_integrity_missing");
  }
  if (input.requireLicense && appLicensingVerdict !== "LICENSED") {
    reasons.push(`app_licensing_${appLicensingVerdict ?? "missing"}`);
  }
  if (
    input.expectedVersionCodes &&
    input.expectedVersionCodes.length > 0 &&
    (!versionCode || !input.expectedVersionCodes.includes(versionCode))
  ) {
    reasons.push("version_code_mismatch");
  }

  return {
    verified: reasons.length === 0,
    status: reasons.length === 0 ? "verified" : "rejected",
    reasons,
    appRecognitionVerdict,
    packageName,
    versionCode,
    certificateSha256Digests,
    certificateSha256Hex,
    deviceRecognitionVerdict,
    appLicensingVerdict,
    requestPackageName,
    requestHash,
    timestampMillis: Number.isFinite(timestampMillis) ? timestampMillis : null,
    checkedAt: new Date().toISOString(),
  };
}

export async function verifyPlayIntegrityVerdict(
  input: VerifyInput & { token?: string | null }
): Promise<PlayIntegrityReport> {
  const token = String(input.token ?? "").trim();
  if (!token) {
    return {
      verified: false,
      status: "not_provided",
      reasons: ["play_integrity_token_missing"],
      appRecognitionVerdict: null,
      packageName: null,
      versionCode: null,
      certificateSha256Digests: [],
      certificateSha256Hex: [],
      deviceRecognitionVerdict: [],
      appLicensingVerdict: null,
      requestPackageName: null,
      requestHash: null,
      timestampMillis: null,
      checkedAt: new Date().toISOString(),
    };
  }
  if (!isPlayIntegrityConfigured()) {
    return {
      verified: false,
      status: "not_configured",
      reasons: ["play_integrity_not_configured"],
      appRecognitionVerdict: null,
      packageName: null,
      versionCode: null,
      certificateSha256Digests: [],
      certificateSha256Hex: [],
      deviceRecognitionVerdict: [],
      appLicensingVerdict: null,
      requestPackageName: null,
      requestHash: null,
      timestampMillis: null,
      checkedAt: new Date().toISOString(),
    };
  }
  try {
    const payload = await decodePlayIntegrityToken({
      packageName: input.packageName,
      token,
    });
    return verifyPlayIntegrityPayload(payload, input);
  } catch (error) {
    return {
      verified: false,
      status: "error",
      reasons: [error instanceof Error ? error.message.slice(0, 240) : "play_integrity_error"],
      appRecognitionVerdict: null,
      packageName: null,
      versionCode: null,
      certificateSha256Digests: [],
      certificateSha256Hex: [],
      deviceRecognitionVerdict: [],
      appLicensingVerdict: null,
      requestPackageName: null,
      requestHash: null,
      timestampMillis: null,
      checkedAt: new Date().toISOString(),
    };
  }
}

export function resetPlayIntegrityCacheForTests() {
  cachedServiceAccount = undefined;
  cachedAccessToken = null;
}
