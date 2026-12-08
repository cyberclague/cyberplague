import crypto from "node:crypto";
import {
  RUNTIME_MAP_SCHEMA_V2,
  canonicalJson,
  normalizeRuntimeLayout,
  runtimeMapDigest,
  type RuntimeLayout,
  type RuntimeLayoutV2,
} from "./hotfix";
import { badRequest } from "./http-error";
import {
  endpointSigningPublicKey,
  signProtectionPayload,
  verifyProtectionEnvelope,
  type SignedEnvelope,
} from "./protection";

export const RUNTIME_MAP_ENVELOPE_SCHEMA = "cyberplague.runtime-map-envelope.v2" as const;
export const RUNTIME_MAP_PAYLOAD_TYPE = "cyberplague.runtime-map" as const;
export const RUNTIME_MAP_SIGNATURE_VERSION = 2 as const;

export type RuntimeMapSignature = SignedEnvelope & {
  alg: "Ed25519";
  iat: number;
  exp: number;
  digest: string;
};

export type SignedRuntimeMap = {
  schema: typeof RUNTIME_MAP_ENVELOPE_SCHEMA;
  map: RuntimeLayoutV2;
  digest: string;
  keyId: string;
  issuedAt: string;
  expiresAt: string;
  signature: RuntimeMapSignature;
};

function clampTtl(value: unknown): number {
  const parsed = Number(value);
  if (!Number.isFinite(parsed)) return 600;
  return Math.min(Math.max(Math.trunc(parsed), 60), 3600);
}

/**
 * Build the v2 Native Patch Map envelope.
 *
 * The Ed25519 signature covers the canonical JSON payload, including the whole
 * symbolic layout. Clients MUST use `payload.map`, never the unsigned
 * convenience copy returned by the HTTP endpoint. The payload also carries a
 * SHA-256 digest of the canonical layout so ETag/cache comparisons stay cheap.
 */
export function buildSignedRuntimeMap(input: {
  appSlug: string;
  map: unknown;
  ttlSec?: number;
  env?: NodeJS.ProcessEnv;
}): SignedRuntimeMap | null {
  const layout = normalizeRuntimeLayout(input.map);
  if (layout.version !== 2) {
    throw badRequest("Native Patch Map v2 requires a version 2 layout");
  }
  const appSlug = String(input.appSlug ?? "").trim();
  if (!appSlug) throw badRequest("appSlug is required");
  const digest = runtimeMapDigest(layout);
  const now = Math.floor(Date.now() / 1000);
  const ttl = clampTtl(input.ttlSec);
  const payload = {
    v: RUNTIME_MAP_SIGNATURE_VERSION,
    type: RUNTIME_MAP_PAYLOAD_TYPE,
    schema: RUNTIME_MAP_SCHEMA_V2,
    app: appSlug,
    key: layout.key,
    platform: layout.platform,
    appVersion: layout.appVersion,
    layoutVersion: layout.layoutVersion,
    totalSize: layout.totalSize,
    digest,
    map: layout,
    iat: now,
    exp: now + ttl,
    nonce: crypto.randomBytes(12).toString("base64url"),
  };
  const envelope = signProtectionPayload(payload, input.env);
  if (!envelope) return null;
  return {
    schema: RUNTIME_MAP_ENVELOPE_SCHEMA,
    map: layout,
    digest,
    keyId: envelope.keyId,
    issuedAt: new Date(now * 1000).toISOString(),
    expiresAt: new Date((now + ttl) * 1000).toISOString(),
    signature: {
      ...envelope,
      alg: "Ed25519",
      iat: now,
      exp: now + ttl,
      digest,
    },
  };
}

/**
 * Verify a signed runtime map envelope. This is primarily used by tests and
 * server-side smoke checks; the Android client performs the same checks in
 * Kotlin/Java and the native core re-verifies the Ed25519 signature.
 */
export function verifySignedRuntimeMap(input: {
  envelope: SignedRuntimeMap;
  publicKey: string;
  appSlug?: string;
  nowSec?: number;
}): { ok: true; map: RuntimeLayoutV2 } | { ok: false; reason: string } {
  const { envelope } = input;
  if (!envelope || envelope.schema !== RUNTIME_MAP_ENVELOPE_SCHEMA) {
    return { ok: false, reason: "unsupported_runtime_map_envelope" };
  }
  if (!envelope.signature || envelope.signature.alg !== "Ed25519") {
    return { ok: false, reason: "unsupported_runtime_map_signature" };
  }
  const payload = verifyProtectionEnvelope(envelope.signature, input.publicKey);
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    return { ok: false, reason: "invalid_runtime_map_signature" };
  }
  const record = payload as Record<string, unknown>;
  if (record.v !== RUNTIME_MAP_SIGNATURE_VERSION) {
    return { ok: false, reason: "unsupported_runtime_map_payload" };
  }
  if (record.type !== RUNTIME_MAP_PAYLOAD_TYPE) {
    return { ok: false, reason: "unexpected_runtime_map_type" };
  }
  if (record.schema !== RUNTIME_MAP_SCHEMA_V2) {
    return { ok: false, reason: "unexpected_runtime_map_schema" };
  }
  if (input.appSlug && record.app !== input.appSlug) {
    return { ok: false, reason: "runtime_map_app_mismatch" };
  }
  const now = input.nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isInteger(record.exp) || Number(record.exp) <= now) {
    return { ok: false, reason: "expired_runtime_map" };
  }
  if (!Number.isInteger(record.iat) || Number(record.iat) > now + 120) {
    return { ok: false, reason: "runtime_map_issued_in_future" };
  }

  let map: RuntimeLayout;
  try {
    map = normalizeRuntimeLayout(record.map);
  } catch {
    return { ok: false, reason: "invalid_runtime_map_layout" };
  }
  if (map.version !== 2) return { ok: false, reason: "runtime_map_not_v2" };
  const digest = runtimeMapDigest(map);
  if (record.digest !== digest || envelope.digest !== digest) {
    return { ok: false, reason: "runtime_map_digest_mismatch" };
  }
  if (canonicalJson(map) !== canonicalJson(envelope.map)) {
    return { ok: false, reason: "runtime_map_copy_mismatch" };
  }
  if (record.key !== map.key || record.platform !== map.platform) {
    return { ok: false, reason: "runtime_map_metadata_mismatch" };
  }
  if (record.layoutVersion !== map.layoutVersion || record.totalSize !== map.totalSize) {
    return { ok: false, reason: "runtime_map_layout_mismatch" };
  }
  return { ok: true, map };
}

/** Public key metadata for clients that pin the endpoint key at build time. */
export function runtimeMapSigningInfo(env: NodeJS.ProcessEnv = process.env): {
  keyId: string;
  publicKey: string;
} | null {
  return endpointSigningPublicKey(env);
}
