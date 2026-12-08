import crypto from "node:crypto";
import { and, desc, eq, isNull, or } from "drizzle-orm";
import { appBinaries, trustLeases } from "../../drizzle/schema";
import { getDb } from "../db";
import { ApiError, badRequest, notFound } from "./http-error";
import {
  normalizeApkCertSha256,
  normalizePackageName,
  resolvePackagePin,
} from "./package-pins";

export type BinaryStatus =
  | "active"
  | "revoked"
  | "superseded"
  | "missing"
  | "cert_mismatch"
  | "version_mismatch"
  | "legacy_pin";

export type BinaryPolicy = {
  allowed: boolean;
  status: BinaryStatus;
  binaryId: number | null;
  source: "registry" | "legacy_pin" | "none";
  reason: string | null;
  enforced: boolean;
};

export type RegisterBinaryInput = {
  appId: number;
  packageName: unknown;
  apkCertSha256: unknown;
  apkSha256: unknown;
  versionCode?: unknown;
  versionName?: unknown;
  sizeBytes?: unknown;
  source?: "upload" | "pin_migration" | "manual";
  registeredBy?: string | null;
  notes?: string | null;
};

export function binaryPolicyMode(): "warn" | "enforce" {
  const mode = String(process.env.CYBER_BINARY_POLICY ?? "enforce")
    .trim()
    .toLowerCase();
  return mode === "warn" ? "warn" : "enforce";
}

export function allowLegacyPin(): boolean {
  return String(process.env.CYBER_BINARY_ALLOW_LEGACY_PIN ?? "1").trim() !== "0";
}

function normalizeSha256(value: unknown, field: string): string {
  const normalized = String(value ?? "")
    .trim()
    .replace(/:/g, "")
    .toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw badRequest(`${field} must be a 64-character SHA-256 hex string`);
  }
  return normalized;
}

function normalizeVersionCode(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0 || parsed > 2_147_483_647) {
    throw badRequest("versionCode is invalid");
  }
  return Math.trunc(parsed);
}

function normalizeVersionName(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const normalized = String(value).trim();
  if (!normalized) return null;
  if (normalized.length > 64) throw badRequest("versionName is too long");
  return normalized;
}

function normalizeSize(value: unknown): number | null {
  if (value === null || value === undefined || value === "") return null;
  const parsed = Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) throw badRequest("sizeBytes is invalid");
  return Math.trunc(parsed);
}

function normalizeNotes(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  const normalized = String(value).trim();
  if (!normalized) return null;
  return normalized.slice(0, 512);
}

export async function listBinaries(appId: number, limit = 100) {
  const db = await getDb();
  if (!db) return [];
  return db
    .select()
    .from(appBinaries)
    .where(eq(appBinaries.appId, appId))
    .orderBy(desc(appBinaries.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
}

export async function registerBinary(input: RegisterBinaryInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  const apkSha256 = normalizeSha256(input.apkSha256, "apkSha256");
  const versionCode = normalizeVersionCode(input.versionCode);
  const versionName = normalizeVersionName(input.versionName);
  const sizeBytes = normalizeSize(input.sizeBytes);
  const source = input.source ?? "upload";
  const registeredBy = input.registeredBy ? String(input.registeredBy).slice(0, 120) : null;
  const notes = normalizeNotes(input.notes);

  const existing = await db
    .select()
    .from(appBinaries)
    .where(and(eq(appBinaries.appId, input.appId), eq(appBinaries.apkSha256, apkSha256)))
    .limit(1);
  if (existing[0]) {
    if (existing[0].status === "revoked") {
      throw new ApiError(
        409,
        "binary_revoked",
        "This APK was revoked. Activate it explicitly before registering it again."
      );
    }
    await db
      .update(appBinaries)
      .set({
        packageName,
        apkCertSha256,
        versionCode,
        versionName,
        sizeBytes,
        status: "active",
        source,
        registeredBy,
        notes,
      })
      .where(eq(appBinaries.id, existing[0].id));
    const updatedRows = await db
      .select()
      .from(appBinaries)
      .where(eq(appBinaries.id, existing[0].id))
      .limit(1);
    return updatedRows[0];
  }

  // A pin-migration row has a deterministic placeholder apkSha256. When the
  // real APK is uploaded later, update that row instead of creating a second
  // authorization for the same build (same package, cert and versionCode).
  const buildMatch = await db
    .select()
    .from(appBinaries)
    .where(
      and(
        eq(appBinaries.appId, input.appId),
        eq(appBinaries.packageName, packageName),
        eq(appBinaries.apkCertSha256, apkCertSha256),
        versionCode === null
          ? isNull(appBinaries.versionCode)
          : eq(appBinaries.versionCode, versionCode)
      )
    )
    .limit(1);
  if (buildMatch[0]) {
    if (buildMatch[0].status === "revoked") {
      throw new ApiError(
        409,
        "binary_revoked",
        "This build was revoked. Activate it explicitly before registering it again."
      );
    }
    await db
      .update(appBinaries)
      .set({
        apkSha256,
        versionName,
        sizeBytes,
        status: "active",
        source,
        registeredBy,
        notes,
      })
      .where(eq(appBinaries.id, buildMatch[0].id));
    const updatedRows = await db
      .select()
      .from(appBinaries)
      .where(eq(appBinaries.id, buildMatch[0].id))
      .limit(1);
    return updatedRows[0];
  }

  const inserted = await db
    .insert(appBinaries)
    .values({
      appId: input.appId,
      platform: "android",
      packageName,
      apkCertSha256,
      apkSha256,
      versionCode,
      versionName,
      sizeBytes,
      status: "active",
      source,
      registeredBy,
      notes,
    })
    .$returningId();
  const createdRows = await db
    .select()
    .from(appBinaries)
    .where(eq(appBinaries.id, inserted[0].id))
    .limit(1);
  return createdRows[0];
}

export async function revokeBinary(input: {
  appId: number;
  binaryId: number;
  reason?: string | null;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(appBinaries)
    .where(and(eq(appBinaries.appId, input.appId), eq(appBinaries.id, input.binaryId)))
    .limit(1);
  const binary = rows[0];
  if (!binary) throw notFound("Binary not found");
  const reason = input.reason ? String(input.reason).trim().slice(0, 255) : "binary_revoked";
  await db
    .update(appBinaries)
    .set({ status: "revoked", revokedAt: new Date(), revokedReason: reason })
    .where(eq(appBinaries.id, binary.id));

  const legacyLeaseMatch =
    binary.versionCode === null
      ? and(
          isNull(trustLeases.binaryId),
          eq(trustLeases.appId, input.appId),
          eq(trustLeases.packageName, binary.packageName),
          eq(trustLeases.apkCertSha256, binary.apkCertSha256)
        )
      : and(
          isNull(trustLeases.binaryId),
          eq(trustLeases.appId, input.appId),
          eq(trustLeases.packageName, binary.packageName),
          eq(trustLeases.apkCertSha256, binary.apkCertSha256),
          eq(trustLeases.versionCode, binary.versionCode)
        );
  const leaseWhere = and(
    eq(trustLeases.status, "active"),
    or(eq(trustLeases.binaryId, binary.id), legacyLeaseMatch)
  );

  const activeLeases = await db
    .select({ id: trustLeases.id })
    .from(trustLeases)
    .where(leaseWhere)
    .limit(1000);
  await db
    .update(trustLeases)
    .set({ status: "revoked", revokedAt: new Date(), revokedReason: `binary_revoked:${reason}` })
    .where(leaseWhere);

  return { ok: true, binaryId: binary.id, revokedLeases: activeLeases.length };
}

export async function activateBinary(input: { appId: number; binaryId: number }) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(appBinaries)
    .where(and(eq(appBinaries.appId, input.appId), eq(appBinaries.id, input.binaryId)))
    .limit(1);
  if (!rows[0]) throw notFound("Binary not found");
  await db
    .update(appBinaries)
    .set({ status: "active", revokedAt: null, revokedReason: null })
    .where(eq(appBinaries.id, input.binaryId));
  const updatedRows = await db
    .select()
    .from(appBinaries)
    .where(eq(appBinaries.id, input.binaryId))
    .limit(1);
  return updatedRows[0];
}

/**
 * Resolves the build authorization for a package. The registry is authoritative
 * when it has at least one row for the package. A legacy appPackagePins row is
 * accepted only while CYBER_BINARY_ALLOW_LEGACY_PIN is not "0", and is reported
 * as "legacy_pin" so the panel can show the migration debt.
 */
export type BinaryRowLike = Pick<
  typeof appBinaries.$inferSelect,
  "id" | "apkCertSha256" | "versionCode" | "status"
>;

export function evaluateBinaryRows(input: {
  rows: BinaryRowLike[];
  apkCertSha256: string;
  versionCode: number | null;
  pinCertSha256: string | null;
  allowLegacyPin: boolean;
  enforced: boolean;
}): BinaryPolicy {
  const deny = (
    status: BinaryStatus,
    reason: string,
    binaryId: number | null = null,
    source: BinaryPolicy["source"] = "registry"
  ): BinaryPolicy => ({
    allowed: !input.enforced,
    status,
    binaryId,
    source,
    reason,
    enforced: input.enforced,
  });

  if (input.rows.length > 0) {
    const active = input.rows.filter(row => row.status === "active");
    const certMatches = active.filter(row => row.apkCertSha256 === input.apkCertSha256);
    const exact = certMatches.find(
      row =>
        row.versionCode === null ||
        input.versionCode === null ||
        row.versionCode === input.versionCode
    );
    if (exact) {
      return {
        allowed: true,
        status: "active",
        binaryId: exact.id,
        source: "registry",
        reason: null,
        enforced: input.enforced,
      };
    }
    if (certMatches.length > 0) {
      return deny(
        "version_mismatch",
        `binary_version_mismatch: expected ${certMatches
          .map(row => row.versionCode ?? "any")
          .join(",")}, received ${input.versionCode ?? "null"}`,
        certMatches[0].id
      );
    }
    const revokedMatch = input.rows.find(
      row => row.status === "revoked" && row.apkCertSha256 === input.apkCertSha256
    );
    if (revokedMatch) {
      return deny(
        "revoked",
        "binary_revoked: this signing certificate was revoked",
        revokedMatch.id
      );
    }
    const supersededMatch = input.rows.find(
      row => row.status === "superseded" && row.apkCertSha256 === input.apkCertSha256
    );
    if (supersededMatch) {
      return deny(
        "superseded",
        "binary_superseded: this build was superseded",
        supersededMatch.id
      );
    }
    return deny(
      "cert_mismatch",
      "binary_cert_mismatch: the APK certificate is not registered for this package"
    );
  }

  if (!input.pinCertSha256) {
    return deny(
      "missing",
      "binary_not_registered: no active binary or legacy pin",
      null,
      "none"
    );
  }
  if (input.pinCertSha256 !== input.apkCertSha256) {
    return deny(
      "cert_mismatch",
      "binary_cert_mismatch: the APK certificate does not match the legacy pin",
      null,
      "legacy_pin"
    );
  }
  if (!input.allowLegacyPin) {
    return deny(
      "missing",
      "binary_not_registered: only a legacy pin exists and legacy pins are disabled",
      null,
      "legacy_pin"
    );
  }
  return {
    allowed: true,
    status: "legacy_pin",
    binaryId: null,
    source: "legacy_pin",
    reason: "legacy_pin: migrate this pin to an appBinaries row",
    enforced: input.enforced,
  };
}

export async function resolveBinaryPolicy(input: {
  appId: number;
  packageName: unknown;
  apkCertSha256: unknown;
  versionCode?: unknown;
  platform?: string;
}): Promise<BinaryPolicy> {
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  const versionCode = normalizeVersionCode(input.versionCode);
  const enforced = binaryPolicyMode() === "enforce";

  const db = await getDb();
  let rows: (typeof appBinaries.$inferSelect)[] = [];
  if (db) {
    try {
      rows = await db
        .select()
        .from(appBinaries)
        .where(
          and(
            eq(appBinaries.appId, input.appId),
            eq(appBinaries.platform, String(input.platform ?? "android").toLowerCase()),
            eq(appBinaries.packageName, packageName)
          )
        )
        .orderBy(desc(appBinaries.createdAt))
        .limit(200);
    } catch (error) {
      const code = (error as { code?: unknown } | null)?.code;
      if (code === "ER_NO_SUCH_TABLE" && !enforced) {
        // Only the warn rollout may run before migration 0019. Enforce mode
        // fails closed instead of silently falling back to a legacy pin.
        rows = [];
      } else {
        throw new ApiError(
          503,
          "binary_registry_unavailable",
          "The binary registry is unavailable; refusing to authorize a lease"
        );
      }
    }
  }

  const pin = await resolvePackagePin(input.appId, packageName);
  return evaluateBinaryRows({
    rows,
    apkCertSha256,
    versionCode,
    pinCertSha256: pin?.apkCertSha256 ?? null,
    allowLegacyPin: allowLegacyPin(),
    enforced,
  });
}

export function binaryPolicyError(policy: BinaryPolicy): ApiError {
  const code =
    policy.status === "revoked"
      ? "binary_revoked"
      : policy.status === "cert_mismatch"
        ? "binary_cert_mismatch"
        : policy.status === "version_mismatch"
          ? "binary_version_mismatch"
          : policy.status === "superseded"
            ? "binary_superseded"
            : "binary_not_registered";
  return new ApiError(403, code, policy.reason ?? "Binary is not authorized", {
    binaryStatus: policy.status,
    binaryId: policy.binaryId,
  });
}

/**
 * Seeds the registry from an existing package pin. Used by the staging
 * migration and by the panel when an operator explicitly chooses to migrate.
 */
export async function migratePinToBinary(input: {
  appId: number;
  packageName: string;
  apkCertSha256: string;
  versionCode?: number | null;
  versionName?: string | null;
  registeredBy?: string | null;
}) {
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  const apkSha256 = crypto
    .createHash("sha256")
    .update(`pin:${input.appId}:${packageName}:${apkCertSha256}:${input.versionCode ?? "any"}`)
    .digest("hex");
  return registerBinary({
    appId: input.appId,
    packageName,
    apkCertSha256,
    apkSha256,
    versionCode: input.versionCode ?? null,
    versionName: input.versionName ?? null,
    source: "pin_migration",
    registeredBy: input.registeredBy ?? "system:pin-migration",
    notes: "Migrated from appPackagePins; APK hash is a deterministic placeholder, not the uploaded file hash.",
  });
}
