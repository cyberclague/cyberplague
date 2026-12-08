import { and, desc, eq } from "drizzle-orm";
import { appPackagePins } from "../../drizzle/schema";
import { getDb } from "../db";
import { ApiError, badRequest, notFound } from "./http-error";

export type PackagePinInput = {
  appId: number;
  packageName: string;
  apkCertSha256: string;
  platform?: string;
  active?: boolean;
  createdBy?: string | null;
};

export function normalizePackageName(value: unknown): string {
  const packageName = String(value ?? "").trim();
  if (
    !packageName ||
    packageName.length > 255 ||
    !/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(packageName)
  ) {
    throw badRequest("packageName must be a valid Android application id");
  }
  return packageName;
}

export function normalizeApkCertSha256(value: unknown): string {
  const cert = String(value ?? "")
    .trim()
    .replace(/:/g, "")
    .toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cert)) {
    throw badRequest("apkCertSha256 must be a 64-character SHA-256 hex string");
  }
  return cert;
}

function normalizePlatform(value: unknown): string {
  const platform = String(value ?? "android")
    .trim()
    .toLowerCase();
  if (!/^[a-z0-9._-]{1,32}$/.test(platform)) {
    throw badRequest("platform is invalid");
  }
  return platform;
}

export async function listPackagePins(appId: number) {
  const db = await getDb();
  if (!db) return [];
  return db
    .select()
    .from(appPackagePins)
    .where(eq(appPackagePins.appId, appId))
    .orderBy(desc(appPackagePins.updatedAt))
    .limit(100);
}

export async function upsertPackagePin(input: PackagePinInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const platform = normalizePlatform(input.platform);
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  await db
    .insert(appPackagePins)
    .values({
      appId: input.appId,
      platform,
      packageName,
      apkCertSha256,
      active: input.active !== false,
      createdBy: input.createdBy ? String(input.createdBy).slice(0, 120) : null,
    })
    .onDuplicateKeyUpdate({
      set: {
        apkCertSha256,
        active: input.active !== false,
        createdBy: input.createdBy ? String(input.createdBy).slice(0, 120) : null,
      },
    });
  const rows = await db
    .select()
    .from(appPackagePins)
    .where(
      and(
        eq(appPackagePins.appId, input.appId),
        eq(appPackagePins.platform, platform),
        eq(appPackagePins.packageName, packageName)
      )
    )
    .limit(1);
  return rows[0];
}

export async function removePackagePin(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(appPackagePins)
    .where(and(eq(appPackagePins.appId, appId), eq(appPackagePins.id, id)));
  return { ok: true };
}

export async function resolvePackagePin(
  appId: number,
  packageName: string,
  platform = "android"
) {
  const db = await getDb();
  if (!db) return null;
  const normalizedPackageName = normalizePackageName(packageName);
  const rows = await db
    .select()
    .from(appPackagePins)
    .where(
      and(
        eq(appPackagePins.appId, appId),
        eq(appPackagePins.platform, normalizePlatform(platform)),
        eq(appPackagePins.packageName, normalizedPackageName),
        eq(appPackagePins.active, true)
      )
    )
    .limit(1);
  return rows[0] ?? null;
}

/**
 * Fase 1: valida o vínculo declarado por um runtime entre app, pacote e
 * certificado. O certificado é público, mas a decisão é exclusivamente do
 * servidor; remover a checagem no APK não cria uma allowlist válida.
 */
export async function assertRuntimeBuildAllowlisted(input: {
  appId: number;
  packageName: unknown;
  apkCertSha256: unknown;
  versionCode?: unknown;
}) {
  const packageName = normalizePackageName(input.packageName);
  const apkCertSha256 = normalizeApkCertSha256(input.apkCertSha256);
  const versionCode = Number(input.versionCode);
  if (!Number.isInteger(versionCode) || versionCode < 1 || versionCode > 2_000_000_000) {
    throw new ApiError(403, "build_metadata_missing", "Runtime build metadata is invalid");
  }
  const pin = await resolvePackagePin(input.appId, packageName);
  if (!pin) {
    throw new ApiError(403, "certificate_pin_missing", "No active certificate pin exists for this package");
  }
  if (pin.apkCertSha256 !== apkCertSha256) {
    throw new ApiError(403, "certificate_not_allowlisted", "The APK certificate is not allowlisted");
  }
  return { packageName, apkCertSha256, versionCode, pinId: pin.id };
}
