import crypto from "node:crypto";
import { and, eq } from "drizzle-orm";
import { assets, appShield, shieldSessions, type App, type AppSecurity } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { readAssetBytes } from "./assets";
import { executeRuntimeProgram } from "./programs";
import { issueAssetGrant } from "./shield";

export type AssetVerifyInput = {
  assetKey: string;
  sha256?: string;
  size?: number;
  version?: number;
  programKey?: string;
};

function programAccepted(result: unknown): boolean {
  if (result === true) return true;
  if (result && typeof result === "object" && (result as { ok?: unknown }).ok === true) return true;
  return false;
}

export async function verifyAssetForShield(input: {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  config: typeof appShield.$inferSelect;
  request: AssetVerifyInput;
}) {
  const key = String(input.request.assetKey ?? "").trim();
  if (!key) throw badRequest("assetKey is required");
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(assets)
    .where(and(eq(assets.appId, input.app.id), eq(assets.key, key)))
    .limit(1);
  const asset = rows[0];
  if (!asset) throw notFound(`Asset "${key}" not found`);

  const bytes = await readAssetBytes(asset);
  const actualSha =
    asset.sha256 ?? crypto.createHash("sha256").update(bytes).digest("hex");
  const actualSize = asset.size || bytes.length;
  const claimedSha = String(input.request.sha256 ?? "").trim().toLowerCase();
  const claimedSize = Number(input.request.size);
  const claimedVersion = Number(input.request.version);

  const hashMatches = claimedSha ? claimedSha === actualSha : true;
  const sizeMatches = Number.isFinite(claimedSize) ? claimedSize === actualSize : true;
  const versionMatches = Number.isFinite(claimedVersion) ? claimedVersion === asset.version : true;
  let valid = hashMatches && sizeMatches && versionMatches;

  let program: { key: string; version: number; digest: string; result: unknown } | null = null;
  if (valid && input.request.programKey) {
    if (!input.config.vmEnabled) throw badRequest("CyberPlague VM is disabled for this app");
    const execution = await executeRuntimeProgram(input.app.id, input.request.programKey, {
      asset: {
        key: asset.key,
        size: actualSize,
        version: asset.version,
        sha256: actualSha,
      },
      claimed: {
        sha256: claimedSha || actualSha,
        size: Number.isFinite(claimedSize) ? claimedSize : actualSize,
        version: Number.isFinite(claimedVersion) ? claimedVersion : asset.version,
      },
      session: {
        id: input.session.sessionId,
        keyEpoch: input.session.keyEpoch,
        risk: input.session.risk,
      },
    });
    program = {
      key: execution.program.key,
      version: execution.program.version,
      digest: execution.program.digest,
      result: execution.result,
    };
    valid = programAccepted(execution.result);
  }

  const grant = valid
    ? issueAssetGrant({
        app: input.app,
        security: input.security,
        session: input.session,
        asset: { key: asset.key, version: asset.version, sha256: actualSha },
        ttlSec: input.config.grantTtlSec,
      })
    : null;

  return {
    valid,
    reasons: [
      ...(hashMatches ? [] : ["sha256_mismatch"]),
      ...(sizeMatches ? [] : ["size_mismatch"]),
      ...(versionMatches ? [] : ["version_mismatch"]),
      ...(program && !programAccepted(program.result) ? ["program_rejected"] : []),
    ],
    asset: {
      key: asset.key,
      version: asset.version,
      size: actualSize,
      sha256: actualSha,
    },
    program,
    grant: grant?.token ?? null,
    expiresAt: grant?.expiresAt ?? null,
  };
}
