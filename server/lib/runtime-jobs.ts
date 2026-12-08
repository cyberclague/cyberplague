import crypto from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import {
  appShield,
  runtimeJobs,
  shieldSessions,
  type App,
  type AppSecurity,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { verifyAssetForShield, type AssetVerifyInput } from "./asset-verify";
import { executeRuntimeProgram } from "./programs";

const JOB_LIMITS = {
  maxInputBytes: 128 * 1024,
  ttlSeconds: 300,
} as const;

function jobMeta(row: typeof runtimeJobs.$inferSelect) {
  return {
    jobId: row.jobId,
    type: row.type,
    subject: row.subject,
    status: row.status,
    risk: row.risk,
    inputHash: row.inputHash,
    result: row.resultJson,
    error: row.error,
    createdAt: row.createdAt.toISOString(),
    startedAt: row.startedAt?.toISOString() ?? null,
    completedAt: row.completedAt?.toISOString() ?? null,
    expiresAt: row.expiresAt.toISOString(),
  };
}

async function runJob(input: {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  config: typeof appShield.$inferSelect;
  jobId: string;
  type: "asset_verify" | "vm";
  payload: Record<string, unknown>;
}) {
  const db = await getDb();
  if (!db) return;
  await db
    .update(runtimeJobs)
    .set({ status: "running", startedAt: new Date() })
    .where(eq(runtimeJobs.jobId, input.jobId));
  try {
    let result: unknown;
    if (input.type === "asset_verify") {
      result = await verifyAssetForShield({
        app: input.app,
        security: input.security,
        session: input.session,
        config: input.config,
        request: input.payload as unknown as AssetVerifyInput,
      });
    } else {
      const programKey = String(input.payload.programKey ?? "").trim();
      if (!programKey) throw badRequest("programKey is required");
      result = await executeRuntimeProgram(input.app.id, programKey, input.payload.input ?? null);
    }
    await db
      .update(runtimeJobs)
      .set({
        status: "completed",
        completedAt: new Date(),
        resultJson: { value: result },
      })
      .where(eq(runtimeJobs.jobId, input.jobId));
  } catch (error) {
    const message = error instanceof Error ? error.message : "Job failed";
    await db
      .update(runtimeJobs)
      .set({
        status: "failed",
        completedAt: new Date(),
        error: message.slice(0, 255),
      })
      .where(eq(runtimeJobs.jobId, input.jobId));
  }
}

export async function createRuntimeJob(input: {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  config: typeof appShield.$inferSelect;
  type: "asset_verify" | "vm";
  payload: Record<string, unknown>;
}) {
  if (!input.config.offProcessEnabled) throw badRequest("Off-process jobs are disabled for this app");
  const serialized = JSON.stringify(input.payload ?? {});
  if (Buffer.byteLength(serialized) > JOB_LIMITS.maxInputBytes) {
    throw badRequest("Job payload exceeds the size limit");
  }
  const jobId = crypto.randomBytes(16).toString("hex");
  const inputHash = crypto.createHash("sha256").update(serialized).digest("hex");
  const expiresAt = new Date(Date.now() + JOB_LIMITS.ttlSeconds * 1000);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.insert(runtimeJobs).values({
    appId: input.app.id,
    jobId,
    subject: input.session.subject,
    type: input.type,
    inputHash,
    inputJson: input.payload,
    expiresAt,
  });
  const rows = await db
    .select()
    .from(runtimeJobs)
    .where(eq(runtimeJobs.jobId, jobId))
    .limit(1);
  setImmediate(() => {
    void runJob({ ...input, jobId, payload: input.payload });
  });
  return jobMeta(rows[0]);
}

export async function getRuntimeJob(appId: number, subject: string, jobId: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeJobs)
    .where(
      and(
        eq(runtimeJobs.appId, appId),
        eq(runtimeJobs.jobId, jobId),
        eq(runtimeJobs.subject, subject)
      )
    )
    .limit(1);
  if (rows.length === 0) throw notFound("Job not found");
  return jobMeta(rows[0]);
}

export async function listRuntimeJobs(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimeJobs)
    .where(eq(runtimeJobs.appId, appId))
    .orderBy(desc(runtimeJobs.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
  return rows.map(jobMeta);
}
