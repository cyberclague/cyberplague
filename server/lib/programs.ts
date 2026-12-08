import { and, desc, eq, sql } from "drizzle-orm";
import { runtimePrograms } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { executeCyberPlagueProgram, programDigest, validateCyberPlagueProgram } from "./cyberplague-vm";

export const PROGRAM_LIMITS = {
  minKeyLength: 2,
  maxKeyLength: 80,
  maxInputSchemaBytes: 16 * 1024,
} as const;

export function normalizeProgramKey(value: unknown): string {
  return String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/\s+/g, "-")
    .replace(/[^a-z0-9._:-]/g, "")
    .slice(0, PROGRAM_LIMITS.maxKeyLength);
}

function programMeta(row: typeof runtimePrograms.$inferSelect) {
  return {
    id: row.id,
    key: row.key,
    name: row.name,
    description: row.description,
    version: row.version,
    enabled: row.enabled,
    digest: programDigest(validateCyberPlagueProgram(row.bytecodeJson)),
    createdBy: row.createdBy,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export async function listRuntimePrograms(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(runtimePrograms)
    .where(eq(runtimePrograms.appId, appId))
    .orderBy(desc(runtimePrograms.updatedAt));
  return rows.map(programMeta);
}

export async function getRuntimeProgram(appId: number, key: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const normalized = normalizeProgramKey(key);
  const rows = await db
    .select()
    .from(runtimePrograms)
    .where(and(eq(runtimePrograms.appId, appId), eq(runtimePrograms.key, normalized)))
    .limit(1);
  if (rows.length === 0) throw notFound(`Program "${normalized}" not found`);
  return rows[0];
}

export async function upsertRuntimeProgram(input: {
  appId: number;
  key: string;
  name?: string;
  description?: string | null;
  bytecode: unknown;
  inputSchema?: Record<string, unknown> | null;
  enabled?: boolean;
  actor?: string;
}) {
  const key = normalizeProgramKey(input.key);
  if (key.length < PROGRAM_LIMITS.minKeyLength) throw badRequest("Invalid program key");
  const bytecode = validateCyberPlagueProgram(input.bytecode);
  if (input.inputSchema) {
    const bytes = Buffer.byteLength(JSON.stringify(input.inputSchema));
    if (bytes > PROGRAM_LIMITS.maxInputSchemaBytes) throw badRequest("Input schema is too large");
  }
  const name = (input.name?.trim() || key).slice(0, 160);
  const description =
    input.description === null
      ? null
      : input.description !== undefined
        ? input.description.trim().slice(0, 255) || null
        : undefined;
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const existing = await db
    .select()
    .from(runtimePrograms)
    .where(and(eq(runtimePrograms.appId, input.appId), eq(runtimePrograms.key, key)))
    .limit(1);

  if (existing.length > 0) {
    await db
      .update(runtimePrograms)
      .set({
        ...(input.name !== undefined ? { name } : {}),
        ...(description !== undefined ? { description } : {}),
        bytecodeJson: bytecode,
        ...(input.inputSchema !== undefined ? { inputSchemaJson: input.inputSchema } : {}),
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
        version: sql`${runtimePrograms.version} + 1`,
      })
      .where(eq(runtimePrograms.id, existing[0].id));
    return programMeta(await getRuntimeProgram(input.appId, key));
  }

  const inserted = await db.insert(runtimePrograms).values({
    appId: input.appId,
    key,
    name,
    description: description ?? null,
    bytecodeJson: bytecode,
    inputSchemaJson: input.inputSchema ?? null,
    enabled: input.enabled ?? true,
    createdBy: input.actor?.slice(0, 120) ?? null,
  });
  const rows = await db
    .select()
    .from(runtimePrograms)
    .where(eq(runtimePrograms.id, Number(inserted[0].insertId)))
    .limit(1);
  return programMeta(rows[0]);
}

export async function setRuntimeProgramEnabled(appId: number, key: string, enabled: boolean) {
  const current = await getRuntimeProgram(appId, key);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.update(runtimePrograms).set({ enabled }).where(eq(runtimePrograms.id, current.id));
  return programMeta({ ...current, enabled });
}

export async function removeRuntimeProgram(appId: number, key: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(runtimePrograms)
    .where(
      and(eq(runtimePrograms.appId, appId), eq(runtimePrograms.key, normalizeProgramKey(key)))
    );
}

export async function executeRuntimeProgram(appId: number, key: string, input: unknown) {
  const program = await getRuntimeProgram(appId, key);
  if (!program.enabled) throw badRequest("This program is disabled");
  const execution = executeCyberPlagueProgram(program.bytecodeJson, input);
  return {
    program: {
      key: program.key,
      version: program.version,
      digest: execution.digest,
    },
    result: execution.result,
    steps: execution.steps,
    durationMs: execution.durationMs,
  };
}
