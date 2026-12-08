import crypto from "node:crypto";
import { and, asc, eq, sql } from "drizzle-orm";
import { appConstants, type AppConstant } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

export const CONSTANT_TYPES = ["string", "number", "boolean", "json"] as const;
export type ConstantType = (typeof CONSTANT_TYPES)[number];

export function normalizeConstantKey(value: unknown): string {
  return String(value ?? "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/[^A-Za-z0-9._-]/g, "")
    .slice(0, 80);
}

export function isConstantType(value: unknown): value is ConstantType {
  return typeof value === "string" && (CONSTANT_TYPES as readonly string[]).includes(value);
}

export function inferConstantType(value: unknown): ConstantType {
  if (typeof value === "string") return "string";
  if (typeof value === "number") return "number";
  if (typeof value === "boolean") return "boolean";
  return "json";
}

export function validateConstantValue(value: unknown, type: ConstantType): unknown {
  if (type === "string") {
    if (typeof value !== "string") throw badRequest("Constant value must be a string");
    if (value.length > 20_000) throw badRequest("Constant string is too large");
    return value;
  }
  if (type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      throw badRequest("Constant value must be a finite number");
    }
    return value;
  }
  if (type === "boolean") {
    if (typeof value !== "boolean") throw badRequest("Constant value must be a boolean");
    return value;
  }
  if (value === undefined) throw badRequest("Constant value is required");
  try {
    const encoded = JSON.stringify(value);
    if (encoded.length > 100_000) throw badRequest("Constant JSON is too large");
    return JSON.parse(encoded);
  } catch (error) {
    if (error instanceof Error && error.message.includes("too large")) throw error;
    throw badRequest("Constant value must be valid JSON");
  }
}

export function constantRevision(rows: Array<Pick<AppConstant, "key" | "version" | "valueJson" | "enabled">>): string {
  const material = rows
    .filter(row => row.enabled)
    .sort((a, b) => a.key.localeCompare(b.key))
    .map(row => [row.key, row.version, row.valueJson]);
  return crypto.createHash("sha1").update(JSON.stringify(material)).digest("hex").slice(0, 20);
}

export async function listConstants(
  appId: number,
  environment: "development" | "staging" | "production",
  includeDisabled = true
): Promise<AppConstant[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  return db
    .select()
    .from(appConstants)
    .where(
      and(
        eq(appConstants.appId, appId),
        eq(appConstants.environment, environment),
        includeDisabled ? undefined : eq(appConstants.enabled, true)
      )
    )
    .orderBy(asc(appConstants.key));
}

export type ResolvedConstants = {
  constants: Record<string, unknown>;
  types: Record<string, ConstantType>;
  revision: string;
  count: number;
  updatedAt: string | null;
};

export async function resolveConstants(
  appId: number,
  environment: "development" | "staging" | "production"
): Promise<ResolvedConstants> {
  const rows = await listConstants(appId, environment, false);
  const constants: Record<string, unknown> = {};
  const types: Record<string, ConstantType> = {};
  for (const row of rows) {
    constants[row.key] = row.valueJson;
    types[row.key] = isConstantType(row.valueType) ? row.valueType : inferConstantType(row.valueJson);
  }
  const updatedAt = rows.reduce<Date | null>((latest, row) => {
    if (!latest || row.updatedAt.getTime() > latest.getTime()) return row.updatedAt;
    return latest;
  }, null);
  return {
    constants,
    types,
    revision: constantRevision(rows),
    count: rows.length,
    updatedAt: updatedAt?.toISOString() ?? null,
  };
}

export type UpsertConstantInput = {
  appId: number;
  environment: "development" | "staging" | "production";
  key: string;
  value: unknown;
  valueType?: ConstantType;
  description?: string | null;
  enabled?: boolean;
  actor?: string;
};

export async function upsertConstant(input: UpsertConstantInput): Promise<AppConstant> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const key = normalizeConstantKey(input.key);
  if (!key) throw badRequest("Constant key is required");
  const valueType = input.valueType ?? inferConstantType(input.value);
  if (!isConstantType(valueType)) throw badRequest("Invalid constant type");
  const value = validateConstantValue(input.value, valueType);
  const description =
    input.description === undefined
      ? undefined
      : input.description === null
        ? null
        : String(input.description).trim().slice(0, 255) || null;

  const existing = await db
    .select()
    .from(appConstants)
    .where(
      and(
        eq(appConstants.appId, input.appId),
        eq(appConstants.environment, input.environment),
        eq(appConstants.key, key)
      )
    )
    .limit(1);

  if (existing.length > 0) {
    await db
      .update(appConstants)
      .set({
        valueJson: value,
        valueType,
        ...(description !== undefined ? { description } : {}),
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
        version: sql`${appConstants.version} + 1`,
        updatedBy: input.actor?.slice(0, 120) ?? null,
      })
      .where(eq(appConstants.id, existing[0].id));
    const refreshed = await db.select().from(appConstants).where(eq(appConstants.id, existing[0].id)).limit(1);
    return refreshed[0];
  }

  const result = await db.insert(appConstants).values({
    appId: input.appId,
    environment: input.environment,
    key,
    valueJson: value,
    valueType,
    description: description ?? null,
    enabled: input.enabled ?? true,
    version: 1,
    updatedBy: input.actor?.slice(0, 120) ?? null,
  });
  const created = await db
    .select()
    .from(appConstants)
    .where(eq(appConstants.id, Number(result[0].insertId)))
    .limit(1);
  return created[0];
}

export async function removeConstant(
  appId: number,
  environment: "development" | "staging" | "production",
  key: string
): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const normalized = normalizeConstantKey(key);
  await db
    .delete(appConstants)
    .where(
      and(
        eq(appConstants.appId, appId),
        eq(appConstants.environment, environment),
        eq(appConstants.key, normalized)
      )
    );
}
