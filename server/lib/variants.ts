import { desc, eq } from "drizzle-orm";
import { configVariants, type ConfigVariant } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

export type VariantInput = {
  appId: number;
  name: string;
  groupSlug?: string | null;
  devicePattern?: string | null;
  payload: Record<string, unknown>;
  priority?: number;
  enabled?: boolean;
};

export async function listVariants(appId: number): Promise<ConfigVariant[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(configVariants)
    .where(eq(configVariants.appId, appId))
    .orderBy(desc(configVariants.priority), configVariants.name)
    .limit(200);
}

export async function createVariant(input: VariantInput): Promise<ConfigVariant> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const name = input.name.trim();
  if (!name) throw badRequest("name is required");
  if (!input.payload || typeof input.payload !== "object" || Array.isArray(input.payload)) {
    throw badRequest("payload must be a JSON object");
  }
  const result = await db.insert(configVariants).values({
    appId: input.appId,
    name: name.slice(0, 120),
    groupSlug: input.groupSlug?.trim().slice(0, 64) || null,
    devicePattern: input.devicePattern?.trim().slice(0, 120) || null,
    payloadJson: input.payload,
    priority: input.priority ?? 100,
    enabled: input.enabled ?? true,
  });
  const rows = await db
    .select()
    .from(configVariants)
    .where(eq(configVariants.id, Number(result[0].insertId)))
    .limit(1);
  return rows[0];
}

export type VariantPatch = Partial<Omit<VariantInput, "appId">>;

export async function updateVariant(id: number, patch: VariantPatch): Promise<ConfigVariant> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db.select().from(configVariants).where(eq(configVariants.id, id)).limit(1);
  if (rows.length === 0) throw notFound("Variant not found");
  if (patch.payload !== undefined && (!patch.payload || Array.isArray(patch.payload))) {
    throw badRequest("payload must be a JSON object");
  }
  await db
    .update(configVariants)
    .set({
      ...(patch.name !== undefined ? { name: patch.name.trim().slice(0, 120) } : {}),
      ...(patch.groupSlug !== undefined
        ? { groupSlug: patch.groupSlug?.trim().slice(0, 64) || null }
        : {}),
      ...(patch.devicePattern !== undefined
        ? { devicePattern: patch.devicePattern?.trim().slice(0, 120) || null }
        : {}),
      ...(patch.payload !== undefined ? { payloadJson: patch.payload } : {}),
      ...(patch.priority !== undefined ? { priority: patch.priority } : {}),
      ...(patch.enabled !== undefined ? { enabled: patch.enabled } : {}),
    })
    .where(eq(configVariants.id, id));
  const refreshed = await db.select().from(configVariants).where(eq(configVariants.id, id)).limit(1);
  return refreshed[0];
}

export async function removeVariant(id: number): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.delete(configVariants).where(eq(configVariants.id, id));
}
