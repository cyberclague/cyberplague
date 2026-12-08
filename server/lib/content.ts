import { and, eq } from "drizzle-orm";
import type { Asset, Collection, Item } from "../../drizzle/schema";
import { collections, items } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { validateItemData } from "./validate";

export function serializeItem(item: Item) {
  const data =
    item.dataJson && typeof item.dataJson === "object" ? (item.dataJson as Record<string, unknown>) : {};
  return {
    _key: item.itemKey,
    ...data,
    _status: item.status,
    _updatedAt: item.updatedAt.toISOString(),
  };
}

/** Item payload for the admin panel, including the internal id used by mutations. */
export function serializeAdminItem(item: Item) {
  return { _id: item.id, ...serializeItem(item) };
}

export function serializeAsset(asset: Asset) {
  return {
    id: asset.id,
    key: asset.key,
    name: asset.name,
    kind: asset.kind,
    mime: asset.mime,
    size: asset.size,
    url: asset.url,
    folder: asset.folder,
    filename: asset.filename ?? asset.name,
    path: asset.path ?? asset.name,
    metadata: asset.metadataJson ?? null,
    tags: (asset.tagsJson ?? []) as string[],
    requiredTags: (asset.requiredTagsJson ?? []) as string[],
    protected: asset.protectedPayload,
    sha256: asset.sha256 ?? null,
    version: asset.version,
    createdAt: asset.createdAt.toISOString(),
    updatedAt: asset.updatedAt.toISOString(),
  };
}

export async function findCollection(appId: number, slug: string): Promise<Collection> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const rows = await db
    .select()
    .from(collections)
    .where(and(eq(collections.appId, appId), eq(collections.slug, slug)))
    .limit(1);

  if (rows.length === 0) throw notFound(`Collection "${slug}" not found`);
  return rows[0];
}

type UpsertItemInput = {
  collectionId: number;
  itemKey: string;
  data: Record<string, unknown>;
  status?: "draft" | "published";
  schema?: Record<string, unknown> | null;
};

export async function upsertItem(input: UpsertItemInput): Promise<{ item: Item; created: boolean }> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const itemKey = input.itemKey.trim();
  if (!itemKey) throw badRequest("Item key is required");
  if (itemKey.length > 120) throw badRequest("Item key must be 120 characters or fewer");

  validateItemData(input.schema, input.data);

  const existing = await db
    .select()
    .from(items)
    .where(and(eq(items.collectionId, input.collectionId), eq(items.itemKey, itemKey)))
    .limit(1);

  if (existing.length > 0) {
    await db
      .update(items)
      .set({
        dataJson: input.data,
        status: input.status ?? existing[0].status,
      })
      .where(eq(items.id, existing[0].id));

    const refreshed = await db.select().from(items).where(eq(items.id, existing[0].id)).limit(1);
    return { item: refreshed[0], created: false };
  }

  const result = await db.insert(items).values({
    collectionId: input.collectionId,
    itemKey,
    dataJson: input.data,
    status: input.status ?? "draft",
  });

  const inserted = await db
    .select()
    .from(items)
    .where(eq(items.id, Number(result[0].insertId)))
    .limit(1);

  return { item: inserted[0], created: true };
}

export function slugify(value: string): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60);
}
