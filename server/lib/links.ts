import crypto from "node:crypto";
import { and, eq, gt, isNull, sql } from "drizzle-orm";
import { assetLinks, assets, type App, type Asset, type AssetLink } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, gone, notFound } from "./http-error";

export type CreateLinkInput = {
  app: App;
  asset: Asset;
  expiresMinutes: number;
  maxDownloads?: number | null;
  actor?: string | null;
};

export function hashLinkToken(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export async function createAssetLink(input: CreateLinkInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const minutes = Math.min(Math.max(Math.trunc(input.expiresMinutes), 1), 60 * 24 * 30);
  const maxDownloads =
    input.maxDownloads === null || input.maxDownloads === undefined
      ? null
      : Math.min(Math.max(Math.trunc(input.maxDownloads), 1), 1_000_000);

  const token = crypto.randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + minutes * 60 * 1000);
  const result = await db.insert(assetLinks).values({
    appId: input.app.id,
    assetId: input.asset.id,
    tokenHash: hashLinkToken(token),
    expiresAt,
    maxDownloads,
    createdBy: input.actor ?? null,
  });

  const rows = await db
    .select()
    .from(assetLinks)
    .where(eq(assetLinks.id, Number(result[0].insertId)))
    .limit(1);

  return {
    link: rows[0],
    token,
    path: `/api/v1/dl/${token}`,
    expiresAt: expiresAt.toISOString(),
    maxDownloads,
  };
}

export async function resolveAssetLink(token: string): Promise<{ link: AssetLink; asset: Asset }> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const hash = hashLinkToken(token);
  const rows = await db.select().from(assetLinks).where(eq(assetLinks.tokenHash, hash)).limit(1);
  if (rows.length === 0) throw notFound("Link not found");
  const link = rows[0];
  if (link.revokedAt) throw gone("Link revoked");
  if (link.expiresAt.getTime() < Date.now()) throw gone("Link expired");
  if (link.maxDownloads != null && link.downloads >= link.maxDownloads) {
    throw gone("Link download limit reached");
  }

  const updated = await db
    .update(assetLinks)
    .set({ downloads: sql`${assetLinks.downloads} + 1` })
    .where(
      and(
        eq(assetLinks.id, link.id),
        isNull(assetLinks.revokedAt),
        gt(assetLinks.expiresAt, new Date()),
        link.maxDownloads != null ? sql`${assetLinks.downloads} < ${link.maxDownloads}` : undefined
      )
    );
  if (Number(updated[0].affectedRows) === 0) throw gone("Link is no longer available");

  const assetRows = await db.select().from(assets).where(eq(assets.id, link.assetId)).limit(1);
  if (assetRows.length === 0) throw notFound("Asset not found");
  return { link: { ...link, downloads: link.downloads + 1 }, asset: assetRows[0] };
}

export async function listAssetLinks(assetId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(assetLinks)
    .where(eq(assetLinks.assetId, assetId))
    .orderBy(assetLinks.createdAt)
    .limit(100);
}

export async function revokeAssetLink(id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.update(assetLinks).set({ revokedAt: new Date() }).where(eq(assetLinks.id, id));
}

export async function validateLinkParams(expiresMinutes: unknown): Promise<number> {
  const value = Number(expiresMinutes ?? 60);
  if (!Number.isFinite(value) || value < 1 || value > 60 * 24 * 30) {
    throw badRequest("expiresMinutes must be between 1 and 43200");
  }
  return value;
}
