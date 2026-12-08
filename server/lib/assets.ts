import crypto from "node:crypto";
import { and, eq } from "drizzle-orm";
import { apps, assets, type App, type Asset } from "../../drizzle/schema";
import { getDb } from "../db";
import { storageGetSignedUrl, storagePut } from "../storage";
import { logActivity } from "./audit";
import { slugify } from "./content";
import { badRequest, notFound } from "./http-error";
import { getSecurity } from "./security";

export const MAX_ASSET_BYTES = 25 * 1024 * 1024;

type CachedBytes = { bytes: Buffer; at: number };
const byteCache = new Map<string, CachedBytes>();
const MAX_CACHE_BYTES = 64 * 1024 * 1024;

function cacheKey(asset: Pick<Asset, "id" | "version">) {
  return `${asset.id}:${asset.version}`;
}

function pruneCache() {
  let total = 0;
  for (const entry of byteCache.values()) total += entry.bytes.length;
  const entries = Array.from(byteCache.entries()).sort((a, b) => a[1].at - b[1].at);
  while (total > MAX_CACHE_BYTES && entries.length > 0) {
    const [key, entry] = entries.shift()!;
    total -= entry.bytes.length;
    byteCache.delete(key);
  }
}

/** Read the stored bytes through a short-lived signed URL (works for private objects). */
export async function readAssetBytes(asset: Asset): Promise<Buffer> {
  const key = cacheKey(asset);
  const cached = byteCache.get(key);
  if (cached) return cached.bytes;

  const signed = await storageGetSignedUrl(asset.storageKey);
  const response = await fetch(signed);
  if (!response.ok) {
    throw new Error(`Could not read stored asset (${response.status})`);
  }
  const bytes = Buffer.from(await response.arrayBuffer());
  byteCache.set(key, { bytes, at: Date.now() });
  pruneCache();
  return bytes;
}

function invalidateAssetBytes(assetId: number) {
  for (const key of byteCache.keys()) {
    if (key.startsWith(`${assetId}:`)) byteCache.delete(key);
  }
}

function sha256(buffer: Buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function cleanSegment(value: string, max: number): string {
  return value
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^[.-]+|[.-]+$/g, "")
    .slice(0, max);
}

export function sanitizeAssetFilename(value: string): string {
  const base = String(value ?? "")
    .replace(/\\/g, "/")
    .split("/")
    .filter(Boolean)
    .pop();
  return cleanSegment(base ?? "asset", 180) || "asset";
}

export function sanitizeAssetFolder(value: string | null | undefined): string {
  return String(value ?? "")
    .replace(/\\/g, "/")
    .split("/")
    .filter(segment => segment && segment !== "." && segment !== "..")
    .map(segment => cleanSegment(segment, 60))
    .filter(Boolean)
    .slice(0, 6)
    .join("/");
}

/** The path the consuming app should use when saving the file locally. */
export function buildAssetPath(folder: string | null | undefined, filename: string): string {
  const cleanFolder = sanitizeAssetFolder(folder);
  const cleanFilename = sanitizeAssetFilename(filename);
  return cleanFolder ? `${cleanFolder}/${cleanFilename}` : cleanFilename;
}

export function splitAssetPath(path: string): { folder: string; filename: string } {
  const clean = String(path ?? "")
    .replace(/\\/g, "/")
    .replace(/^\/+|\/+$/g, "");
  const parts = clean.split("/").filter(Boolean);
  const filename = sanitizeAssetFilename(parts.pop() ?? "asset");
  return { folder: sanitizeAssetFolder(parts.join("/")), filename };
}

export function mimeFromFilename(filename: string): string {
  const extension = filename.split(".").pop()?.toLowerCase() ?? "";
  const map: Record<string, string> = {
    png: "image/png",
    jpg: "image/jpeg",
    jpeg: "image/jpeg",
    webp: "image/webp",
    gif: "image/gif",
    svg: "image/svg+xml",
    mp3: "audio/mpeg",
    wav: "audio/wav",
    ogg: "audio/ogg",
    mp4: "video/mp4",
    webm: "video/webm",
    glb: "model/gltf-binary",
    gltf: "model/gltf+json",
    json: "application/json",
    txt: "text/plain",
    woff2: "font/woff2",
    ttf: "font/ttf",
  };
  return map[extension] ?? "application/octet-stream";
}

export function kindFromMime(mime: string): string {
  if (mime.startsWith("image/")) return "image";
  if (mime.startsWith("audio/")) return "audio";
  if (mime.startsWith("video/")) return "video";
  if (mime.startsWith("font/")) return "font";
  if (mime.includes("gltf") || mime.includes("model")) return "model";
  if (mime.includes("json")) return "data";
  return "file";
}

type UploadInput = {
  app: App;
  filename: string;
  base64: string;
  mime?: string | null;
  key?: string | null;
  folder?: string | null;
  targetFilename?: string | null;
  path?: string | null;
  metadata?: Record<string, unknown> | null;
  tags?: string[] | null;
  requiredTags?: string[] | null;
  protectedPayload?: boolean | null;
  actor: string;
};

export async function uploadAsset(input: UploadInput) {
  const filename = input.filename.trim();
  if (!filename) throw badRequest("filename is required");

  const raw = input.base64 ?? "";
  if (!raw) throw badRequest("base64 is required");
  const payload = raw.includes(",") ? raw.slice(raw.indexOf(",") + 1) : raw;
  const buffer = Buffer.from(payload, "base64");
  if (buffer.length === 0) throw badRequest("base64 payload is empty");
  if (buffer.length > MAX_ASSET_BYTES) {
    throw badRequest(`Asset exceeds the ${MAX_ASSET_BYTES / 1024 / 1024} MB limit`);
  }

  const mime = input.mime || mimeFromFilename(filename);
  const assetKey = slugify(input.key?.trim() || filename.replace(/\.[^.]+$/, ""));
  if (!assetKey) throw badRequest("Could not derive an asset key; supply key explicitly");

  const security = await getSecurity(input.app.id);
  const protectedPayload = input.protectedPayload ?? security.payloadProtection;

  const extension = filename.includes(".") ? filename.split(".").pop() : "bin";
  const desired = input.path
    ? splitAssetPath(input.path)
    : {
        folder: sanitizeAssetFolder(input.folder),
        filename: sanitizeAssetFilename(input.targetFilename || filename),
      };
  const assetFilename = desired.filename;
  const assetFolder = desired.folder || "/";
  const assetPath = buildAssetPath(desired.folder, assetFilename);
  const storagePrefix = protectedPayload ? "private/" : "";
  const uploaded = await storagePut(
    `${storagePrefix}apps/${input.app.slug}/assets/${desired.folder ? `${desired.folder}/` : ""}${assetKey}-${Date.now()}.${extension}`,
    buffer,
    mime
  );

  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const existing = await db
    .select()
    .from(assets)
    .where(and(eq(assets.appId, input.app.id), eq(assets.key, assetKey)))
    .limit(1);

  if (existing.length > 0) {
    await db
      .update(assets)
      .set({
        name: filename,
        mime,
        size: buffer.length,
        url: uploaded.url,
        storageKey: uploaded.key,
        folder: assetFolder,
        filename: assetFilename,
        path: assetPath,
        metadataJson: input.metadata ?? existing[0].metadataJson,
        tagsJson: input.tags ?? ((existing[0].tagsJson ?? []) as string[]),
        requiredTagsJson:
          input.requiredTags ?? ((existing[0].requiredTagsJson ?? []) as string[]),
        protectedPayload,
        sha256: sha256(buffer),
        version: existing[0].version + 1,
      })
      .where(eq(assets.id, existing[0].id));

    invalidateAssetBytes(existing[0].id);

    const refreshed = await db.select().from(assets).where(eq(assets.id, existing[0].id)).limit(1);
    await logActivity({
      appId: input.app.id,
      actor: input.actor,
      action: "asset.replace",
      entity: "asset",
      entityId: assetKey,
      meta: { size: buffer.length, mime },
    });
    return { asset: refreshed[0], created: false };
  }

  const result = await db.insert(assets).values({
    appId: input.app.id,
    key: assetKey,
    name: filename,
    kind: kindFromMime(mime),
    mime,
    size: buffer.length,
    url: uploaded.url,
    storageKey: uploaded.key,
    folder: assetFolder,
    filename: assetFilename,
    path: assetPath,
    metadataJson: input.metadata ?? null,
    tagsJson: input.tags ?? null,
    requiredTagsJson: input.requiredTags ?? null,
    protectedPayload,
    sha256: sha256(buffer),
    version: 1,
  });

  const inserted = await db
    .select()
    .from(assets)
    .where(eq(assets.id, Number(result[0].insertId)))
    .limit(1);

  await logActivity({
    appId: input.app.id,
    actor: input.actor,
    action: "asset.create",
    entity: "asset",
    entityId: assetKey,
    meta: { size: buffer.length, mime },
  });

  return { asset: inserted[0], created: true };
}

type UpdateAssetInput = {
  id: number;
  name?: string;
  folder?: string;
  filename?: string;
  path?: string;
  metadata?: Record<string, unknown> | null;
  tags?: string[];
  requiredTags?: string[];
  protectedPayload?: boolean;
  actor: string;
};

export async function updateAsset(input: UpdateAssetInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db.select().from(assets).where(eq(assets.id, input.id)).limit(1);
  if (rows.length === 0) throw notFound("Asset not found");
  const current = rows[0];

  let folder =
    input.folder !== undefined ? sanitizeAssetFolder(input.folder) : sanitizeAssetFolder(current.folder);
  let filename =
    input.filename !== undefined
      ? sanitizeAssetFilename(input.filename)
      : sanitizeAssetFilename(current.filename ?? current.name);
  if (input.path !== undefined) {
    const parsed = splitAssetPath(input.path);
    folder = parsed.folder;
    filename = parsed.filename;
  }
  const assetPath = buildAssetPath(folder, filename);

  let storageKey = current.storageKey;
  let url = current.url;
  let checksum = current.sha256;
  const nextProtected =
    input.protectedPayload !== undefined ? input.protectedPayload : current.protectedPayload;

  if (nextProtected !== current.protectedPayload) {
    const appRows = await db.select().from(apps).where(eq(apps.id, current.appId)).limit(1);
    const app = appRows[0];
    if (!app) throw notFound("App not found");
    const bytes = await readAssetBytes(current);
    const extension = current.name.includes(".") ? current.name.split(".").pop() : "bin";
    const prefix = nextProtected ? "private/" : "";
    const uploaded = await storagePut(
      `${prefix}apps/${app.slug}/assets/${folder ? `${folder}/` : ""}${current.key}-${Date.now()}.${extension}`,
      bytes,
      current.mime
    );
    storageKey = uploaded.key;
    url = uploaded.url;
    checksum = sha256(bytes);
  }

  await db
    .update(assets)
    .set({
      ...(input.name !== undefined ? { name: input.name } : {}),
      folder: folder || "/",
      filename,
      path: assetPath,
      ...(input.metadata !== undefined ? { metadataJson: input.metadata } : {}),
      ...(input.tags !== undefined ? { tagsJson: input.tags } : {}),
      ...(input.requiredTags !== undefined ? { requiredTagsJson: input.requiredTags } : {}),
      protectedPayload: nextProtected,
      storageKey,
      url,
      ...(checksum ? { sha256: checksum } : {}),
    })
    .where(eq(assets.id, input.id));

  invalidateAssetBytes(input.id);

  await logActivity({
    appId: current.appId,
    actor: input.actor,
    action: "asset.update",
    entity: "asset",
    entityId: current.key,
    meta: { folder: folder || "/", filename, path: assetPath },
  });

  const refreshed = await db.select().from(assets).where(eq(assets.id, input.id)).limit(1);
  return refreshed[0];
}
