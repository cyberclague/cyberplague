import crypto from "node:crypto";
import { and, desc, eq, inArray, isNotNull, isNull, or } from "drizzle-orm";
import {
  apps,
  assets,
  announcements,
  collections,
  configVariants,
  configs,
  items,
  libraries,
  releases,
  type App,
  type Announcement,
  type AssetEndpoint,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { notFound } from "./http-error";
import { resolveAudience, type AudienceResolution } from "./audiences";
import { listAssetEndpoints } from "./endpoints";
import { getEffectiveStatus, type EffectiveStatus } from "./platform";
import {
  appUpdateState,
  getSecurity,
  hasAnyTag,
  normalizeTags,
  publicSecurity,
} from "./security";

export type Environment = "development" | "staging" | "production";

export type RuntimeAsset = {
  url: string | null;
  payloadUrl: string | null;
  protected: boolean;
  mime: string;
  size: number;
  sha256: string | null;
  kind: string;
  version: number;
  folder: string;
  filename: string;
  path: string;
  metadata: Record<string, unknown> | null;
  tags: string[];
  requiredTags: string[];
};

export type RuntimeLibrary = {
  slug: string;
  name: string;
  version: string;
  entry: string | null;
  manifest: Record<string, unknown> | null;
  scope: "global" | "app";
};

export type RuntimeStatus = EffectiveStatus;

export type RuntimeAudience = {
  slug: string;
  name: string;
  channel: string;
  priority: number;
  source: AudienceResolution["source"];
};

export type RuntimeEndpoint = {
  name: string;
  url: string;
  priority: number;
};

export type RuntimeAnnouncement = {
  id: number;
  title: string;
  body: string;
  severity: "info" | "warning" | "critical";
  dismissible: boolean;
  startsAt: string | null;
  endsAt: string | null;
};

export type RuntimeSecurity = ReturnType<typeof publicSecurity>;

export type RuntimeUpdate = ReturnType<typeof appUpdateState>;

export type RuntimeBundle = {
  app: { slug: string; name: string; description: string | null };
  environment: Environment;
  version: number | null;
  live: boolean;
  publishedAt: string | null;
  channel: string;
  audience: RuntimeAudience | null;
  status: RuntimeStatus;
  config: Record<string, unknown>;
  flags: Record<string, unknown>;
  collections: Record<string, Array<Record<string, unknown>>>;
  assets: Record<string, RuntimeAsset>;
  libraries: RuntimeLibrary[];
  assetEndpoints: RuntimeEndpoint[];
  security: RuntimeSecurity;
  update: RuntimeUpdate;
  announcements: RuntimeAnnouncement[];
  variants: string[];
  meta: {
    generatedAt: string;
    etag: string;
    servedFrom: "release" | "live";
  };
};

function asObject(value: unknown): Record<string, unknown> | null {
  if (!value) return null;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return parsed && typeof parsed === "object" && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  }
  return typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  if (typeof value === "string") {
    try {
      const parsed = JSON.parse(value);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

function computeEtag(payload: unknown): string {
  return crypto.createHash("sha1").update(JSON.stringify(payload)).digest("hex").slice(0, 20);
}

function assetPath(folder: string, filename: string): string {
  const cleanFolder = folder.replace(/^\/+|\/+$/g, "");
  return cleanFolder ? `${cleanFolder}/${filename}` : filename;
}

function normalizeReleaseAsset(key: string, asset: RuntimeAsset): RuntimeAsset {
  const fallbackName = asset.url?.split("/").filter(Boolean).pop() || key;
  const filename = asset.filename || fallbackName;
  const folder = asset.folder || "/";
  return {
    ...asset,
    payloadUrl: asset.payloadUrl ?? null,
    protected: asset.protected ?? false,
    requiredTags: normalizeTags(asset.requiredTags ?? []),
    folder,
    filename,
    path: asset.path || assetPath(folder, filename),
  };
}

function audiencePayload(audience: AudienceResolution | null): RuntimeAudience | null {
  if (!audience?.group) return null;
  return {
    slug: audience.group.slug,
    name: audience.group.name,
    channel: audience.channel,
    priority: audience.group.priority,
    source: audience.source,
  };
}

function endpointsPayload(endpoints: AssetEndpoint[]): RuntimeEndpoint[] {
  return endpoints.map(endpoint => ({
    name: endpoint.name,
    url: endpoint.baseUrl,
    priority: endpoint.priority,
  }));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function deepMerge(target: Record<string, unknown>, patch: Record<string, unknown>) {
  for (const [key, value] of Object.entries(patch)) {
    if (isPlainObject(value) && isPlainObject(target[key])) {
      deepMerge(target[key] as Record<string, unknown>, value);
    } else {
      target[key] = value;
    }
  }
  return target;
}

export function globMatches(pattern: string, value: string | null | undefined): boolean {
  if (!pattern.trim()) return true;
  if (!value) return false;
  const escaped = pattern
    .trim()
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`, "i").test(value);
}

function activeAnnouncement(row: Announcement, now = new Date()): boolean {
  if (!row.active) return false;
  if (row.startsAt && row.startsAt.getTime() > now.getTime()) return false;
  if (row.endsAt && row.endsAt.getTime() < now.getTime()) return false;
  return true;
}

function announcementPayload(row: Announcement): RuntimeAnnouncement {
  return {
    id: row.id,
    title: row.title,
    body: row.body,
    severity: row.severity,
    dismissible: row.dismissible,
    startsAt: row.startsAt?.toISOString() ?? null,
    endsAt: row.endsAt?.toISOString() ?? null,
  };
}

function visibleAnnouncements(
  rows: Announcement[],
  audience: AudienceResolution | null
): RuntimeAnnouncement[] {
  const tags = (audience?.group?.tagsJson ?? []) as string[];
  return rows
    .filter(row => activeAnnouncement(row) && hasAnyTag(row.audienceTagsJson ?? [], tags))
    .sort((a, b) => {
      const weight = { critical: 0, warning: 1, info: 2 } as const;
      return weight[a.severity] - weight[b.severity] || b.id - a.id;
    })
    .slice(0, 20)
    .map(announcementPayload);
}

function assetAllowed(
  requiredTags: string[] | null | undefined,
  audience: AudienceResolution | null,
  preview: boolean
) {
  if (preview) return true;
  return hasAnyTag(requiredTags ?? [], (audience?.group?.tagsJson ?? []) as string[]);
}

function runtimeAsset(
  app: App,
  asset: {
    key: string;
    url: string | null;
    mime: string;
    size: number;
    sha256: string | null;
    kind: string;
    version: number;
    folder: string;
    filename: string;
    path: string;
    metadata: Record<string, unknown> | null;
    tags: string[];
    requiredTags: string[];
    protected: boolean;
  }
): RuntimeAsset {
  return {
    ...asset,
    url: asset.protected ? null : asset.url,
    payloadUrl: asset.protected
      ? `/api/v1/apps/${app.slug}/assets/${encodeURIComponent(asset.key)}/payload`
      : null,
  };
}

export async function findAppBySlug(slug: string): Promise<App> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const rows = await db.select().from(apps).where(eq(apps.slug, slug)).limit(1);
  if (rows.length === 0 || rows[0].status === "archived") {
    throw notFound(`App "${slug}" not found`);
  }
  return rows[0];
}

/** Build the bundle from the current published state (or drafts when previewing). */
export async function compileRuntimeBundle(
  app: App,
  environment: Environment,
  preview = false,
  audience: AudienceResolution | null = null,
  context?: {
    status?: EffectiveStatus;
    endpoints?: AssetEndpoint[];
    deviceModel?: string | null;
    appVersion?: string | null;
  },
  includeRestrictedAssets = false
): Promise<RuntimeBundle> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const [configRows, collectionRows, assetRows, libraryRows, status, endpoints, security, variantRows, announcementRows] =
    await Promise.all([
    db
      .select()
      .from(configs)
      .where(and(eq(configs.appId, app.id), eq(configs.environment, environment))),
    db.select().from(collections).where(eq(collections.appId, app.id)),
    db.select().from(assets).where(eq(assets.appId, app.id)),
    db
      .select()
      .from(libraries)
      .where(or(isNull(libraries.appId), eq(libraries.appId, app.id))),
    context?.status ? Promise.resolve(context.status) : getEffectiveStatus(app),
    context?.endpoints ? Promise.resolve(context.endpoints) : listAssetEndpoints(app.id),
    getSecurity(app.id),
    db
      .select()
      .from(configVariants)
      .where(and(eq(configVariants.appId, app.id), eq(configVariants.enabled, true))),
    db.select().from(announcements).where(eq(announcements.appId, app.id)),
  ]);

  const collectionIds = collectionRows.map(row => row.id);
  const itemRows =
    collectionIds.length > 0
      ? await db
          .select()
          .from(items)
          .where(
            and(
              inArray(items.collectionId, collectionIds),
              preview ? undefined : eq(items.status, "published")
            )
          )
      : [];

  const config: Record<string, unknown> = {};
  for (const row of configRows) {
    const value = preview ? row.draftJson ?? row.valueJson : row.valueJson;
    if (value !== null && value !== undefined) config[row.key] = value;
  }

  const appliedVariants: string[] = [];
  const matchingVariants = variantRows
    .filter(
      variant =>
        (!variant.groupSlug || variant.groupSlug === audience?.group?.slug) &&
        globMatches(variant.devicePattern ?? "", context?.deviceModel)
    )
    .sort((a, b) => b.priority - a.priority || a.id - b.id);
  for (const variant of matchingVariants) {
    const patch = asObject(variant.payloadJson);
    if (patch) deepMerge(config, patch);
    appliedVariants.push(variant.name);
  }

  const collectionsMap: Record<string, Array<Record<string, unknown>>> = {};
  for (const collection of collectionRows) {
    collectionsMap[collection.slug] = [];
  }
  for (const item of itemRows) {
    const parent = collectionRows.find(row => row.id === item.collectionId);
    if (!parent) continue;
    const data = asObject(item.dataJson) ?? {};
    collectionsMap[parent.slug].push({ ...data, _key: item.itemKey });
  }

  const assetsMap: Record<string, RuntimeAsset> = {};
  for (const asset of assetRows) {
    const filename = asset.filename || asset.name;
    const requiredTags = normalizeTags(asset.requiredTagsJson ?? []);
    if (!includeRestrictedAssets && !assetAllowed(requiredTags, audience, preview)) continue;
    assetsMap[asset.key] = runtimeAsset(app, {
      key: asset.key,
      url: asset.url,
      protected: asset.protectedPayload || security.payloadProtection,
      mime: asset.mime,
      size: asset.size,
      sha256: asset.sha256,
      kind: asset.kind,
      version: asset.version,
      folder: asset.folder,
      filename,
      path: asset.path || assetPath(asset.folder, filename),
      metadata: asObject(asset.metadataJson),
      tags: asArray(asset.tagsJson).map(String),
      requiredTags,
    });
  }

  const librariesList: RuntimeLibrary[] = libraryRows
    .map(library => ({
      slug: library.slug,
      name: library.name,
      version: library.version,
      entry: library.entryUrl,
      manifest: asObject(library.manifestJson),
      scope: library.appId ? ("app" as const) : ("global" as const),
    }))
    .sort((a, b) => {
      if (a.scope !== b.scope) return a.scope === "global" ? -1 : 1;
      return a.slug.localeCompare(b.slug);
    });

  const flags = asObject(config.flags) ?? {};
  const generatedAt = new Date().toISOString();
  const channel = audience?.channel ?? "stable";
  const updateState = appUpdateState(security, context?.appVersion);

  const bundle: RuntimeBundle = {
    app: { slug: app.slug, name: app.name, description: app.description },
    environment,
    version: null,
    live: true,
    publishedAt: null,
    channel,
    audience: audiencePayload(audience),
    status,
    config,
    flags,
    collections: collectionsMap,
    assets: assetsMap,
    libraries: librariesList,
    assetEndpoints: endpointsPayload(endpoints),
    security: publicSecurity(security),
    update: updateState,
    announcements: visibleAnnouncements(announcementRows, audience),
    variants: appliedVariants,
    meta: {
      generatedAt,
      etag: "",
      servedFrom: "live",
    },
  };

  bundle.meta.etag = computeEtag({ ...bundle, meta: { ...bundle.meta, generatedAt: "" } });
  return bundle;
}

export type RuntimeResult = {
  bundle: RuntimeBundle;
  etag: string;
  source: "release" | "live";
  releaseVersion: number | null;
  publishedAt: string | null;
};

/**
 * Serve the newest immutable release for the resolved channel, falling back to
 * stable when a channel has no release yet. `preview` always compiles drafts.
 */
export async function getRuntimeBundle(
  app: App,
  environment: Environment,
  preview = false,
  options: {
    groupSlug?: string | null;
    memberKey?: string | null;
    deviceModel?: string | null;
    appVersion?: string | null;
  } = {}
): Promise<RuntimeResult> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const audience = await resolveAudience(app.id, options);
  const channel = audience.channel;
  const [status, endpoints, security, variantRows, announcementRows] = await Promise.all([
    getEffectiveStatus(app),
    listAssetEndpoints(app.id),
    getSecurity(app.id),
    db
      .select()
      .from(configVariants)
      .where(and(eq(configVariants.appId, app.id), eq(configVariants.enabled, true))),
    db.select().from(announcements).where(eq(announcements.appId, app.id)),
  ]);

  if (!preview) {
    const findRelease = async (targetChannel: string) =>
      db
        .select()
        .from(releases)
        .where(
          and(
            eq(releases.appId, app.id),
            eq(releases.environment, environment),
            eq(releases.channel, targetChannel)
          )
        )
        .orderBy(desc(releases.version))
        .limit(1);

    let rows = await findRelease(channel);
    if (rows.length === 0 && channel !== "stable") rows = await findRelease("stable");

    if (rows.length > 0) {
      const release = rows[0];
      const bundle = JSON.parse(release.bundleJson) as RuntimeBundle;
      const normalizedAssets: Record<string, RuntimeAsset> = {};
      for (const [key, asset] of Object.entries(bundle.assets ?? {})) {
        const normalized = normalizeReleaseAsset(key, asset);
        if (!assetAllowed(normalized.requiredTags, audience, preview)) continue;
        normalizedAssets[key] = runtimeAsset(app, {
          ...normalized,
          key,
          protected: normalized.protected || security.payloadProtection,
        });
      }
      bundle.assets = normalizedAssets;
      bundle.channel = release.channel;
      bundle.audience = audiencePayload(audience);
      bundle.status = status;
      bundle.assetEndpoints = endpointsPayload(endpoints);
      bundle.version = release.version;
      bundle.publishedAt = release.createdAt.toISOString();
      bundle.live = true;
      bundle.security = publicSecurity(security);
      bundle.update = appUpdateState(security, options.appVersion);
      bundle.announcements = visibleAnnouncements(announcementRows, audience);
      bundle.variants = [];
      const matching = variantRows
        .filter(
          variant =>
            (!variant.groupSlug || variant.groupSlug === audience?.group?.slug) &&
            globMatches(variant.devicePattern ?? "", options.deviceModel)
        )
        .sort((a, b) => b.priority - a.priority || a.id - b.id);
      for (const variant of matching) {
        const patch = asObject(variant.payloadJson);
        if (patch) deepMerge(bundle.config, patch);
        bundle.variants.push(variant.name);
      }
      bundle.flags = asObject(bundle.config.flags) ?? {};
      const etag = computeEtag({
        release: release.id,
        channel: release.channel,
        audience: bundle.audience,
        status: bundle.status,
        endpoints: bundle.assetEndpoints,
        assets: bundle.assets,
        security: bundle.security,
        update: bundle.update,
        announcements: bundle.announcements,
        variants: bundle.variants,
      });
      bundle.meta = {
        ...bundle.meta,
        generatedAt: new Date().toISOString(),
        etag,
        servedFrom: "release",
      };
      return {
        bundle,
        etag,
        source: "release",
        releaseVersion: release.version,
        publishedAt: release.createdAt.toISOString(),
      };
    }
  }

  const bundle = await compileRuntimeBundle(app, environment, preview, audience, {
    status,
    endpoints,
    deviceModel: options.deviceModel,
    appVersion: options.appVersion,
  });
  return {
    bundle,
    etag: bundle.meta.etag,
    source: "live",
    releaseVersion: null,
    publishedAt: null,
  };
}

/** Config values only, for the lightweight config endpoint. */
export async function getPublishedConfig(app: App, environment: Environment, key: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const rows = await db
    .select()
    .from(configs)
    .where(
      and(
        eq(configs.appId, app.id),
        eq(configs.environment, environment),
        eq(configs.key, key),
        isNotNull(configs.valueJson)
      )
    )
    .limit(1);

  return rows[0] ?? null;
}
