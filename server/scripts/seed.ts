import "dotenv/config";
import crypto from "node:crypto";
import { and, eq, isNull } from "drizzle-orm";
import {
  activity,
  announcements,
  appConstants,
  appSecurity,
  appShield,
  appShadow,
  apps,
  assets,
  audienceGroups,
  audienceMembers,
  collections,
  configVariants,
  configVersions,
  configs,
  hotfixBundles,
  items,
  libraries,
  libraryVersions,
  organicVariables,
  releases,
  runtimeModules,
  runtimePrograms,
  runtimeMaps,
  workspace,
  type App,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { publishRelease } from "../lib/releases";
import { buildAssetPath } from "../lib/assets";
import {
  hotfixPayloadDigest,
  normalizeHotfixPayload,
  normalizeRuntimeLayout,
  runtimeMapDigest,
} from "../lib/hotfix";
import { storageGetSignedUrl, storagePut } from "../storage";

type Db = NonNullable<Awaited<ReturnType<typeof getDb>>>;

const IMAGE_BASE = "async-images/sOIqEbLgRa5u1XnfPITl63";

async function ensureWorkspace(db: Db) {
  const rows = await db.select().from(workspace).where(eq(workspace.id, 1)).limit(1);
  if (rows.length === 0) {
    await db.insert(workspace).values({ id: 1, name: "CyberPlague Studio" });
  }
}

async function ensureApp(
  db: Db,
  input: { slug: string; name: string; description: string; publicRead: boolean }
): Promise<App> {
  const existing = await db.select().from(apps).where(eq(apps.slug, input.slug)).limit(1);
  if (existing.length > 0) return existing[0];

  const result = await db.insert(apps).values(input);
  const created = await db
    .select()
    .from(apps)
    .where(eq(apps.id, Number(result[0].insertId)))
    .limit(1);

  await db.insert(activity).values({
    appId: created[0].id,
    actor: "seed",
    action: "app.create",
    entity: "app",
    entityId: input.slug,
    metaJson: { name: input.name },
  });

  return created[0];
}

async function putConfig(
  db: Db,
  appId: number,
  environment: "production" | "staging" | "development",
  key: string,
  value: unknown
) {
  const existing = await db
    .select({ id: configs.id })
    .from(configs)
    .where(and(eq(configs.appId, appId), eq(configs.environment, environment), eq(configs.key, key)))
    .limit(1);
  if (existing.length > 0) return;

  const result = await db.insert(configs).values({
    appId,
    environment,
    key,
    draftJson: value,
    valueJson: value,
    version: 1,
    updatedBy: "seed",
  });

  await db.insert(configVersions).values({
    configId: Number(result[0].insertId),
    version: 1,
    valueJson: value,
    note: "Versão inicial (seed)",
    createdBy: "seed",
  });
}

async function ensureCollection(
  db: Db,
  appId: number,
  input: { slug: string; name: string; description: string; schema: Record<string, unknown> }
) {
  const existing = await db
    .select({ id: collections.id })
    .from(collections)
    .where(and(eq(collections.appId, appId), eq(collections.slug, input.slug)))
    .limit(1);
  if (existing.length > 0) return existing[0].id;

  const result = await db.insert(collections).values({
    appId,
    slug: input.slug,
    name: input.name,
    description: input.description,
    schemaJson: input.schema,
  });
  return Number(result[0].insertId);
}

async function ensureItem(
  db: Db,
  collectionId: number,
  itemKey: string,
  data: Record<string, unknown>
) {
  const existing = await db
    .select({ id: items.id })
    .from(items)
    .where(and(eq(items.collectionId, collectionId), eq(items.itemKey, itemKey)))
    .limit(1);
  if (existing.length > 0) return;

  await db.insert(items).values({
    collectionId,
    itemKey,
    dataJson: data,
    status: "published",
  });
}

async function ensureAudienceGroup(
  db: Db,
  appId: number,
  input: {
    slug: string;
    name: string;
    description: string;
    channel: string;
    priority?: number;
    isDefault?: boolean;
    tags?: string[];
  }
) {
  const existing = await db
    .select({ id: audienceGroups.id, tagsJson: audienceGroups.tagsJson })
    .from(audienceGroups)
    .where(and(eq(audienceGroups.appId, appId), eq(audienceGroups.slug, input.slug)))
    .limit(1);
  if (existing.length > 0) {
    if (input.tags?.length && !(existing[0].tagsJson ?? []).length) {
      await db
        .update(audienceGroups)
        .set({ tagsJson: input.tags })
        .where(eq(audienceGroups.id, existing[0].id));
    }
    return existing[0].id;
  }

  const result = await db.insert(audienceGroups).values({
    appId,
    slug: input.slug,
    name: input.name,
    description: input.description,
    channel: input.channel,
    priority: input.priority ?? 0,
    isDefault: input.isDefault ?? false,
    tagsJson: input.tags ?? [],
  });
  return Number(result[0].insertId);
}

async function ensureAudienceMember(
  db: Db,
  groupId: number,
  memberKey: string,
  label: string,
  metadata?: Record<string, unknown>
) {
  const existing = await db
    .select({ id: audienceMembers.id })
    .from(audienceMembers)
    .where(and(eq(audienceMembers.groupId, groupId), eq(audienceMembers.memberKey, memberKey)))
    .limit(1);
  if (existing.length > 0) return;

  await db.insert(audienceMembers).values({
    groupId,
    memberKey,
    label,
    metadataJson: metadata ?? null,
  });
}

async function ensureSecurity(
  db: Db,
  appId: number,
  input: {
    heartbeatEnabled: boolean;
    payloadProtection: boolean;
    forceUpdate?: boolean;
    minAppVersion?: string | null;
    forceUpdateMessage?: string;
  }
) {
  const existing = await db
    .select({ id: appSecurity.id })
    .from(appSecurity)
    .where(eq(appSecurity.appId, appId))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(appSecurity).values({
    appId,
    heartbeatEnabled: input.heartbeatEnabled,
    heartbeatIntervalSec: 600,
    heartbeatGraceSec: 120,
    payloadProtection: input.payloadProtection,
    forceUpdate: input.forceUpdate ?? false,
    minAppVersion: input.minAppVersion ?? null,
    forceUpdateMessage: input.forceUpdateMessage ?? "Atualize o aplicativo para continuar.",
    hwidEnforcement: true,
  });
}

async function ensureAnnouncement(
  db: Db,
  appId: number,
  input: {
    title: string;
    body: string;
    severity?: "info" | "warning" | "critical";
    audienceTags?: string[];
    dismissible?: boolean;
  }
) {
  const existing = await db
    .select({ id: announcements.id })
    .from(announcements)
    .where(and(eq(announcements.appId, appId), eq(announcements.title, input.title)))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(announcements).values({
    appId,
    title: input.title,
    body: input.body,
    severity: input.severity ?? "info",
    audienceTagsJson: input.audienceTags ?? [],
    active: true,
    dismissible: input.dismissible ?? true,
    createdBy: "seed",
  });
}

async function ensureVariant(
  db: Db,
  appId: number,
  input: {
    name: string;
    groupSlug?: string | null;
    devicePattern?: string | null;
    payload: Record<string, unknown>;
    priority?: number;
  }
) {
  const existing = await db
    .select({ id: configVariants.id })
    .from(configVariants)
    .where(and(eq(configVariants.appId, appId), eq(configVariants.name, input.name)))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(configVariants).values({
    appId,
    name: input.name,
    groupSlug: input.groupSlug ?? null,
    devicePattern: input.devicePattern ?? null,
    payloadJson: input.payload,
    priority: input.priority ?? 100,
    enabled: true,
  });
}

async function ensureConstant(
  db: Db,
  appId: number,
  input: {
    key: string;
    value: unknown;
    type: "string" | "number" | "boolean" | "json";
    description?: string;
  }
) {
  const existing = await db
    .select({ id: appConstants.id })
    .from(appConstants)
    .where(
      and(
        eq(appConstants.appId, appId),
        eq(appConstants.environment, "production"),
        eq(appConstants.key, input.key)
      )
    )
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(appConstants).values({
    appId,
    environment: "production",
    key: input.key,
    valueJson: input.value,
    valueType: input.type,
    description: input.description ?? null,
    version: 1,
    enabled: true,
    updatedBy: "seed",
  });
}

async function ensureOrganic(
  db: Db,
  appId: number,
  input: {
    key: string;
    name: string;
    description?: string;
    baseValue: number;
    minValue: number;
    maxValue: number;
    intensity: number;
    distribution: "uniform" | "normal";
    smoothing: number;
    precision: number;
    refreshSec: number;
  }
) {
  const existing = await db
    .select({ id: organicVariables.id })
    .from(organicVariables)
    .where(and(eq(organicVariables.appId, appId), eq(organicVariables.key, input.key)))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(organicVariables).values({
    appId,
    key: input.key,
    name: input.name,
    description: input.description ?? null,
    baseValue: input.baseValue,
    minValue: input.minValue,
    maxValue: input.maxValue,
    intensity: input.intensity,
    distribution: input.distribution,
    smoothing: input.smoothing,
    precision: input.precision,
    refreshSec: input.refreshSec,
    version: 1,
    enabled: true,
    createdBy: "seed",
  });
}

async function ensureShadowConfig(db: Db, appId: number) {
  const existing = await db
    .select({ id: appShadow.id })
    .from(appShadow)
    .where(eq(appShadow.appId, appId))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(appShadow).values({
    appId,
    enabled: true,
    autoSnapshot: true,
    captureOnOpen: true,
    intervalSec: 900,
    maxRegions: 32,
    maxBytes: 4_194_304,
    restoreMode: "manual",
    conflictPolicy: "prefer_baseline",
  });
}

async function ensureShieldConfig(db: Db, appId: number) {
  const existing = await db
    .select({ id: appShield.id })
    .from(appShield)
    .where(eq(appShield.appId, appId))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(appShield).values({
    appId,
    enabled: true,
    sessionTtlSec: 300,
    challengeEnabled: true,
    challengeIntervalSec: 120,
    challengeTtlSec: 20,
    maxChallengeFailures: 3,
    blockOnDebugger: true,
    blockOnHook: true,
    blockOnEmulator: false,
    riskThreshold: 60,
    responseEncryption: true,
    keepaliveSec: 45,
    assetGrantRequired: true,
    grantTtlSec: 120,
    vmEnabled: true,
    halEnabled: true,
    behaviorSync: true,
    offProcessEnabled: true,
  });
}

async function ensureRuntimeProgram(
  db: Db,
  appId: number,
  input: {
    key: string;
    name: string;
    description: string;
    bytecode: Record<string, unknown>;
  }
) {
  const existing = await db
    .select({ id: runtimePrograms.id })
    .from(runtimePrograms)
    .where(and(eq(runtimePrograms.appId, appId), eq(runtimePrograms.key, input.key)))
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(runtimePrograms).values({
    appId,
    key: input.key,
    name: input.name,
    description: input.description,
    bytecodeJson: input.bytecode,
    enabled: true,
    createdBy: "seed",
  });
}

async function ensureRuntimeModule(
  db: Db,
  appId: number,
  input: {
    key: string;
    name: string;
    description: string;
    source: string;
    loader: "js" | "wasm" | "native" | "data";
    mime: string;
    obfuscation: "standard" | "aggressive";
  }
) {
  const existing = await db
    .select({ id: runtimeModules.id })
    .from(runtimeModules)
    .where(and(eq(runtimeModules.appId, appId), eq(runtimeModules.key, input.key)))
    .limit(1);
  if (existing.length > 0) return;
  const source = Buffer.from(input.source, "utf8");
  await db.insert(runtimeModules).values({
    appId,
    key: input.key,
    name: input.name,
    description: input.description,
    sourceBase64: source.toString("base64"),
    size: source.length,
    sha256: crypto.createHash("sha256").update(source).digest("hex"),
    loader: input.loader,
    mime: input.mime,
    obfuscation: input.obfuscation,
    enabled: true,
    version: 1,
    createdBy: "seed",
  });
}

async function ensureHotfixBundle(
  db: Db,
  appId: number,
  input: {
    channel: string;
    platform: string;
    version: number;
    minAppVersion?: string | null;
    maxAppVersion?: string | null;
    payload: unknown;
    notes: string;
  }
) {
  const existing = await db
    .select({ id: hotfixBundles.id })
    .from(hotfixBundles)
    .where(
      and(
        eq(hotfixBundles.appId, appId),
        eq(hotfixBundles.channel, input.channel),
        eq(hotfixBundles.platform, input.platform),
        eq(hotfixBundles.version, input.version)
      )
    )
    .limit(1);
  if (existing.length > 0) return;
  const payload = normalizeHotfixPayload(input.payload);
  await db.insert(hotfixBundles).values({
    appId,
    channel: input.channel,
    platform: input.platform,
    version: input.version,
    minAppVersion: input.minAppVersion ?? null,
    maxAppVersion: input.maxAppVersion ?? null,
    status: "published",
    payloadJson: payload as unknown as Record<string, unknown>,
    sha256: hotfixPayloadDigest(payload.values),
    notes: input.notes,
    createdBy: "seed",
    publishedAt: new Date(),
  });
}

async function ensureRuntimeMap(
  db: Db,
  appId: number,
  input: { key: string; platform: string; appVersion: string; map: unknown }
) {
  const layout = normalizeRuntimeLayout(input.map);
  const existing = await db
    .select({ id: runtimeMaps.id })
    .from(runtimeMaps)
    .where(
      and(
        eq(runtimeMaps.appId, appId),
        eq(runtimeMaps.key, input.key),
        eq(runtimeMaps.platform, input.platform),
        eq(runtimeMaps.appVersion, input.appVersion)
      )
    )
    .limit(1);
  if (existing.length > 0) return;
  await db.insert(runtimeMaps).values({
    appId,
    key: layout.key,
    platform: layout.platform,
    appVersion: layout.appVersion,
    version: 1,
    mapJson: layout as unknown as Record<string, unknown>,
    sha256: runtimeMapDigest(layout),
    active: true,
    createdBy: "seed",
  });
}

async function ensureLibrary(
  db: Db,
  appId: number | null,
  input: {
    slug: string;
    name: string;
    description: string;
    version: string;
    entryUrl: string;
    manifest: Record<string, unknown>;
  }
) {
  const existing = await db
    .select({ id: libraries.id })
    .from(libraries)
    .where(
      appId
        ? and(eq(libraries.appId, appId), eq(libraries.slug, input.slug))
        : and(eq(libraries.slug, input.slug), isNull(libraries.appId))
    )
    .limit(1);

  if (existing.length > 0) return;

  const result = await db.insert(libraries).values({
    appId,
    slug: input.slug,
    name: input.name,
    description: input.description,
    version: input.version,
    entryUrl: input.entryUrl,
    manifestJson: input.manifest,
  });

  await db.insert(libraryVersions).values({
    libraryId: Number(result[0].insertId),
    version: input.version,
    entryUrl: input.entryUrl,
    manifestJson: input.manifest,
    note: "Versão inicial (seed)",
    createdBy: "seed",
  });
}

const IMAGES: Array<{
  key: string;
  name: string;
  source: string;
  fallback: string;
  metadata: Record<string, unknown>;
  requiredTags?: string[];
}> = [
  {
    key: "keyart",
    name: "aurora-keyart.webp",
    source: `${IMAGE_BASE}/image-1.webp`,
    fallback: `/manus-storage/${IMAGE_BASE}/image-1.webp`,
    metadata: { alt: "Vale bioluminescente visto de um penhasco", role: "keyart" },
  },
  {
    key: "char-sera",
    name: "sera.webp",
    source: `${IMAGE_BASE}/image-2.webp`,
    fallback: `/manus-storage/${IMAGE_BASE}/image-2.webp`,
    metadata: { alt: "Retrato de Sera, botânica exploradora", role: "character" },
    requiredTags: ["vip"],
  },
  {
    key: "char-kael",
    name: "kael.webp",
    source: `${IMAGE_BASE}/image-3.webp`,
    fallback: `/manus-storage/${IMAGE_BASE}/image-3.webp`,
    metadata: { alt: "Retrato de Kael, batedor sucateiro", role: "character" },
    requiredTags: ["beta"],
  },
  {
    key: "char-orin",
    name: "orin.webp",
    source: `${IMAGE_BASE}/image-4.webp`,
    fallback: `/manus-storage/${IMAGE_BASE}/image-4.webp`,
    metadata: { alt: "Retrato de Orin, oráculo-máquina", role: "character" },
  },
  {
    key: "world-veridian",
    name: "veridian.webp",
    source: `${IMAGE_BASE}/image-5.webp`,
    fallback: `/manus-storage/${IMAGE_BASE}/image-5.webp`,
    metadata: { alt: "Desfiladeiro Veridian", role: "world" },
  },
];

async function downloadManaged(path: string): Promise<Buffer | null> {
  try {
    const signed = await storageGetSignedUrl(path);
    const response = await fetch(signed);
    if (!response.ok) return null;
    const buffer = Buffer.from(await response.arrayBuffer());
    if (buffer.length < 10_000) return null;
    return buffer;
  } catch (error) {
    console.warn(`[seed] Could not download ${path}:`, (error as Error).message);
    return null;
  }
}

async function seedAssets(db: Db, app: App) {
  for (const image of IMAGES) {
    const existing = await db
      .select({ id: assets.id })
      .from(assets)
      .where(and(eq(assets.appId, app.id), eq(assets.key, image.key)))
      .limit(1);
    if (existing.length > 0) {
      if (image.requiredTags?.length) {
        await db
          .update(assets)
          .set({ requiredTagsJson: image.requiredTags })
          .where(eq(assets.id, existing[0].id));
      }
      continue;
    }

    const buffer = await downloadManaged(image.source);
    let url = image.fallback;
    let size = 0;
    let storageKey = image.source;

    if (buffer) {
      const uploaded = await storagePut(`apps/${app.slug}/assets/${image.key}.webp`, buffer, "image/webp");
      url = uploaded.url;
      storageKey = uploaded.key;
      size = buffer.length;
    } else {
      console.warn(`[seed] Using managed fallback URL for ${image.key}`);
    }

    await db.insert(assets).values({
      appId: app.id,
      key: image.key,
      name: image.name,
      kind: "image",
      mime: "image/webp",
      size,
      url,
      storageKey,
      folder: "/art",
      filename: image.name,
      path: buildAssetPath("/art", image.name),
      metadataJson: image.metadata,
      tagsJson: ["aurora", "art"],
      requiredTagsJson: image.requiredTags ?? [],
      version: 1,
    });

    await db.insert(activity).values({
      appId: app.id,
      actor: "seed",
      action: "asset.create",
      entity: "asset",
      entityId: image.key,
      metaJson: { mime: "image/webp", size },
    });
  }
}

async function seedAurora(db: Db) {
  const app = await ensureApp(db, {
    slug: "aurora",
    name: "Aurora",
    description:
      "Jogo de exploração atmosférica em um vale bioluminescente. Este app existe para demonstrar como o CyberPlague entrega config, conteúdo, assets e bibliotecas em um único bundle.",
    publicRead: true,
  });

  await putConfig(db, app.id, "production", "game", {
    title: "Aurora",
    tagline: "O último vale ainda respira.",
    version: "1.4.0",
    build: "2026.11.30",
    launch: {
      season: "Temporada 3 — Raízes Profundas",
      startsAt: "2026-12-04T18:00:00Z",
      platforms: ["web", "ios", "android"],
    },
    economy: { currency: "spores", starterGrant: 250, battlePass: true },
    social: { discord: "https://discord.gg/aurora", supportEmail: "suporte@aurora.game" },
    features: { coop: true, pvp: false, crossSave: true, photoMode: true },
  });

  await putConfig(db, app.id, "production", "theme", {
    palette: {
      background: "#08110F",
      surface: "#0F1B17",
      accent: "#C7F94E",
      warm: "#F2B45C",
      text: "#ECEAE4",
    },
    typography: { display: "Space Grotesk", body: "Inter" },
    cornerRadius: 14,
  });

  await putConfig(db, app.id, "production", "flags", {
    newSeason: true,
    pvp: false,
    doubleXp: false,
    maintenance: false,
    experimentalWeather: true,
  });

  await ensureConstant(db, app.id, {
    key: "gameplay.defaultSensitivity",
    value: 1.35,
    type: "number",
    description: "Sensibilidade padrão do controle no primeiro boot.",
  });
  await ensureConstant(db, app.id, {
    key: "cache.maxMb",
    value: 128,
    type: "number",
    description: "Limite de cache local antes da limpeza automática.",
  });
  await ensureConstant(db, app.id, {
    key: "ui.reduceMotion",
    value: false,
    type: "boolean",
    description: "Desativa animações não essenciais em aparelhos fracos.",
  });
  await ensureConstant(db, app.id, {
    key: "welcome.banner",
    value: "O vale mudou. Explore as Raízes Profundas.",
    type: "string",
    description: "Texto exibido no banner de boas-vindas.",
  });
  await ensureConstant(db, app.id, {
    key: "economy.dailyBonus",
    value: { spores: 50, streak: true },
    type: "json",
    description: "Bônus diário de esporos.",
  });

  await ensureOrganic(db, app.id, {
    key: "aim.sensitivity",
    name: "Sensibilidade de mira",
    description: "Variação suave em torno da sensibilidade padrão.",
    baseValue: 1.35,
    minValue: 1.15,
    maxValue: 1.55,
    intensity: 35,
    distribution: "normal",
    smoothing: 65,
    precision: 2,
    refreshSec: 600,
  });
  await ensureOrganic(db, app.id, {
    key: "camera.shake",
    name: "Intensidade do tremor de câmera",
    description: "Ajuste orgânico para dar peso às ações sem exagerar.",
    baseValue: 1,
    minValue: 0.7,
    maxValue: 1.3,
    intensity: 50,
    distribution: "uniform",
    smoothing: 80,
    precision: 2,
    refreshSec: 900,
  });
  await ensureOrganic(db, app.id, {
    key: "ui.scrollSpeed",
    name: "Velocidade de rolagem",
    description: "Microvariação de resposta ao toque por aparelho.",
    baseValue: 1,
    minValue: 0.9,
    maxValue: 1.1,
    intensity: 100,
    distribution: "normal",
    smoothing: 40,
    precision: 3,
    refreshSec: 300,
  });

  await putConfig(db, app.id, "production", "localization", {
    "pt-BR": {
      play: "Jogar",
      continue: "Continuar",
      settings: "Ajustes",
      season: "Temporada",
      characters: "Personagens",
      worlds: "Mundos",
    },
    en: {
      play: "Play",
      continue: "Continue",
      settings: "Settings",
      season: "Season",
      characters: "Characters",
      worlds: "Worlds",
    },
  });

  await putConfig(db, app.id, "production", "store", {
    featured: [
      {
        sku: "starter-pack",
        name: "Kit do Explorador",
        price: 49.9,
        currency: "BRL",
        badge: "-30%",
        includes: ["traje-verde", "lanterna-de-esporos", "mapa-do-vale"],
      },
      {
        sku: "season-pass",
        name: "Passe Raízes Profundas",
        price: 79.9,
        currency: "BRL",
        badge: "nova temporada",
        includes: ["3-personagens", "20-niveis", "trilha-sonora"],
      },
    ],
  });

  const characters = await ensureCollection(db, app.id, {
    slug: "characters",
    name: "Personagens",
    description: "Roster jogável com atributos e arte oficial.",
    schema: {
      type: "object",
      required: ["name", "role", "rarity", "bio"],
      properties: {
        name: { type: "string" },
        role: { type: "string" },
        rarity: { type: "string", enum: ["comum", "raro", "épico", "lendário"] },
        bio: { type: "string" },
        element: { type: "string" },
        stats: {
          type: "object",
          properties: {
            exploration: { type: "number" },
            combat: { type: "number" },
            support: { type: "number" },
          },
        },
        art: { type: "string" },
        accent: { type: "string" },
      },
    },
  });

  await ensureItem(db, characters, "sera", {
    name: "Sera",
    role: "Botânica de campo",
    rarity: "épico",
    element: "flora",
    bio: "Catalogou 412 espécies no Vale. Carrega um jardim inteiro na mochila e insiste que as plantas sussurram.",
    stats: { exploration: 9, combat: 4, support: 8 },
    art: "char-sera",
    accent: "#C7F94E",
  });

  await ensureItem(db, characters, "kael", {
    name: "Kael",
    role: "Batedor sucateiro",
    rarity: "raro",
    element: "ferro",
    bio: "Conhece cada trilha e cada dívida do acampamento. Pilota melhor com os olhos fechados — o que preocupa a todos.",
    stats: { exploration: 8, combat: 7, support: 3 },
    art: "char-kael",
    accent: "#F2B45C",
  });

  await ensureItem(db, characters, "orin", {
    name: "Orin",
    role: "Oráculo-máquina",
    rarity: "lendário",
    element: "luz",
    bio: "Um fragmento da antiga rede de observação. Responde perguntas com outras perguntas e cobra em memórias.",
    stats: { exploration: 6, combat: 5, support: 10 },
    art: "char-orin",
    accent: "#8FD6E8",
  });

  const worlds = await ensureCollection(db, app.id, {
    slug: "worlds",
    name: "Mundos",
    description: "Regiões exploráveis, biomas e dificuldade.",
    schema: {
      type: "object",
      required: ["name", "biome", "difficulty", "description"],
      properties: {
        name: { type: "string" },
        biome: { type: "string" },
        difficulty: { type: "number", minimum: 1, maximum: 5 },
        description: { type: "string" },
        art: { type: "string" },
      },
    },
  });

  await ensureItem(db, worlds, "veridian-reach", {
    name: "Desfiladeiro Veridian",
    biome: "Floresta luminescente",
    difficulty: 2,
    description: "O coração do vale. Pontes de pedra, rios de luz e esporos que reagem à sua lanterna.",
    art: "world-veridian",
  });

  await ensureItem(db, worlds, "ember-waste", {
    name: "Ermo de Brasa",
    biome: "Deserto vulcânico",
    difficulty: 4,
    description: "Onde a rede antiga queimou. Tempestades de cinza escondem ruínas e criaturas de vidro.",
  });

  await ensureItem(db, worlds, "glass-sea", {
    name: "Mar de Vidro",
    biome: "Oceano cristalizado",
    difficulty: 5,
    description: "Uma planície de placas translúcidas sobre água negra. Cada passo ecoa por quilômetros.",
  });

  const patchNotes = await ensureCollection(db, app.id, {
    slug: "patch-notes",
    name: "Notas de atualização",
    description: "Histórico de versões exibido no launcher.",
    schema: {
      type: "object",
      required: ["version", "date", "title", "highlights"],
      properties: {
        version: { type: "string" },
        date: { type: "string" },
        title: { type: "string" },
        highlights: { type: "array", items: { type: "string" } },
      },
    },
  });

  await ensureItem(db, patchNotes, "v1-4-0", {
    version: "1.4.0",
    date: "2026-11-28",
    title: "Raízes Profundas",
    highlights: [
      "Nova região: Desfiladeiro Veridian",
      "Sistema de clima experimental",
      "Orin entra no roster",
      "Correção de 34 bugs de colisão",
    ],
  });

  await ensureItem(db, patchNotes, "v1-3-2", {
    version: "1.3.2",
    date: "2026-11-12",
    title: "Claridade",
    highlights: ["Balanceamento de Kael", "Modo foto no desktop", "Melhorias de áudio ambiente"],
  });

  await ensureLibrary(db, null, {
    slug: "cyberplague-ui",
    name: "CyberPlague UI Kit",
    description: "Componentes de interface compartilhados entre todos os apps.",
    version: "1.3.0",
    entryUrl: "https://cdn.cyberplague.dev/libs/cyberplague-ui/1.3.0/index.js",
    manifest: {
      exports: ["Button", "Modal", "Toast", "Tabs"],
      peerDependencies: { react: ">=19" },
      styles: "https://cdn.cyberplague.dev/libs/cyberplague-ui/1.3.0/styles.css",
    },
  });

  await ensureLibrary(db, null, {
    slug: "audio-core",
    name: "Audio Core",
    description: "Mixer, ducking e crossfade para jogos e apps.",
    version: "0.9.2",
    entryUrl: "https://cdn.cyberplague.dev/libs/audio-core/0.9.2/index.js",
    manifest: {
      exports: ["createMixer", "playCue", "setBusVolume"],
      formats: ["webm", "mp3"],
    },
  });

  await ensureLibrary(db, app.id, {
    slug: "aurora-combat",
    name: "Aurora Combat",
    description: "Regras de combate por turnos específicas de Aurora.",
    version: "2.1.0",
    entryUrl: "https://cdn.aurora.game/libs/combat/2.1.0/index.js",
    manifest: {
      exports: ["resolveTurn", "createEncounter"],
      configKeys: ["game.economy", "flags.pvp"],
    },
  });

  await ensureShadowConfig(db, app.id);
  await ensureShieldConfig(db, app.id);
  await ensureRuntimeProgram(db, app.id, {
    key: "asset.integrity",
    name: "Integridade de asset",
    description: "Rejeita grants quando o hash canônico do asset está ausente.",
    bytecode: {
      version: 1,
      instructions: [
        ["load", "asset.sha256"],
        ["push", ""],
        ["neq"],
        ["return"],
      ],
    },
  });
  await ensureRuntimeModule(db, app.id, {
    key: "demo.greeting",
    name: "Demo greeting",
    description: "Módulo JavaScript mínimo para validar o envelope polimórfico no SDK.",
    source:
      "export function greeting(name){ return 'Olá, ' + (name || 'explorador') + '. O CyberPlague entregou este módulo em um envelope único.'; }\n",
    loader: "js",
    mime: "text/javascript",
    obfuscation: "aggressive",
  });
  await ensureRuntimeMap(db, app.id, {
    key: "aurora.params",
    platform: "android",
    appVersion: "all",
    map: {
      version: 1,
      key: "aurora.params",
      platform: "android",
      appVersion: "all",
      totalSize: 13,
      fields: [
        { name: "aimSmoothing", type: "f32", offset: 0, min: 0, max: 1 },
        { name: "cacheLimitMb", type: "i32", offset: 4, min: 16, max: 512 },
        { name: "renderScale", type: "f32", offset: 8, min: 0.5, max: 2 },
        { name: "enabled", type: "bool", offset: 12 },
      ],
    },
  });
  await ensureHotfixBundle(db, app.id, {
    channel: "stable",
    platform: "android",
    version: 1,
    minAppVersion: "1.5.0",
    payload: {
      version: 1,
      values: {
        aimSmoothing: 0.42,
        cacheLimitMb: 64,
        renderScale: 1,
        enabled: true,
      },
      meta: { note: "Bundle inicial de performance do runtime Aurora" },
    },
    notes: "Ajuste de suavização e cache sem novo APK.",
  });

  await seedAssets(db, app);
  await seedAuroraAudiences(db, app.id);
  await ensureRelease(db, app);
  await ensureChannelRelease(db, app, "beta", "Beta fechado — Raízes Profundas (grupo Teste)");
}

async function seedAuroraAudiences(db: Db, appId: number) {
  const free = await ensureAudienceGroup(db, appId, {
    slug: "free",
    name: "Free",
    description: "Público geral. Recebe sempre a versão estável mais recente.",
    channel: "stable",
    priority: 0,
    isDefault: true,
  });
  const vip = await ensureAudienceGroup(db, appId, {
    slug: "vip",
    name: "VIP",
    description: "Jogadores parceiros e embaixadores. Recebem a versão VIP antes do público.",
    channel: "vip",
    priority: 50,
    tags: ["vip"],
  });
  const teste = await ensureAudienceGroup(db, appId, {
    slug: "teste",
    name: "Teste",
    description: "QA e criadores de conteúdo. Canal beta, com mudanças ainda em validação.",
    channel: "beta",
    priority: 100,
    tags: ["beta", "tester"],
  });
  await ensureAudienceMember(db, teste, "player-teste-01", "QA Mobile", { platform: "android" });
  await ensureAudienceMember(db, teste, "player-teste-02", "QA Web", { platform: "web" });
  await ensureAudienceMember(db, vip, "player-vip-01", "Embaixador Aurora", { tier: "gold" });
  await ensureAudienceMember(db, free, "player-free-01", "Jogador Free", { tier: "free" });

  await ensureSecurity(db, appId, {
    heartbeatEnabled: true,
    payloadProtection: true,
    forceUpdate: false,
    minAppVersion: "1.0.0",
    forceUpdateMessage: "Atualize o Aurora para a versão mais recente e continue a exploração.",
  });
  await ensureAnnouncement(db, appId, {
    title: "Temporada 3 — Raízes Profundas",
    body: "O novo bioma já está disponível para todos os jogadores. Boa exploração!",
    severity: "info",
    audienceTags: [],
  });
  await ensureAnnouncement(db, appId, {
    title: "Beta fechado para testadores",
    body: "Testadores Beta: o canal beta recebeu uma build com o novo sistema de clima. Reportem crashes na aba Telemetria.",
    severity: "warning",
    audienceTags: ["beta"],
    dismissible: false,
  });
  await ensureVariant(db, appId, {
    name: "Performance — aparelhos de entrada",
    groupSlug: "free",
    devicePattern: "SM-A*",
    payload: {
      quality: { preset: "low", shadows: false, particles: 0.5 },
      flags: { experimentalWeather: false },
    },
    priority: 200,
  });
}

async function seedPulse(db: Db) {
  const app = await ensureApp(db, {
    slug: "pulse",
    name: "Pulse",
    description:
      "Um app de assinaturas usada para provar que o CyberPlague não é só para jogos: mesmo runtime, mesmas coleções, outro produto.",
    publicRead: true,
  });

  await putConfig(db, app.id, "production", "app", {
    name: "Pulse",
    domain: "pulse.app",
    supportEmail: "oi@pulse.app",
    onboarding: ["conectar-fonte", "escolher-metricas", "convidar-time"],
    limits: { seats: 5, dashboards: 12, retentionDays: 90 },
  });

  await putConfig(db, app.id, "production", "flags", {
    newOnboarding: true,
    betaBilling: false,
    aiSummary: true,
  });

  const plans = await ensureCollection(db, app.id, {
    slug: "plans",
    name: "Planos",
    description: "Catálogo de preços exibido na página de billing.",
    schema: {
      type: "object",
      required: ["name", "price", "interval", "features"],
      properties: {
        name: { type: "string" },
        price: { type: "number" },
        interval: { type: "string", enum: ["month", "year"] },
        features: { type: "array", items: { type: "string" } },
        highlighted: { type: "boolean" },
      },
    },
  });

  await ensureItem(db, plans, "starter", {
    name: "Starter",
    price: 0,
    interval: "month",
    features: ["1 dashboard", "3 usuários", "7 dias de retenção"],
    highlighted: false,
  });

  await ensureItem(db, plans, "growth", {
    name: "Growth",
    price: 149,
    interval: "month",
    features: ["Dashboards ilimitados", "10 usuários", "90 dias de retenção", "Alertas"],
    highlighted: true,
  });

  await ensureItem(db, plans, "scale", {
    name: "Scale",
    price: 499,
    interval: "month",
    features: ["SSO", "50 usuários", "Retenção customizada", "Suporte dedicado"],
    highlighted: false,
  });

  await ensureLibrary(db, null, {
    slug: "pulse-charts",
    name: "Pulse Charts",
    description: "Camada de gráficos usada pelo produto.",
    version: "4.2.1",
    entryUrl: "https://cdn.pulse.app/libs/charts/4.2.1/index.js",
    manifest: { exports: ["LineChart", "BarChart", "Sparkline"], peerDependencies: { react: ">=19" } },
  });

  await ensureRelease(db, app);
  await seedPulseAudiences(db, app.id);
}

async function seedPulseAudiences(db: Db, appId: number) {
  const free = await ensureAudienceGroup(db, appId, {
    slug: "free",
    name: "Free",
    description: "Contas do plano gratuito. Sempre no canal estável.",
    channel: "stable",
    priority: 0,
    isDefault: true,
  });
  const vip = await ensureAudienceGroup(db, appId, {
    slug: "vip",
    name: "VIP",
    description: "Clientes Growth e Scale com acesso antecipado a mudanças.",
    channel: "vip",
    priority: 50,
    tags: ["vip"],
  });
  await ensureAudienceMember(db, vip, "conta-growth-01", "Cliente Growth", { plan: "growth" });
  await ensureAudienceMember(db, free, "conta-free-01", "Cliente Free", { plan: "starter" });
}

async function ensureRelease(db: Db, app: App) {
  const existing = await db
    .select({ id: releases.id })
    .from(releases)
    .where(and(eq(releases.appId, app.id), eq(releases.environment, "production")))
    .limit(1);

  if (existing.length > 0) return;
  await publishRelease(app, "production", "Release inicial de demonstração", "seed");
}

async function ensureChannelRelease(db: Db, app: App, channel: string, note: string) {
  const existing = await db
    .select({ id: releases.id })
    .from(releases)
    .where(
      and(
        eq(releases.appId, app.id),
        eq(releases.environment, "production"),
        eq(releases.channel, channel)
      )
    )
    .limit(1);
  if (existing.length > 0) return;
  await publishRelease(app, "production", note, "seed", channel);
}

async function main() {
  const db = await getDb();
  if (!db) throw new Error("DATABASE_URL is required");

  console.log("[seed] Starting…");
  await ensureWorkspace(db);
  await seedAurora(db);
  await seedPulse(db);
  console.log("[seed] Done.");
  process.exit(0);
}

main().catch(error => {
  console.error("[seed] Failed:", error);
  process.exit(1);
});
