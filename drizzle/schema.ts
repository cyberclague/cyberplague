import {
  boolean,
  double,
  index,
  int,
  json,
  longtext,
  mysqlEnum,
  mysqlTable,
  text,
  timestamp,
  uniqueIndex,
  varchar,
} from "drizzle-orm/mysql-core";

/** Metadata for one client-captured memory/state region. */
export type ShadowRegionManifest = {
  name: string;
  size: number;
  sha256: string;
};

/** Signals reported by the native integrity bridge. Raw identifiers are never stored. */
export type ShieldSignals = {
  debugger?: boolean;
  hooked?: boolean;
  emulator?: boolean;
  rooted?: boolean;
  tampered?: boolean;
  analysis?: boolean;
  signature?: string;
  appVersion?: string;
  uptimeSec?: number;
  source?: string;
};

/**
 * Core user table backing the Manus OAuth flow.
 * `admin` members can manage the control plane; `user` members have read-only access.
 */
export const users = mysqlTable("users", {
  id: int("id").autoincrement().primaryKey(),
  openId: varchar("openId", { length: 64 }).notNull().unique(),
  name: text("name"),
  email: varchar("email", { length: 320 }),
  loginMethod: varchar("loginMethod", { length: 64 }),
  role: mysqlEnum("role", ["user", "admin"]).default("user").notNull(),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  lastSignedIn: timestamp("lastSignedIn").defaultNow().notNull(),
});

export type User = typeof users.$inferSelect;
export type InsertUser = typeof users.$inferInsert;

/** A managed application. Every other record hangs off an app (except global libraries). */
export const apps = mysqlTable(
  "apps",
  {
    id: int("id").autoincrement().primaryKey(),
    slug: varchar("slug", { length: 64 }).notNull(),
    name: varchar("name", { length: 120 }).notNull(),
    description: text("description"),
    status: mysqlEnum("status", ["active", "archived"])
      .default("active")
      .notNull(),
    publicRead: boolean("publicRead").default(false).notNull(),
    allowedOrigins: json("allowedOrigins").$type<string[]>(),
    systemStatus: mysqlEnum("systemStatus", [
      "operational",
      "maintenance",
      "degraded",
    ])
      .default("operational")
      .notNull(),
    statusMessage: varchar("statusMessage", { length: 255 }),
    statusUpdatedAt: timestamp("statusUpdatedAt"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [uniqueIndex("apps_slug_unique").on(table.slug)],
);

/**
 * An audience group for staged rollouts. Each group points at a release channel;
 * the runtime resolves the newest release in that channel (falling back to stable).
 */
export const audienceGroups = mysqlTable(
  "audienceGroups",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    slug: varchar("slug", { length: 64 }).notNull(),
    name: varchar("name", { length: 120 }).notNull(),
    description: text("description"),
    channel: varchar("channel", { length: 32 }).default("stable").notNull(),
    priority: int("priority").default(0).notNull(),
    isDefault: boolean("isDefault").default(false).notNull(),
    /** Entitlements granted to members of this group (e.g. vip, beta). */
    tagsJson: json("tagsJson").$type<string[]>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("audience_groups_app_slug_unique").on(table.appId, table.slug),
    index("audience_groups_app_idx").on(table.appId),
  ],
);

/** External user/player identifiers assigned to an audience group. */
export const audienceMembers = mysqlTable(
  "audienceMembers",
  {
    id: int("id").autoincrement().primaryKey(),
    groupId: int("groupId").notNull(),
    memberKey: varchar("memberKey", { length: 120 }).notNull(),
    label: varchar("label", { length: 120 }),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("audience_members_group_member_unique").on(
      table.groupId,
      table.memberKey,
    ),
    index("audience_members_member_idx").on(table.memberKey),
    index("audience_members_group_idx").on(table.groupId),
  ],
);

/** A configuration document. Drafts are edited in place; published values are versioned. */
export const configs = mysqlTable(
  "configs",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    environment: mysqlEnum("environment", [
      "development",
      "staging",
      "production",
    ])
      .default("production")
      .notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    draftJson: json("draftJson").$type<unknown>(),
    valueJson: json("valueJson").$type<unknown>(),
    version: int("version").default(0).notNull(),
    updatedBy: varchar("updatedBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("configs_app_env_key_unique").on(
      table.appId,
      table.environment,
      table.key,
    ),
    index("configs_app_idx").on(table.appId),
  ],
);

/** Immutable published versions of a config document. */
export const configVersions = mysqlTable(
  "configVersions",
  {
    id: int("id").autoincrement().primaryKey(),
    configId: int("configId").notNull(),
    version: int("version").notNull(),
    valueJson: json("valueJson").$type<unknown>(),
    note: varchar("note", { length: 255 }),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("config_versions_config_version_unique").on(
      table.configId,
      table.version,
    ),
    index("config_versions_config_idx").on(table.configId),
  ],
);

/** A content collection whose shape is described by JSON Schema. */
export const collections = mysqlTable(
  "collections",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    slug: varchar("slug", { length: 64 }).notNull(),
    name: varchar("name", { length: 120 }).notNull(),
    description: text("description"),
    schemaJson: json("schemaJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("collections_app_slug_unique").on(table.appId, table.slug),
    index("collections_app_idx").on(table.appId),
  ],
);

/** A document inside a collection. `itemKey` is the stable public identifier. */
export const items = mysqlTable(
  "items",
  {
    id: int("id").autoincrement().primaryKey(),
    collectionId: int("collectionId").notNull(),
    itemKey: varchar("itemKey", { length: 120 }).notNull(),
    dataJson: json("dataJson").$type<Record<string, unknown>>(),
    status: mysqlEnum("status", ["draft", "published"])
      .default("draft")
      .notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("items_collection_key_unique").on(
      table.collectionId,
      table.itemKey,
    ),
    index("items_collection_idx").on(table.collectionId),
  ],
);

/** An uploaded binary plus its control-plane metadata. */
export const assets = mysqlTable(
  "assets",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 120 }).notNull(),
    name: varchar("name", { length: 255 }).notNull(),
    kind: varchar("kind", { length: 32 }).default("file").notNull(),
    mime: varchar("mime", { length: 128 })
      .default("application/octet-stream")
      .notNull(),
    size: int("size").default(0).notNull(),
    url: varchar("url", { length: 512 }).notNull(),
    storageKey: varchar("storageKey", { length: 512 }).notNull(),
    folder: varchar("folder", { length: 120 }).default("/").notNull(),
    filename: varchar("filename", { length: 255 }),
    path: varchar("path", { length: 512 }),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    tagsJson: json("tagsJson").$type<string[]>(),
    /** Access tags: an asset is visible when the audience has any of them. */
    requiredTagsJson: json("requiredTagsJson").$type<string[]>(),
    protectedPayload: boolean("protectedPayload").default(false).notNull(),
    sha256: varchar("sha256", { length: 64 }),
    version: int("version").default(1).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("assets_app_key_unique").on(table.appId, table.key),
    index("assets_app_idx").on(table.appId),
  ],
);

/** A versioned library. `appId` null means the library is shared across every app. */
export const libraries = mysqlTable(
  "libraries",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId"),
    slug: varchar("slug", { length: 64 }).notNull(),
    name: varchar("name", { length: 120 }).notNull(),
    description: text("description"),
    version: varchar("version", { length: 32 }).default("0.1.0").notNull(),
    entryUrl: varchar("entryUrl", { length: 512 }),
    manifestJson: json("manifestJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    index("libraries_app_idx").on(table.appId),
    index("libraries_slug_idx").on(table.slug),
  ],
);

/** Immutable history of library manifests. */
export const libraryVersions = mysqlTable(
  "libraryVersions",
  {
    id: int("id").autoincrement().primaryKey(),
    libraryId: int("libraryId").notNull(),
    version: varchar("version", { length: 32 }).notNull(),
    entryUrl: varchar("entryUrl", { length: 512 }),
    manifestJson: json("manifestJson").$type<Record<string, unknown>>(),
    note: varchar("note", { length: 255 }),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [index("library_versions_library_idx").on(table.libraryId)],
);

/** An immutable snapshot of everything an app needs to boot. */
export const releases = mysqlTable(
  "releases",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    environment: mysqlEnum("environment", [
      "development",
      "staging",
      "production",
    ])
      .default("production")
      .notNull(),
    channel: varchar("channel", { length: 32 }).default("stable").notNull(),
    version: int("version").notNull(),
    bundleJson: longtext("bundleJson").notNull(),
    note: varchar("note", { length: 255 }),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("releases_app_env_version_unique").on(
      table.appId,
      table.environment,
      table.version,
    ),
    index("releases_app_idx").on(table.appId),
    index("releases_app_env_channel_idx").on(
      table.appId,
      table.environment,
      table.channel,
    ),
  ],
);

/** Multiple asset origins for client-side failover. Null appId means workspace-wide. */
export const assetEndpoints = mysqlTable(
  "assetEndpoints",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId"),
    name: varchar("name", { length: 80 }).notNull(),
    baseUrl: varchar("baseUrl", { length: 512 }).notNull(),
    priority: int("priority").default(100).notNull(),
    enabled: boolean("enabled").default(true).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    index("asset_endpoints_app_idx").on(table.appId),
    index("asset_endpoints_enabled_idx").on(table.enabled),
  ],
);

/** Lightweight hardware telemetry sent by app clients. */
export const deviceLogs = mysqlTable(
  "deviceLogs",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    groupId: int("groupId"),
    memberKey: varchar("memberKey", { length: 120 }),
    deviceModel: varchar("deviceModel", { length: 120 }).notNull(),
    manufacturer: varchar("manufacturer", { length: 80 }),
    osName: varchar("osName", { length: 32 }).default("Android").notNull(),
    osVersion: varchar("osVersion", { length: 40 }).notNull(),
    appVersion: varchar("appVersion", { length: 40 }),
    sdkVersion: varchar("sdkVersion", { length: 40 }),
    platform: varchar("platform", { length: 32 }).default("android").notNull(),
    locale: varchar("locale", { length: 20 }),
    screen: varchar("screen", { length: 40 }),
    userAgent: varchar("userAgent", { length: 512 }),
    ipHash: varchar("ipHash", { length: 64 }),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("device_logs_app_created_idx").on(table.appId, table.createdAt),
    index("device_logs_model_idx").on(table.deviceModel),
    index("device_logs_os_idx").on(table.osVersion),
  ],
);

/** Per-app protection, heartbeat and force-update policy. */
export const appSecurity = mysqlTable(
  "appSecurity",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    heartbeatEnabled: boolean("heartbeatEnabled").default(false).notNull(),
    heartbeatIntervalSec: int("heartbeatIntervalSec").default(600).notNull(),
    heartbeatGraceSec: int("heartbeatGraceSec").default(120).notNull(),
    payloadProtection: boolean("payloadProtection").default(false).notNull(),
    /** HMAC secret used to sign heartbeat/session tokens. Never exposed in runtime. */
    payloadKey: varchar("payloadKey", { length: 128 }),
    /** Salt for deriving the at-rest vault key. The master secret stays in the environment. */
    vaultSalt: varchar("vaultSalt", { length: 64 }),
    forceUpdate: boolean("forceUpdate").default(false).notNull(),
    minAppVersion: varchar("minAppVersion", { length: 40 }),
    forceUpdateMessage: varchar("forceUpdateMessage", { length: 255 })
      .default("Atualize o aplicativo para continuar.")
      .notNull(),
    /** Optional update splash. A non-empty latestAppVersion enables the flow. */
    latestAppVersion: varchar("latestAppVersion", { length: 40 }),
    updateUrl: varchar("updateUrl", { length: 1024 }),
    updateTitle: varchar("updateTitle", { length: 160 })
      .default("Atualização disponível")
      .notNull(),
    updateMessage: varchar("updateMessage", { length: 255 })
      .default("Uma nova versão está disponível. Atualize para continuar.")
      .notNull(),
    updateButtonLabel: varchar("updateButtonLabel", { length: 64 })
      .default("Atualizar agora")
      .notNull(),
    updateSplashImageUrl: varchar("updateSplashImageUrl", { length: 1024 }),
    updatePublishedAt: timestamp("updatePublishedAt"),
    /** When enabled, heartbeat and license validation require a valid key. */
    licenseRequired: boolean("licenseRequired").default(false).notNull(),
    hwidEnforcement: boolean("hwidEnforcement").default(true).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [uniqueIndex("app_security_app_unique").on(table.appId)],
);

/**
 * Final anti-tampering policy. Destructive actions are opt-in, signed by the
 * server and restricted to the app's own sandbox. Memory-only delivery is a
 * policy hint: native libraries still require a loader-supported path.
 */
export const appProtection = mysqlTable(
  "appProtection",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    selfDestructEnabled: boolean("selfDestructEnabled")
      .default(false)
      .notNull(),
    selfDestructMode: mysqlEnum("selfDestructMode", ["quarantine", "purge"])
      .default("quarantine")
      .notNull(),
    selfDestructOnLicense: boolean("selfDestructOnLicense")
      .default(false)
      .notNull(),
    selfDestructGraceSec: int("selfDestructGraceSec").default(300).notNull(),
    expectedBinarySha256: varchar("expectedBinarySha256", { length: 64 }),
    expectedSignatureSha256: varchar("expectedSignatureSha256", { length: 64 }),
    memoryOnlyAssets: boolean("memoryOnlyAssets").default(true).notNull(),
    memoryOnlyMaxBytes: int("memoryOnlyMaxBytes")
      .default(64 * 1024 * 1024)
      .notNull(),
    endpointDiscovery: boolean("endpointDiscovery").default(true).notNull(),
    endpointTtlSec: int("endpointTtlSec").default(300).notNull(),
    endpointKeyEpoch: int("endpointKeyEpoch").default(1).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [uniqueIndex("app_protection_app_unique").on(table.appId)],
);

/**
 * Declarative compatibility patch for an app's own SDK/runtime. A patch never
 * carries native code: operations are allowlisted data that the SDK applies to
 * its own request/response layer. The server signs the envelope; the runtime
 * verifies it before changing behavior.
 */
export const contractPatches = mysqlTable(
  "contractPatches",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    name: varchar("name", { length: 80 }).notNull(),
    version: int("version").default(1).notNull(),
    sourceContract: int("sourceContract").default(1).notNull(),
    targetContract: int("targetContract").default(3).notNull(),
    platform: varchar("platform", { length: 20 }).default("any").notNull(),
    channel: varchar("channel", { length: 40 }).default("stable").notNull(),
    minAppVersion: varchar("minAppVersion", { length: 40 }),
    maxAppVersion: varchar("maxAppVersion", { length: 40 }),
    priority: int("priority").default(0).notNull(),
    status: mysqlEnum("status", ["draft", "published", "archived"])
      .default("draft")
      .notNull(),
    operationsJson: json("operationsJson")
      .$type<Record<string, unknown>[]>()
      .notNull(),
    sha256: varchar("sha256", { length: 64 }).notNull(),
    notes: varchar("notes", { length: 255 }),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
    publishedAt: timestamp("publishedAt"),
  },
  (table) => [
    uniqueIndex("contract_patches_app_name_version_unique").on(
      table.appId,
      table.name,
      table.version,
    ),
    index("contract_patches_lookup_idx").on(
      table.appId,
      table.status,
      table.platform,
      table.channel,
    ),
    index("contract_patches_updated_idx").on(table.appId, table.updatedAt),
  ],
);

/** Runtime acknowledgements for a delivered compatibility patch. */
export const contractPatchEvents = mysqlTable(
  "contractPatchEvents",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    patchId: int("patchId").notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    hwidHash: varchar("hwidHash", { length: 64 }),
    platform: varchar("platform", { length: 20 }),
    appVersion: varchar("appVersion", { length: 40 }),
    sourceContract: int("sourceContract"),
    targetContract: int("targetContract"),
    status: mysqlEnum("status", ["applied", "failed", "rejected"]).notNull(),
    error: varchar("error", { length: 255 }),
    latencyMs: int("latencyMs"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("contract_patch_events_app_idx").on(table.appId, table.createdAt),
    index("contract_patch_events_patch_idx").on(table.patchId, table.createdAt),
  ],
);

/**
 * Live, signed branding payload. Unlike releases, identity is read at request
 * time so copy, splash art and support links change without a new APK.
 */
export const appIdentity = mysqlTable(
  "appIdentity",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    displayName: varchar("displayName", { length: 120 }).notNull(),
    tagline: varchar("tagline", { length: 180 }),
    description: text("description"),
    logoUrl: varchar("logoUrl", { length: 1024 }),
    splashImageUrl: varchar("splashImageUrl", { length: 1024 }),
    splashBackgroundColor: varchar("splashBackgroundColor", { length: 16 })
      .default("#0B0F14")
      .notNull(),
    splashTitle: varchar("splashTitle", { length: 120 }),
    splashSubtitle: varchar("splashSubtitle", { length: 255 }),
    supportUrl: varchar("supportUrl", { length: 1024 }),
    websiteUrl: varchar("websiteUrl", { length: 1024 }),
    termsUrl: varchar("termsUrl", { length: 1024 }),
    privacyUrl: varchar("privacyUrl", { length: 1024 }),
    version: int("version").default(1).notNull(),
    updatedBy: varchar("updatedBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [uniqueIndex("app_identity_app_unique").on(table.appId)],
);

export type AppIdentity = typeof appIdentity.$inferSelect;

/** A professional license key. Keys are hashed for lookup and encrypted for reveal. */
export const licenses = mysqlTable(
  "licenses",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    keyHash: varchar("keyHash", { length: 64 }).notNull(),
    keyCiphertext: text("keyCiphertext").notNull(),
    keyPreview: varchar("keyPreview", { length: 32 }).notNull(),
    label: varchar("label", { length: 160 }).notNull(),
    plan: varchar("plan", { length: 40 }).default("standard").notNull(),
    durationDays: int("durationDays"),
    maxDevices: int("maxDevices").default(1).notNull(),
    status: mysqlEnum("status", ["active", "blocked", "revoked"])
      .default("active")
      .notNull(),
    startsAt: timestamp("startsAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt"),
    lastUsedAt: timestamp("lastUsedAt"),
    createdBy: varchar("createdBy", { length: 120 }),
    notes: varchar("notes", { length: 255 }),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("licenses_key_hash_unique").on(table.keyHash),
    index("licenses_app_idx").on(table.appId),
    index("licenses_status_idx").on(table.status),
    index("licenses_expires_idx").on(table.expiresAt),
  ],
);

/** One activated device per license. Raw HWIDs never reach this table. */
export const licenseDevices = mysqlTable(
  "licenseDevices",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    licenseId: int("licenseId").notNull(),
    deviceHash: varchar("deviceHash", { length: 64 }).notNull(),
    deviceLabel: varchar("deviceLabel", { length: 160 }),
    model: varchar("model", { length: 120 }),
    manufacturer: varchar("manufacturer", { length: 120 }),
    osVersion: varchar("osVersion", { length: 80 }),
    appVersion: varchar("appVersion", { length: 40 }),
    status: mysqlEnum("status", ["active", "blocked", "revoked"])
      .default("active")
      .notNull(),
    firstSeenAt: timestamp("firstSeenAt").defaultNow().notNull(),
    lastSeenAt: timestamp("lastSeenAt").defaultNow().notNull(),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("license_devices_license_hash_unique").on(
      table.licenseId,
      table.deviceHash,
    ),
    index("license_devices_license_idx").on(table.licenseId),
    index("license_devices_app_idx").on(table.appId),
    index("license_devices_status_idx").on(table.status),
  ],
);

export type License = typeof licenses.$inferSelect;
export type LicenseDevice = typeof licenseDevices.$inferSelect;

/** Versioned BRL catalog used to create immutable payment orders. */
export const paymentPlans = mysqlTable(
  "paymentPlans",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    planId: varchar("planId", { length: 64 }).notNull(),
    durationDays: int("durationDays").notNull(),
    amountMinor: int("amountMinor").notNull(),
    currency: varchar("currency", { length: 3 }).default("BRL").notNull(),
    status: mysqlEnum("status", ["active", "archived"])
      .default("active")
      .notNull(),
    version: int("version").default(1).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("payment_plans_app_plan_version_unique").on(
      table.appId,
      table.planId,
      table.version,
    ),
    index("payment_plans_app_status_idx").on(table.appId, table.status),
  ],
);

/** Internal payment order; no card data is stored here. */
export const paymentOrders = mysqlTable(
  "paymentOrders",
  {
    id: int("id").autoincrement().primaryKey(),
    publicReference: varchar("publicReference", { length: 64 }).notNull(),
    appId: int("appId").notNull(),
    provider: mysqlEnum("provider", ["mercadopago", "stripe"]).notNull(),
    providerCheckoutId: varchar("providerCheckoutId", { length: 160 }),
    providerPaymentId: varchar("providerPaymentId", { length: 160 }),
    planId: varchar("planId", { length: 64 }).notNull(),
    durationDays: int("durationDays").notNull(),
    customerReferenceHash: varchar("customerReferenceHash", { length: 64 }),
    amountMinor: int("amountMinor").notNull(),
    currency: varchar("currency", { length: 3 }).default("BRL").notNull(),
    status: mysqlEnum("status", [
      "pending",
      "paid",
      "fulfilled",
      "failed",
      "cancelled",
      "refunded",
      "chargeback",
    ])
      .default("pending")
      .notNull(),
    licenseId: int("licenseId"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
    paidAt: timestamp("paidAt"),
    closedAt: timestamp("closedAt"),
  },
  (table) => [
    uniqueIndex("payment_orders_public_ref_unique").on(table.publicReference),
    uniqueIndex("payment_orders_provider_checkout_unique").on(
      table.provider,
      table.providerCheckoutId,
    ),
    index("payment_orders_app_status_idx").on(table.appId, table.status),
    index("payment_orders_provider_payment_idx").on(
      table.provider,
      table.providerPaymentId,
    ),
  ],
);

/** Normalized, replay-safe provider events. Raw webhook bodies are not persisted. */
export const paymentEvents = mysqlTable(
  "paymentEvents",
  {
    id: int("id").autoincrement().primaryKey(),
    provider: mysqlEnum("provider", ["mercadopago", "stripe"]).notNull(),
    providerEventId: varchar("providerEventId", { length: 160 }).notNull(),
    providerPaymentId: varchar("providerPaymentId", { length: 160 }),
    orderId: int("orderId"),
    eventType: varchar("eventType", { length: 80 }).notNull(),
    status: varchar("status", { length: 24 }).notNull(),
    payloadHash: varchar("payloadHash", { length: 64 }).notNull(),
    processingStatus: mysqlEnum("processingStatus", [
      "received",
      "processed",
      "ignored",
      "failed",
    ])
      .default("received")
      .notNull(),
    errorCode: varchar("errorCode", { length: 80 }),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    receivedAt: timestamp("receivedAt").defaultNow().notNull(),
    processedAt: timestamp("processedAt"),
  },
  (table) => [
    uniqueIndex("payment_events_provider_event_unique").on(
      table.provider,
      table.providerEventId,
    ),
    index("payment_events_order_idx").on(table.orderId),
    index("payment_events_status_idx").on(
      table.processingStatus,
      table.receivedAt,
    ),
  ],
);

export type PaymentPlan = typeof paymentPlans.$inferSelect;
export type PaymentOrder = typeof paymentOrders.$inferSelect;
export type PaymentEvent = typeof paymentEvents.$inferSelect;

/** Config overrides distributed to a group and/or device-model pattern. */
export const configVariants = mysqlTable(
  "configVariants",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    name: varchar("name", { length: 120 }).notNull(),
    groupSlug: varchar("groupSlug", { length: 64 }),
    devicePattern: varchar("devicePattern", { length: 120 }),
    payloadJson: json("payloadJson").$type<Record<string, unknown>>().notNull(),
    priority: int("priority").default(100).notNull(),
    enabled: boolean("enabled").default(true).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    index("config_variants_app_idx").on(table.appId),
    index("config_variants_group_idx").on(table.groupSlug),
  ],
);

/**
 * A live key/value constant. Constants are resolved at request time, not frozen
 * into releases, so changing one in the panel reaches the app on its next start.
 */
export const appConstants = mysqlTable(
  "appConstants",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    environment: mysqlEnum("environment", [
      "development",
      "staging",
      "production",
    ])
      .default("production")
      .notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    valueJson: json("valueJson").$type<unknown>().notNull(),
    valueType: varchar("valueType", { length: 16 }).default("json").notNull(),
    description: varchar("description", { length: 255 }),
    version: int("version").default(1).notNull(),
    enabled: boolean("enabled").default(true).notNull(),
    updatedBy: varchar("updatedBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("app_constants_app_env_key_unique").on(
      table.appId,
      table.environment,
      table.key,
    ),
    index("app_constants_app_env_idx").on(table.appId, table.environment),
  ],
);

/**
 * A server-side secret delivered as an AES-GCM envelope for one short-lived
 * session. `ciphertext` is encrypted at rest; plaintext is never stored.
 */
export const runtimeSecrets = mysqlTable(
  "runtimeSecrets",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    name: varchar("name", { length: 160 }).notNull(),
    description: varchar("description", { length: 255 }),
    ciphertext: longtext("ciphertext").notNull(),
    version: int("version").default(1).notNull(),
    enabled: boolean("enabled").default(true).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("runtime_secrets_app_key_unique").on(table.appId, table.key),
    index("runtime_secrets_app_idx").on(table.appId),
  ],
);

/**
 * A numeric variable whose value is sampled per user and time bucket. The
 * panel controls the base, range, intensity and smoothing; the API returns a
 * deterministic value for each HWID/member so the experience is stable.
 */
export const organicVariables = mysqlTable(
  "organicVariables",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    name: varchar("name", { length: 160 }).notNull(),
    description: varchar("description", { length: 255 }),
    baseValue: double("baseValue").notNull(),
    minValue: double("minValue").notNull(),
    maxValue: double("maxValue").notNull(),
    intensity: int("intensity").default(100).notNull(),
    distribution: mysqlEnum("distribution", ["uniform", "normal"])
      .default("uniform")
      .notNull(),
    smoothing: int("smoothing").default(0).notNull(),
    precision: int("precision").default(2).notNull(),
    refreshSec: int("refreshSec").default(300).notNull(),
    version: int("version").default(1).notNull(),
    enabled: boolean("enabled").default(true).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("organic_variables_app_key_unique").on(table.appId, table.key),
    index("organic_variables_app_idx").on(table.appId),
  ],
);

/**
 * Per-app policy for the Shadow State mirror. The API never reads process
 * memory directly: the client captures app-defined regions through a native
 * bridge and uploads opaque snapshots for validation/restore.
 */
export const appShadow = mysqlTable(
  "appShadow",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    enabled: boolean("enabled").default(false).notNull(),
    autoSnapshot: boolean("autoSnapshot").default(true).notNull(),
    captureOnOpen: boolean("captureOnOpen").default(true).notNull(),
    intervalSec: int("intervalSec").default(900).notNull(),
    maxRegions: int("maxRegions").default(32).notNull(),
    maxBytes: int("maxBytes").default(4_194_304).notNull(),
    restoreMode: mysqlEnum("restoreMode", ["manual", "auto", "safe"])
      .default("manual")
      .notNull(),
    conflictPolicy: mysqlEnum("conflictPolicy", [
      "prefer_baseline",
      "prefer_current",
      "manual",
    ])
      .default("prefer_baseline")
      .notNull(),
    baselineSnapshotId: int("baselineSnapshotId"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [uniqueIndex("app_shadow_app_unique").on(table.appId)],
);

/**
 * An encrypted, versioned mirror of client-defined memory regions. The
 * manifest exposes only names, sizes and SHA-256 hashes; the payload is
 * encrypted at rest with the app vault key.
 */
export const shadowSnapshots = mysqlTable(
  "shadowSnapshots",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    label: varchar("label", { length: 160 }).notNull(),
    revision: varchar("revision", { length: 32 }).notNull(),
    status: mysqlEnum("status", ["baseline", "candidate", "archived"])
      .default("candidate")
      .notNull(),
    manifestJson: json("manifestJson")
      .$type<ShadowRegionManifest[]>()
      .notNull(),
    ciphertext: longtext("ciphertext").notNull(),
    totalBytes: int("totalBytes").notNull(),
    regionCount: int("regionCount").notNull(),
    checksum: varchar("checksum", { length: 64 }).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt"),
  },
  (table) => [
    index("shadow_snapshots_app_subject_idx").on(table.appId, table.subject),
    index("shadow_snapshots_app_status_idx").on(table.appId, table.status),
  ],
);

/**
 * Per-app Shield policy. Sessions are short-lived, challenge-bound leases; the
 * policy controls how strict the server is before it issues asset grants.
 */
export const appShield = mysqlTable(
  "appShield",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    enabled: boolean("enabled").default(false).notNull(),
    sessionTtlSec: int("sessionTtlSec").default(300).notNull(),
    challengeEnabled: boolean("challengeEnabled").default(true).notNull(),
    challengeIntervalSec: int("challengeIntervalSec").default(120).notNull(),
    challengeTtlSec: int("challengeTtlSec").default(20).notNull(),
    maxChallengeFailures: int("maxChallengeFailures").default(3).notNull(),
    blockOnDebugger: boolean("blockOnDebugger").default(true).notNull(),
    blockOnHook: boolean("blockOnHook").default(true).notNull(),
    blockOnEmulator: boolean("blockOnEmulator").default(false).notNull(),
    riskThreshold: int("riskThreshold").default(60).notNull(),
    responseEncryption: boolean("responseEncryption").default(true).notNull(),
    keepaliveSec: int("keepaliveSec").default(45).notNull(),
    assetGrantRequired: boolean("assetGrantRequired").default(true).notNull(),
    grantTtlSec: int("grantTtlSec").default(120).notNull(),
    vmEnabled: boolean("vmEnabled").default(true).notNull(),
    halEnabled: boolean("halEnabled").default(true).notNull(),
    behaviorSync: boolean("behaviorSync").default(true).notNull(),
    offProcessEnabled: boolean("offProcessEnabled").default(true).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [uniqueIndex("app_shield_app_unique").on(table.appId)],
);

/** A server-issued, challenge-bound runtime lease. The raw HWID is never stored. */
export const shieldSessions = mysqlTable(
  "shieldSessions",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    sessionId: varchar("sessionId", { length: 64 }).notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    hwidHash: varchar("hwidHash", { length: 64 }).notNull(),
    keyEpoch: int("keyEpoch").notNull(),
    status: mysqlEnum("status", ["active", "blocked", "expired"])
      .default("active")
      .notNull(),
    risk: int("risk").default(0).notNull(),
    signalsJson: json("signalsJson").$type<Record<string, unknown>>(),
    lastSeenAt: timestamp("lastSeenAt").defaultNow().notNull(),
    lastChallengeAt: timestamp("lastChallengeAt"),
    challengeFailures: int("challengeFailures").default(0).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
  },
  (table) => [
    uniqueIndex("shield_sessions_session_unique").on(table.sessionId),
    index("shield_sessions_app_subject_idx").on(table.appId, table.subject),
    index("shield_sessions_app_status_idx").on(table.appId, table.status),
  ],
);

/** One nonce per challenge. Verification is single-use and time-bounded. */
export const shieldChallenges = mysqlTable(
  "shieldChallenges",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    sessionId: varchar("sessionId", { length: 64 }).notNull(),
    nonce: varchar("nonce", { length: 64 }).notNull(),
    context: varchar("context", { length: 255 }).notNull(),
    status: mysqlEnum("status", ["pending", "passed", "failed"])
      .default("pending")
      .notNull(),
    risk: int("risk").default(0).notNull(),
    signalsJson: json("signalsJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    verifiedAt: timestamp("verifiedAt"),
  },
  (table) => [
    uniqueIndex("shield_challenges_nonce_unique").on(table.nonce),
    index("shield_challenges_app_session_idx").on(table.appId, table.sessionId),
  ],
);

/**
 * One hardware-backed attestation attempt. The nonce is single-use and the
 * certificate chain is verified against Android's Key Attestation roots.
 * Raw HWID and certificate chains are never stored; only fingerprints and
 * sanitized signals are retained.
 */
export const hardwareAttestations = mysqlTable(
  "hardwareAttestations",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    subject: varchar("subject", { length: 120 }).notNull(),
    nonce: varchar("nonce", { length: 64 }).notNull(),
    status: mysqlEnum("status", ["pending", "passed", "failed", "expired"])
      .default("pending")
      .notNull(),
    trustLevel: mysqlEnum("trustLevel", [
      "strongbox",
      "tee",
      "software",
      "none",
    ])
      .default("none")
      .notNull(),
    verdict: mysqlEnum("verdict", [
      "trusted",
      "degraded",
      "untrusted",
      "unknown",
    ])
      .default("unknown")
      .notNull(),
    deviceHash: varchar("deviceHash", { length: 64 }),
    packageName: varchar("packageName", { length: 255 }),
    appVersion: varchar("appVersion", { length: 64 }),
    apkCertSha256: varchar("apkCertSha256", { length: 64 }),
    keyFingerprint: varchar("keyFingerprint", { length: 64 }),
    securityLevel: int("securityLevel"),
    deviceLocked: boolean("deviceLocked"),
    verifiedBootState: int("verifiedBootState"),
    reasonsJson: json("reasonsJson").$type<string[]>(),
    reportJson: json("reportJson").$type<Record<string, unknown>>(),
    expiresAt: timestamp("expiresAt").notNull(),
    verifiedAt: timestamp("verifiedAt"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("hardware_attestations_nonce_unique").on(table.nonce),
    index("hardware_attestations_app_created_idx").on(
      table.appId,
      table.createdAt,
    ),
    index("hardware_attestations_app_subject_idx").on(
      table.appId,
      table.subject,
    ),
  ],
);

/**
 * Server-side APK certificate pin. When a pin is active, hardware attestation
 * must present the same signing-certificate SHA-256; a client cannot promote a
 * different certificate by simply declaring it in the payload.
 */
export const appPackagePins = mysqlTable(
  "appPackagePins",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    platform: varchar("platform", { length: 32 }).default("android").notNull(),
    packageName: varchar("packageName", { length: 255 }).notNull(),
    apkCertSha256: varchar("apkCertSha256", { length: 64 }).notNull(),
    active: boolean("active").default(true).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("app_package_pins_unique").on(
      table.appId,
      table.platform,
      table.packageName,
    ),
    index("app_package_pins_app_active_idx").on(table.appId, table.active),
  ],
);

/**
 * Immutable-ish registry of APK builds authorized to receive trust leases.
 * The upload is parsed server-side; the client never supplies the certificate
 * or version metadata that the server trusts. A row is a build authorization,
 * not a runtime attestation: Key Attestation/Play Integrity still decides the
 * trust level of the device that is running the build.
 */
export const appBinaries = mysqlTable(
  "appBinaries",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    platform: varchar("platform", { length: 32 }).default("android").notNull(),
    packageName: varchar("packageName", { length: 255 }).notNull(),
    apkCertSha256: varchar("apkCertSha256", { length: 64 }).notNull(),
    apkSha256: varchar("apkSha256", { length: 64 }).notNull(),
    versionCode: int("versionCode"),
    versionName: varchar("versionName", { length: 64 }),
    sizeBytes: int("sizeBytes"),
    status: mysqlEnum("status", ["active", "revoked", "superseded"])
      .default("active")
      .notNull(),
    source: mysqlEnum("source", ["upload", "pin_migration", "manual"])
      .default("upload")
      .notNull(),
    registeredBy: varchar("registeredBy", { length: 120 }),
    notes: varchar("notes", { length: 512 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
    revokedAt: timestamp("revokedAt"),
    revokedReason: varchar("revokedReason", { length: 255 }),
  },
  (table) => [
    uniqueIndex("app_binaries_app_apk_unique").on(table.appId, table.apkSha256),
    index("app_binaries_app_package_status_idx").on(
      table.appId,
      table.platform,
      table.packageName,
      table.status,
    ),
    index("app_binaries_app_cert_idx").on(table.appId, table.apkCertSha256),
  ],
);

/**
 * A device-bound trust anchor. The private key lives in Android Keystore and
 * never reaches the server; only the public key and its fingerprint are stored.
 * The anchor is deliberately per install, not per app build, so a copied APK
 * cannot inherit another device's identity.
 */
export const trustAnchors = mysqlTable(
  "trustAnchors",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    anchorId: varchar("anchorId", { length: 64 }).notNull(),
    packageName: varchar("packageName", { length: 255 }).notNull(),
    apkCertSha256: varchar("apkCertSha256", { length: 64 }).notNull(),
    publicKey: varchar("publicKey", { length: 1024 }).notNull(),
    publicKeySha256: varchar("publicKeySha256", { length: 64 }).notNull(),
    /**
     * Opaque HMAC of the first accepted attestation for this anchor. It is
     * bound once and never rewritten; a rotated Keystore key creates a new
     * anchor with a new fingerprint. Null until the anchor is attested.
     */
    hardwareFingerprint: varchar("hardwareFingerprint", { length: 64 }),
    fingerprintVersion: int("fingerprintVersion").default(1).notNull(),
    fingerprintBoundAt: timestamp("fingerprintBoundAt"),
    /**
     * Silicon-anchored identity: HMAC of the attested public key and hardware
     * security level only. Excludes deviceHash, package, APK certificate,
     * boot state and every client-provided value. Null on anchors created
     * before this column existed; read paths derive it from publicKeySha256
     * and securityLevel when needed.
     */
    siliconFingerprint: varchar("siliconFingerprint", { length: 64 }),
    /**
     * Hardware class: security level + verified-boot key. Not unique per
     * device; used for risk grouping and unexpected-hardware detection.
     */
    siliconClassFingerprint: varchar("siliconClassFingerprint", { length: 64 }),
    siliconFingerprintVersion: int("siliconFingerprintVersion")
      .default(1)
      .notNull(),
    siliconFingerprintBoundAt: timestamp("siliconFingerprintBoundAt"),
    securityLevel: mysqlEnum("securityLevel", [
      "strongbox",
      "tee",
      "software",
      "unknown",
    ])
      .default("unknown")
      .notNull(),
    deviceHash: varchar("deviceHash", { length: 64 }).notNull(),
    status: mysqlEnum("status", ["active", "revoked", "expired"])
      .default("active")
      .notNull(),
    trustLevel: mysqlEnum("trustLevel", [
      "basic",
      "attested",
      "strongbox",
      "untrusted",
    ])
      .default("basic")
      .notNull(),
    lastSeenAt: timestamp("lastSeenAt").defaultNow().notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    revokedAt: timestamp("revokedAt"),
    revokedReason: varchar("revokedReason", { length: 255 }),
  },
  (table) => [
    uniqueIndex("trust_anchors_anchor_unique").on(table.anchorId),
    uniqueIndex("trust_anchors_app_key_unique").on(
      table.appId,
      table.publicKeySha256,
    ),
    index("trust_anchors_app_status_idx").on(table.appId, table.status),
    index("trust_anchors_app_device_idx").on(table.appId, table.deviceHash),
    index("trust_anchors_app_fingerprint_idx").on(
      table.appId,
      table.hardwareFingerprint,
    ),
    index("trust_anchors_app_silicon_idx").on(
      table.appId,
      table.siliconFingerprint,
    ),
    index("trust_anchors_app_silicon_class_idx").on(
      table.appId,
      table.siliconClassFingerprint,
    ),
  ],
);

/** One single-use ECDSA challenge per anchor. The client signs `context` verbatim. */
export const trustChallenges = mysqlTable(
  "trustChallenges",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    anchorId: varchar("anchorId", { length: 64 }).notNull(),
    challengeId: varchar("challengeId", { length: 64 }).notNull(),
    context: varchar("context", { length: 512 }).notNull(),
    status: mysqlEnum("status", ["pending", "passed", "failed", "expired"])
      .default("pending")
      .notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    verifiedAt: timestamp("verifiedAt"),
  },
  (table) => [
    uniqueIndex("trust_challenges_challenge_unique").on(table.challengeId),
    index("trust_challenges_app_anchor_idx").on(table.appId, table.anchorId),
  ],
);

/**
 * A short-lived server-signed lease. The signed envelope is stored for audit;
 * the server can revoke it immediately even though the client already has a
 * copy. Clients must treat a missing/expired/revoked lease as no entitlement.
 */
export const trustLeases = mysqlTable(
  "trustLeases",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    leaseId: varchar("leaseId", { length: 64 }).notNull(),
    anchorId: varchar("anchorId", { length: 64 }).notNull(),
    binaryId: int("binaryId"),
    packageName: varchar("packageName", { length: 255 }).notNull(),
    apkCertSha256: varchar("apkCertSha256", { length: 64 }).notNull(),
    deviceHash: varchar("deviceHash", { length: 64 }).notNull(),
    hardwareFingerprint: varchar("hardwareFingerprint", { length: 64 }),
    /** Silicon fingerprint of the anchor that requested this lease. */
    siliconFingerprint: varchar("siliconFingerprint", { length: 64 }),
    version: varchar("version", { length: 64 }),
    versionCode: int("versionCode"),
    trustLevel: mysqlEnum("trustLevel", [
      "basic",
      "attested",
      "strongbox",
      "untrusted",
    ])
      .default("basic")
      .notNull(),
    capabilitiesJson: json("capabilitiesJson").$type<string[]>(),
    status: mysqlEnum("status", ["active", "revoked", "expired", "rotated"])
      .default("active")
      .notNull(),
    envelopeJson: json("envelopeJson").$type<Record<string, unknown>>(),
    issuedAt: timestamp("issuedAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    revokedAt: timestamp("revokedAt"),
    revokedReason: varchar("revokedReason", { length: 255 }),
  },
  (table) => [
    uniqueIndex("trust_leases_lease_unique").on(table.leaseId),
    index("trust_leases_app_status_idx").on(table.appId, table.status),
    index("trust_leases_anchor_status_idx").on(table.anchorId, table.status),
    index("trust_leases_app_expires_idx").on(table.appId, table.expiresAt),
    index("trust_leases_binary_status_idx").on(table.binaryId, table.status),
  ],
);

/**
 * A one-time break-glass token for app recovery. The raw token is shown only
 * once at issuance; only its SHA-256 hash is stored. Using it revokes every
 * active trust anchor, trust lease and Shield session for the app, forcing a
 * fresh attestation before any runtime entitlement is granted again.
 */
export const appRecoveryTokens = mysqlTable(
  "appRecoveryTokens",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    tokenHash: varchar("tokenHash", { length: 64 }).notNull(),
    tokenPrefix: varchar("tokenPrefix", { length: 24 }).notNull(),
    label: varchar("label", { length: 160 }).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt"),
    usedAt: timestamp("usedAt"),
    usedFrom: varchar("usedFrom", { length: 64 }),
    revokedAt: timestamp("revokedAt"),
    revokedReason: varchar("revokedReason", { length: 255 }),
  },
  (table) => [
    uniqueIndex("app_recovery_tokens_hash_unique").on(table.tokenHash),
    index("app_recovery_tokens_app_idx").on(table.appId, table.createdAt),
    index("app_recovery_tokens_active_idx").on(
      table.appId,
      table.usedAt,
      table.revokedAt,
    ),
  ],
);

/**
 * Per-build kill switch. A row marks one exact app version as obsolete or
 * blocked; the SDK blocks the engine and renders a mandatory maintenance
 * splash with a link to the update channel.
 */
export const appVersionBlocks = mysqlTable(
  "appVersionBlocks",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    version: varchar("version", { length: 64 }).notNull(),
    platform: varchar("platform", { length: 32 }).default("android").notNull(),
    channel: varchar("channel", { length: 32 }).default("stable").notNull(),
    status: mysqlEnum("status", ["obsolete", "blocked"])
      .default("obsolete")
      .notNull(),
    active: boolean("active").default(true).notNull(),
    blockEngine: boolean("blockEngine").default(true).notNull(),
    title: varchar("title", { length: 160 })
      .default("Manutenção obrigatória")
      .notNull(),
    message: varchar("message", { length: 255 })
      .default("Esta versão foi desativada. Atualize para continuar.")
      .notNull(),
    buttonLabel: varchar("buttonLabel", { length: 64 })
      .default("Abrir canal de atualizações")
      .notNull(),
    updateUrl: varchar("updateUrl", { length: 1024 }),
    splashImageUrl: varchar("splashImageUrl", { length: 1024 }),
    reason: varchar("reason", { length: 255 }),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("app_version_blocks_unique").on(
      table.appId,
      table.version,
      table.platform,
      table.channel,
    ),
    index("app_version_blocks_app_active_idx").on(table.appId, table.active),
  ],
);

/** Server-side bytecode evaluated by the CyberPlague VM. Never returned to clients. */
export const runtimePrograms = mysqlTable(
  "runtimePrograms",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    name: varchar("name", { length: 160 }).notNull(),
    description: varchar("description", { length: 255 }),
    version: int("version").default(1).notNull(),
    bytecodeJson: json("bytecodeJson").$type<unknown>().notNull(),
    inputSchemaJson: json("inputSchemaJson").$type<Record<string, unknown>>(),
    enabled: boolean("enabled").default(true).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("runtime_programs_app_key_unique").on(table.appId, table.key),
    index("runtime_programs_app_idx").on(table.appId),
  ],
);

/** Aggregated behavior samples used to derive smoothing/polling profiles. */
export const behaviorSamples = mysqlTable(
  "behaviorSamples",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    deviceModel: varchar("deviceModel", { length: 120 }),
    inputRate: double("inputRate").notNull(),
    frameTimeMs: double("frameTimeMs").notNull(),
    jitterMs: double("jitterMs").notNull(),
    sampleJson: json("sampleJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("behavior_samples_app_subject_idx").on(table.appId, table.subject),
    index("behavior_samples_app_created_idx").on(table.appId, table.createdAt),
  ],
);

/** API-managed background work. Native CyberPlagueWorker can execute the same contract locally. */
export const runtimeJobs = mysqlTable(
  "runtimeJobs",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    jobId: varchar("jobId", { length: 64 }).notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    type: mysqlEnum("type", ["asset_verify", "vm"]).notNull(),
    status: mysqlEnum("status", [
      "queued",
      "running",
      "completed",
      "failed",
      "expired",
    ])
      .default("queued")
      .notNull(),
    inputHash: varchar("inputHash", { length: 64 }).notNull(),
    inputJson: json("inputJson").$type<Record<string, unknown>>(),
    resultJson: json("resultJson").$type<Record<string, unknown>>(),
    error: varchar("error", { length: 255 }),
    risk: int("risk").default(0).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    startedAt: timestamp("startedAt"),
    completedAt: timestamp("completedAt"),
    expiresAt: timestamp("expiresAt").notNull(),
  },
  (table) => [
    uniqueIndex("runtime_jobs_job_unique").on(table.jobId),
    index("runtime_jobs_app_subject_idx").on(table.appId, table.subject),
    index("runtime_jobs_app_status_idx").on(table.appId, table.status),
  ],
);

/** Versioned hotfix parameters for the app's own runtime. */
export const hotfixBundles = mysqlTable(
  "hotfixBundles",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    channel: varchar("channel", { length: 40 }).default("stable").notNull(),
    platform: varchar("platform", { length: 20 }).default("android").notNull(),
    version: int("version").default(1).notNull(),
    minAppVersion: varchar("minAppVersion", { length: 40 }),
    maxAppVersion: varchar("maxAppVersion", { length: 40 }),
    status: mysqlEnum("status", ["draft", "published", "archived"])
      .default("draft")
      .notNull(),
    payloadJson: json("payloadJson").$type<Record<string, unknown>>().notNull(),
    programKey: varchar("programKey", { length: 80 }),
    notes: varchar("notes", { length: 255 }),
    sha256: varchar("sha256", { length: 64 }).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
    publishedAt: timestamp("publishedAt"),
  },
  (table) => [
    uniqueIndex("hotfix_bundles_app_version_unique").on(
      table.appId,
      table.channel,
      table.platform,
      table.version,
    ),
    index("hotfix_bundles_app_status_idx").on(table.appId, table.status),
    index("hotfix_bundles_app_channel_idx").on(
      table.appId,
      table.channel,
      table.platform,
    ),
  ],
);

/** One ack per runtime applying a bundle; never stores the payload. */
export const hotfixEvents = mysqlTable(
  "hotfixEvents",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    bundleId: int("bundleId").notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    hwidHash: varchar("hwidHash", { length: 64 }),
    platform: varchar("platform", { length: 20 }),
    appVersion: varchar("appVersion", { length: 40 }),
    status: mysqlEnum("status", ["applied", "failed", "rejected"]).notNull(),
    error: varchar("error", { length: 255 }),
    latencyMs: int("latencyMs"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("hotfix_events_app_bundle_idx").on(table.appId, table.bundleId),
    index("hotfix_events_app_created_idx").on(table.appId, table.createdAt),
  ],
);

/** Symbolic layout of the app's own parameter struct; not a third-party memory map. */
export const runtimeMaps = mysqlTable(
  "runtimeMaps",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    platform: varchar("platform", { length: 20 }).default("android").notNull(),
    appVersion: varchar("appVersion", { length: 40 }).default("all").notNull(),
    version: int("version").default(1).notNull(),
    mapJson: json("mapJson").$type<Record<string, unknown>>().notNull(),
    sha256: varchar("sha256", { length: 64 }).notNull(),
    active: boolean("active").default(true).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("runtime_maps_app_key_unique").on(
      table.appId,
      table.key,
      table.platform,
      table.appVersion,
    ),
    index("runtime_maps_app_active_idx").on(table.appId, table.active),
  ],
);

/**
 * A binary module delivered through a per-request polymorphic envelope. The
 * source is never exposed in metadata responses; every payload request gets a
 * fresh session key, padding and (in aggressive mode) block permutation.
 */
export const runtimeModules = mysqlTable(
  "runtimeModules",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    name: varchar("name", { length: 160 }).notNull(),
    description: varchar("description", { length: 255 }),
    version: int("version").default(1).notNull(),
    enabled: boolean("enabled").default(true).notNull(),
    loader: mysqlEnum("loader", ["js", "wasm", "native", "data"])
      .default("js")
      .notNull(),
    mime: varchar("mime", { length: 120 })
      .default("application/octet-stream")
      .notNull(),
    sourceBase64: longtext("sourceBase64").notNull(),
    size: int("size").notNull(),
    sha256: varchar("sha256", { length: 64 }).notNull(),
    obfuscation: mysqlEnum("obfuscation", ["standard", "aggressive"])
      .default("aggressive")
      .notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("runtime_modules_app_key_unique").on(table.appId, table.key),
    index("runtime_modules_app_idx").on(table.appId),
  ],
);

/**
 * A stable capability declared by the app's own runtime. The SDK resolves a
 * capability by ID; the engine owns the implementation behind that ID. This
 * table never stores addresses, offsets or executable code.
 */
export const runtimeCapabilities = mysqlTable(
  "runtimeCapabilities",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    key: varchar("key", { length: 80 }).notNull(),
    name: varchar("name", { length: 160 }).notNull(),
    description: varchar("description", { length: 255 }),
    category: varchar("category", { length: 40 }).default("general").notNull(),
    abiVersion: varchar("abiVersion", { length: 32 }).default("1").notNull(),
    status: mysqlEnum("status", ["active", "deprecated", "disabled"])
      .default("active")
      .notNull(),
    /** Empty means every platform; otherwise one or more platform identifiers. */
    platformsJson: json("platformsJson").$type<string[]>(),
    minAppVersion: varchar("minAppVersion", { length: 40 }),
    maxAppVersion: varchar("maxAppVersion", { length: 40 }),
    /** JSON Schema fragment describing the capability's parameters. */
    paramsSchemaJson: json("paramsSchemaJson").$type<Record<string, unknown>>(),
    /** Safe value the SDK may use when the capability is unavailable. */
    fallbackJson: json("fallbackJson").$type<unknown>(),
    metadataJson: json("metadataJson").$type<Record<string, unknown>>(),
    version: int("version").default(1).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("runtime_capabilities_app_key_unique").on(
      table.appId,
      table.key,
    ),
    index("runtime_capabilities_app_status_idx").on(table.appId, table.status),
    index("runtime_capabilities_app_category_idx").on(
      table.appId,
      table.category,
    ),
  ],
);

/** One compatibility report from an installed runtime. No raw HWID is stored. */
export const capabilityEvents = mysqlTable(
  "capabilityEvents",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    capabilityKey: varchar("capabilityKey", { length: 80 }).notNull(),
    status: mysqlEnum("status", [
      "resolved",
      "fallback",
      "missing",
      "abi_mismatch",
      "platform_mismatch",
      "version_mismatch",
      "disabled",
      "manifest_error",
    ]).notNull(),
    buildId: varchar("buildId", { length: 80 }),
    abiVersion: varchar("abiVersion", { length: 32 }),
    appVersion: varchar("appVersion", { length: 40 }),
    platform: varchar("platform", { length: 20 }),
    detail: varchar("detail", { length: 255 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("capability_events_app_created_idx").on(table.appId, table.createdAt),
    index("capability_events_app_key_idx").on(table.appId, table.capabilityKey),
    index("capability_events_app_status_idx").on(table.appId, table.status),
  ],
);

/**
 * A signed, immutable revision of the declarative app shell. The app renders
 * only the allowlisted component/action contract stored here; this table never
 * contains executable code, HTML or remote JavaScript.
 */
export const appShells = mysqlTable(
  "appShells",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    version: int("version").notNull(),
    status: mysqlEnum("status", ["draft", "published", "archived"])
      .default("draft")
      .notNull(),
    schemaJson: json("schemaJson").$type<Record<string, unknown>>().notNull(),
    sha256: varchar("sha256", { length: 64 }).notNull(),
    signature: varchar("signature", { length: 512 }),
    keyId: varchar("keyId", { length: 32 }),
    note: varchar("note", { length: 255 }),
    publishedAt: timestamp("publishedAt"),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("app_shells_app_version_unique").on(table.appId, table.version),
    index("app_shells_app_status_idx").on(table.appId, table.status),
    index("app_shells_app_created_idx").on(table.appId, table.createdAt),
  ],
);

/**
 * Allowlist de pacotes usados pelo Package Compatibility Lab.
 * O namespace `com.cyberplague.*` é considerado próprio; qualquer outro
 * pacote precisa de uma entrada explícita e de uma justificativa de posse.
 */
export const appTargetPackages = mysqlTable(
  "appTargetPackages",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    packageName: varchar("packageName", { length: 255 }).notNull(),
    label: varchar("label", { length: 80 }).notNull(),
    origin: mysqlEnum("origin", ["owned", "external"])
      .default("owned")
      .notNull(),
    status: mysqlEnum("status", ["active", "blocked"])
      .default("active")
      .notNull(),
    ownershipNote: varchar("ownershipNote", { length: 255 }),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("app_target_packages_app_package_unique").on(
      table.appId,
      table.packageName,
    ),
    index("app_target_packages_app_status_idx").on(table.appId, table.status),
    index("app_target_packages_app_created_idx").on(
      table.appId,
      table.createdAt,
    ),
  ],
);

/** Telemetry emitted by the shell renderer. The raw HWID is never stored. */
export const shellEvents = mysqlTable(
  "shellEvents",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    subject: varchar("subject", { length: 64 }).notNull(),
    shellVersion: int("shellVersion").default(0).notNull(),
    eventType: varchar("eventType", { length: 40 }).notNull(),
    screenId: varchar("screenId", { length: 80 }),
    moduleId: varchar("moduleId", { length: 80 }),
    actionId: varchar("actionId", { length: 80 }),
    status: varchar("status", { length: 24 }).default("ok").notNull(),
    detail: varchar("detail", { length: 255 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("shell_events_app_created_idx").on(table.appId, table.createdAt),
    index("shell_events_app_type_idx").on(table.appId, table.eventType),
    index("shell_events_app_status_idx").on(table.appId, table.status),
  ],
);

/** A configuration change that the scheduler applies at a future date/time. */
export const scheduledChanges = mysqlTable(
  "scheduledChanges",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    name: varchar("name", { length: 160 }).notNull(),
    action: varchar("action", { length: 40 }).notNull(),
    payloadJson: json("payloadJson").$type<Record<string, unknown>>().notNull(),
    runAt: timestamp("runAt").notNull(),
    status: mysqlEnum("status", [
      "pending",
      "running",
      "applied",
      "failed",
      "canceled",
    ])
      .default("pending")
      .notNull(),
    lastError: varchar("lastError", { length: 500 }),
    appliedAt: timestamp("appliedAt"),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("scheduled_changes_app_idx").on(table.appId),
    index("scheduled_changes_status_run_idx").on(table.status, table.runAt),
  ],
);

/** Error/crash telemetry sent by clients. */
export const errorLogs = mysqlTable(
  "errorLogs",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    hwid: varchar("hwid", { length: 128 }),
    memberKey: varchar("memberKey", { length: 120 }),
    level: mysqlEnum("level", ["warn", "error", "fatal"])
      .default("error")
      .notNull(),
    message: varchar("message", { length: 1000 }).notNull(),
    stack: text("stack"),
    fingerprint: varchar("fingerprint", { length: 40 }),
    appVersion: varchar("appVersion", { length: 40 }),
    deviceModel: varchar("deviceModel", { length: 120 }),
    osVersion: varchar("osVersion", { length: 40 }),
    contextJson: json("contextJson").$type<Record<string, unknown>>(),
    resolved: boolean("resolved").default(false).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("error_logs_app_created_idx").on(table.appId, table.createdAt),
    index("error_logs_fingerprint_idx").on(table.appId, table.fingerprint),
    index("error_logs_resolved_idx").on(table.appId, table.resolved),
  ],
);

/** Hardware-ID bans enforced on heartbeat, runtime and downloads. */
export const hwidBans = mysqlTable(
  "hwidBans",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    hwid: varchar("hwid", { length: 128 }).notNull(),
    reason: varchar("reason", { length: 255 }),
    active: boolean("active").default(true).notNull(),
    expiresAt: timestamp("expiresAt"),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("hwid_bans_app_hwid_unique").on(table.appId, table.hwid),
    index("hwid_bans_app_active_idx").on(table.appId, table.active),
  ],
);

/** In-app announcements/popups with optional scheduling and audience tags. */
export const announcements = mysqlTable(
  "announcements",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    title: varchar("title", { length: 160 }).notNull(),
    body: text("body").notNull(),
    couponCode: varchar("couponCode", { length: 64 }),
    severity: mysqlEnum("severity", ["info", "warning", "critical"])
      .default("info")
      .notNull(),
    audienceTagsJson: json("audienceTagsJson").$type<string[]>(),
    startsAt: timestamp("startsAt"),
    endsAt: timestamp("endsAt"),
    active: boolean("active").default(true).notNull(),
    dismissible: boolean("dismissible").default(true).notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    index("announcements_app_active_idx").on(table.appId, table.active),
    index("announcements_app_window_idx").on(
      table.appId,
      table.startsAt,
      table.endsAt,
    ),
  ],
);

/** Short-lived signed download links. Only the token hash is stored. */
export const assetLinks = mysqlTable(
  "assetLinks",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    assetId: int("assetId").notNull(),
    tokenHash: varchar("tokenHash", { length: 64 }).notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    maxDownloads: int("maxDownloads"),
    downloads: int("downloads").default(0).notNull(),
    revokedAt: timestamp("revokedAt"),
    createdBy: varchar("createdBy", { length: 120 }),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("asset_links_token_unique").on(table.tokenHash),
    index("asset_links_app_idx").on(table.appId),
    index("asset_links_asset_idx").on(table.assetId),
  ],
);

/** A device's report of files/configs it has on disk. */
export const fileReports = mysqlTable(
  "fileReports",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    hwid: varchar("hwid", { length: 128 }),
    memberKey: varchar("memberKey", { length: 120 }),
    deviceModel: varchar("deviceModel", { length: 120 }),
    osVersion: varchar("osVersion", { length: 40 }),
    appVersion: varchar("appVersion", { length: 40 }),
    rootPath: varchar("rootPath", { length: 255 }),
    filesJson: json("filesJson")
      .$type<Array<Record<string, unknown>>>()
      .notNull(),
    configsJson: json("configsJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("file_reports_app_created_idx").on(table.appId, table.createdAt),
    index("file_reports_hwid_idx").on(table.appId, table.hwid),
  ],
);

/** Machine credentials. Only the SHA-256 hash is stored. */
export const apiKeys = mysqlTable(
  "apiKeys",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    name: varchar("name", { length: 120 }).notNull(),
    prefix: varchar("prefix", { length: 32 }).notNull(),
    hash: varchar("hash", { length: 64 }).notNull(),
    scopesJson: json("scopesJson").$type<string[]>(),
    lastUsedAt: timestamp("lastUsedAt"),
    revokedAt: timestamp("revokedAt"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("api_keys_hash_unique").on(table.hash),
    index("api_keys_app_idx").on(table.appId),
  ],
);

/** Audit trail for every meaningful mutation. */
export const activity = mysqlTable(
  "activity",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId"),
    actor: varchar("actor", { length: 120 }).notNull(),
    action: varchar("action", { length: 80 }).notNull(),
    entity: varchar("entity", { length: 40 }).notNull(),
    entityId: varchar("entityId", { length: 80 }),
    metaJson: json("metaJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    index("activity_app_idx").on(table.appId),
    index("activity_created_idx").on(table.createdAt),
  ],
);

/**
 * A detection-to-action incident. The incident is the durable record of what
 * the playbook saw, what it decided and what it executed. The unique key makes
 * repeated analysis of the same sample idempotent.
 */
export const securityIncidents = mysqlTable(
  "securityIncidents",
  {
    id: int("id").autoincrement().primaryKey(),
    appId: int("appId").notNull(),
    incidentKey: varchar("incidentKey", { length: 128 }).notNull(),
    triggerType: varchar("triggerType", { length: 64 }).notNull(),
    severity: mysqlEnum("severity", ["info", "warning", "critical"])
      .default("warning")
      .notNull(),
    status: mysqlEnum("status", ["open", "contained", "resolved"])
      .default("open")
      .notNull(),
    subjectType: varchar("subjectType", { length: 32 }),
    subjectId: varchar("subjectId", { length: 128 }),
    ip: varchar("ip", { length: 64 }),
    summary: varchar("summary", { length: 255 }).notNull(),
    signalsJson: json("signalsJson").$type<Record<string, unknown>>(),
    actionsJson: json("actionsJson").$type<Record<string, unknown>>(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
    resolvedAt: timestamp("resolvedAt"),
  },
  (table) => [
    uniqueIndex("security_incidents_key_unique").on(table.incidentKey),
    index("security_incidents_app_created_idx").on(
      table.appId,
      table.createdAt,
    ),
    index("security_incidents_status_idx").on(table.status, table.createdAt),
  ],
);

/**
 * Application-layer IP deny list. The in-memory cache is the fast path; this
 * table makes the decision survive a process restart. Only public, explicitly
 * blockable addresses are stored.
 */
export const securityIpBlocks = mysqlTable(
  "securityIpBlocks",
  {
    id: int("id").autoincrement().primaryKey(),
    ip: varchar("ip", { length: 64 }).notNull(),
    reason: varchar("reason", { length: 255 }).notNull(),
    incidentId: int("incidentId"),
    status: mysqlEnum("status", ["active", "expired", "removed"])
      .default("active")
      .notNull(),
    createdBy: varchar("createdBy", { length: 120 }),
    version: int("version").default(1).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    removedAt: timestamp("removedAt"),
  },
  (table) => [
    uniqueIndex("security_ip_blocks_ip_unique").on(table.ip),
    index("security_ip_blocks_status_expires_idx").on(
      table.status,
      table.expiresAt,
    ),
    index("security_ip_blocks_ip_status_expires_idx").on(
      table.ip,
      table.status,
      table.expiresAt,
    ),
  ],
);

/**
 * Append-only change feed for the deny list. The block row is the authority;
 * this table exists so every replica can warm its local positive cache without
 * polling the full block table. Events are idempotent and may be replayed.
 */
export const securityOutbox = mysqlTable(
  "securityOutbox",
  {
    id: int("id").autoincrement().primaryKey(),
    eventKey: varchar("eventKey", { length: 160 }).notNull(),
    eventType: mysqlEnum("eventType", ["block", "unblock"]).notNull(),
    ip: varchar("ip", { length: 64 }).notNull(),
    payloadJson: json("payloadJson").$type<Record<string, unknown>>().notNull(),
    status: mysqlEnum("status", ["pending", "processing", "done", "failed"])
      .default("pending")
      .notNull(),
    attempts: int("attempts").default(0).notNull(),
    availableAt: timestamp("availableAt").defaultNow().notNull(),
    lockedUntil: timestamp("lockedUntil"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    processedAt: timestamp("processedAt"),
  },
  (table) => [
    uniqueIndex("security_outbox_event_key_unique").on(table.eventKey),
    index("security_outbox_status_available_idx").on(
      table.status,
      table.availableAt,
    ),
    index("security_outbox_ip_idx").on(table.ip, table.id),
  ],
);

/** Singleton workspace settings. */
export const workspace = mysqlTable("workspace", {
  id: int("id").autoincrement().primaryKey(),
  name: varchar("name", { length: 120 }).default("CyberPlague").notNull(),
  logoUrl: varchar("logoUrl", { length: 512 }),
  killSwitch: boolean("killSwitch").default(false).notNull(),
  killSwitchMessage: varchar("killSwitchMessage", { length: 255 })
    .default("Manutenção Emergencial")
    .notNull(),
  killSwitchUpdatedAt: timestamp("killSwitchUpdatedAt"),
  killSwitchUpdatedBy: varchar("killSwitchUpdatedBy", { length: 120 }),
  apiBaseUrl: varchar("apiBaseUrl", { length: 512 }),
  jumpLinkTtlSeconds: int("jumpLinkTtlSeconds").default(30).notNull(),
  jumpLinkVersion: int("jumpLinkVersion").default(1).notNull(),
  jumpLinkUpdatedAt: timestamp("jumpLinkUpdatedAt"),
  jumpLinkUpdatedBy: varchar("jumpLinkUpdatedBy", { length: 120 }),
  createdAt: timestamp("createdAt").defaultNow().notNull(),
  updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
});

/** Server-side identity for an attested creator runtime. Raw keys/tokens are never stored. */
export const creatorInstances = mysqlTable(
  "creatorInstances",
  {
    id: int("id").autoincrement().primaryKey(),
    instanceId: varchar("instanceId", { length: 96 }).notNull(),
    accountId: varchar("accountId", { length: 120 }).notNull(),
    realm: varchar("realm", { length: 80 }).notNull(),
    attestationHash: varchar("attestationHash", { length: 64 }).notNull(),
    status: mysqlEnum("status", ["active", "revoked", "suspended"])
      .default("active")
      .notNull(),
    lastSeenAt: timestamp("lastSeenAt").defaultNow().notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("creator_instances_instance_unique").on(table.instanceId),
    index("creator_instances_account_realm_idx").on(
      table.accountId,
      table.realm,
    ),
    index("creator_instances_status_seen_idx").on(
      table.status,
      table.lastSeenAt,
    ),
  ],
);

/** Short-lived creator sessions; session material is represented by a server id only. */
export const creatorSessions = mysqlTable(
  "creatorSessions",
  {
    id: int("id").autoincrement().primaryKey(),
    sessionId: varchar("sessionId", { length: 96 }).notNull(),
    instanceId: varchar("instanceId", { length: 96 }).notNull(),
    accountId: varchar("accountId", { length: 120 }).notNull(),
    realm: varchar("realm", { length: 80 }).notNull(),
    status: mysqlEnum("status", ["active", "expired", "revoked"])
      .default("active")
      .notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    lastHeartbeatAt: timestamp("lastHeartbeatAt").defaultNow().notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("creator_sessions_session_unique").on(table.sessionId),
    index("creator_sessions_instance_status_idx").on(
      table.instanceId,
      table.status,
    ),
    index("creator_sessions_expiry_idx").on(table.status, table.expiresAt),
  ],
);

/** Capability issuance record; only a JTI hash is retained, never the bearer token. */
export const creatorCapabilityTokens = mysqlTable(
  "creatorCapabilityTokens",
  {
    id: int("id").autoincrement().primaryKey(),
    jtiHash: varchar("jtiHash", { length: 64 }).notNull(),
    instanceId: varchar("instanceId", { length: 96 }).notNull(),
    accountId: varchar("accountId", { length: 120 }).notNull(),
    realm: varchar("realm", { length: 80 }).notNull(),
    capabilitiesJson: json("capabilitiesJson").$type<string[]>().notNull(),
    issuedAt: timestamp("issuedAt").notNull(),
    expiresAt: timestamp("expiresAt").notNull(),
    revokedAt: timestamp("revokedAt"),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("creator_capability_tokens_jti_unique").on(table.jtiHash),
    index("creator_capability_tokens_instance_expiry_idx").on(
      table.instanceId,
      table.expiresAt,
    ),
    index("creator_capability_tokens_realm_revoked_idx").on(
      table.realm,
      table.revokedAt,
    ),
  ],
);

/** Append-only revocation authority for instances, sessions and capability JTIs. */
export const creatorRevocations = mysqlTable(
  "creatorRevocations",
  {
    id: int("id").autoincrement().primaryKey(),
    subjectType: mysqlEnum("subjectType", [
      "instance",
      "session",
      "token",
    ]).notNull(),
    subjectHash: varchar("subjectHash", { length: 64 }).notNull(),
    reason: varchar("reason", { length: 255 }).notNull(),
    revokedBy: varchar("revokedBy", { length: 120 }).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
  },
  (table) => [
    uniqueIndex("creator_revocations_subject_unique").on(
      table.subjectType,
      table.subjectHash,
    ),
    index("creator_revocations_created_idx").on(table.createdAt),
  ],
);

/** Realm-scoped kill switches. Missing control rows mean disabled, never enabled. */
export const creatorControls = mysqlTable(
  "creatorControls",
  {
    id: int("id").autoincrement().primaryKey(),
    realm: varchar("realm", { length: 80 }).notNull(),
    registrationEnabled: boolean("registrationEnabled")
      .default(false)
      .notNull(),
    heartbeatEnabled: boolean("heartbeatEnabled").default(false).notNull(),
    issuanceEnabled: boolean("issuanceEnabled").default(false).notNull(),
    reason: varchar("reason", { length: 255 }),
    updatedBy: varchar("updatedBy", { length: 120 }).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("creator_controls_realm_unique").on(table.realm),
    index("creator_controls_enabled_idx").on(
      table.registrationEnabled,
      table.heartbeatEnabled,
      table.issuanceEnabled,
    ),
  ],
);

/** Declarative Creator menu; it contains labels and allowed actions, never code. */
export type CreatorMenuItem = {
  id: string;
  label: string;
  icon?: string;
  action: "demo.launch" | "demo.replay" | "demo.camera" | "demo.telemetry";
  capability: string;
  enabled: boolean;
  sortOrder: number;
};

export const creatorMenuConfigs = mysqlTable(
  "creatorMenuConfigs",
  {
    id: int("id").autoincrement().primaryKey(),
    realm: varchar("realm", { length: 80 }).notNull(),
    version: int("version").default(1).notNull(),
    enabled: boolean("enabled").default(false).notNull(),
    minAppVersion: varchar("minAppVersion", { length: 32 }).notNull(),
    itemsJson: json("itemsJson").$type<CreatorMenuItem[]>().notNull(),
    updatedBy: varchar("updatedBy", { length: 120 }).notNull(),
    createdAt: timestamp("createdAt").defaultNow().notNull(),
    updatedAt: timestamp("updatedAt").defaultNow().onUpdateNow().notNull(),
  },
  (table) => [
    uniqueIndex("creator_menu_configs_realm_unique").on(table.realm),
    index("creator_menu_configs_enabled_idx").on(table.enabled, table.realm),
  ],
);

export type App = typeof apps.$inferSelect;
export type Config = typeof configs.$inferSelect;
export type Collection = typeof collections.$inferSelect;
export type Item = typeof items.$inferSelect;
export type Asset = typeof assets.$inferSelect;
export type Library = typeof libraries.$inferSelect;
export type Release = typeof releases.$inferSelect;
export type ApiKey = typeof apiKeys.$inferSelect;
export type Activity = typeof activity.$inferSelect;
export type SecurityIncident = typeof securityIncidents.$inferSelect;
export type SecurityIpBlock = typeof securityIpBlocks.$inferSelect;
export type SecurityOutboxEvent = typeof securityOutbox.$inferSelect;
export type Workspace = typeof workspace.$inferSelect;
export type CreatorInstance = typeof creatorInstances.$inferSelect;
export type CreatorSession = typeof creatorSessions.$inferSelect;
export type CreatorCapabilityToken =
  typeof creatorCapabilityTokens.$inferSelect;
export type CreatorRevocation = typeof creatorRevocations.$inferSelect;
export type CreatorControl = typeof creatorControls.$inferSelect;
export type CreatorMenuConfig = typeof creatorMenuConfigs.$inferSelect;
export type AudienceGroup = typeof audienceGroups.$inferSelect;
export type AudienceMember = typeof audienceMembers.$inferSelect;
export type AssetEndpoint = typeof assetEndpoints.$inferSelect;
export type DeviceLog = typeof deviceLogs.$inferSelect;
export type AppSecurity = typeof appSecurity.$inferSelect;
export type AppProtection = typeof appProtection.$inferSelect;
export type ContractPatch = typeof contractPatches.$inferSelect;
export type ContractPatchEvent = typeof contractPatchEvents.$inferSelect;
export type ConfigVariant = typeof configVariants.$inferSelect;
export type AppConstant = typeof appConstants.$inferSelect;
export type RuntimeSecret = typeof runtimeSecrets.$inferSelect;
export type OrganicVariable = typeof organicVariables.$inferSelect;
export type AppShadow = typeof appShadow.$inferSelect;
export type ShadowSnapshot = typeof shadowSnapshots.$inferSelect;
export type RuntimeModule = typeof runtimeModules.$inferSelect;
export type ScheduledChange = typeof scheduledChanges.$inferSelect;
export type ErrorLog = typeof errorLogs.$inferSelect;
export type HwidBan = typeof hwidBans.$inferSelect;
export type Announcement = typeof announcements.$inferSelect;
export type AssetLink = typeof assetLinks.$inferSelect;
export type FileReport = typeof fileReports.$inferSelect;
export type HotfixBundle = typeof hotfixBundles.$inferSelect;
export type HotfixEvent = typeof hotfixEvents.$inferSelect;
export type RuntimeMap = typeof runtimeMaps.$inferSelect;
export type RuntimeCapability = typeof runtimeCapabilities.$inferSelect;
export type CapabilityEvent = typeof capabilityEvents.$inferSelect;
export type AppShell = typeof appShells.$inferSelect;
export type ShellEvent = typeof shellEvents.$inferSelect;
