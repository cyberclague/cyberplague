import crypto from "node:crypto";
import express, { type Express, type NextFunction, type Request, type Response } from "express";
import { and, asc, desc, eq, inArray, sql } from "drizzle-orm";
import {
  apps,
  assets,
  audienceGroups,
  audienceMembers,
  collections,
  items,
  libraries,
  hwidBans,
  paymentEvents,
  paymentOrders,
  paymentPlans,
  type App,
} from "../drizzle/schema";
import { getDb } from "./db";
import {
  authenticateApiKey,
  checkRateLimit,
  extractApiKey,
  requireScope,
  type ApiScope,
} from "./lib/api-keys";
import { readAssetBytes, updateAsset, uploadAsset } from "./lib/assets";
import {
  createAnnouncement,
  activeAnnouncementsForApp,
  listAnnouncements,
  removeAnnouncement,
  updateAnnouncement,
} from "./lib/announcements";
import { logActivity } from "./lib/audit";
import { listAudienceGroups, normalizeMemberKey, resolveAudience } from "./lib/audiences";
import { findCollection, serializeAsset, serializeItem, upsertItem } from "./lib/content";
import { recordDevice } from "./lib/devices";
import { listAssetEndpoints } from "./lib/endpoints";
import {
  getAppIdentity,
  identityUpdatePolicy,
  publicIdentityKey,
  signAppIdentity,
} from "./lib/identity";
import {
  activateLicense,
  assertLicenseForHeartbeat,
  deactivateLicense,
  getLicense,
  LICENSE_KEY_HEADER,
  validateLicense,
} from "./lib/licensing";
import { buildLicenseProof } from "./lib/license-proof";
import {
  buildFileTree,
  compareReport,
  listFileReports,
  recordFileReport,
} from "./lib/files";
import {
  listConstants,
  normalizeConstantKey,
  removeConstant,
  resolveConstants,
  upsertConstant,
} from "./lib/constants";
import {
  ApiError,
  badRequest,
  forbidden,
  notFound,
  unauthorized,
} from "./lib/http-error";
import { localizeApiMessage } from "./lib/pt-br";
import {
  createAssetLink,
  resolveAssetLink,
  validateLinkParams,
} from "./lib/links";
import { buildOpenApiDocument } from "./lib/openapi";
import { jumpLinkEtag, resolveJumpLink } from "./lib/jump-link";
import { resolvePublicOrigin } from "./lib/public-origin";
import {
  buildCapabilityManifest,
  normalizeCapabilityEventInput,
  recordCapabilityEvent,
} from "./lib/capabilities";
import {
  buildPublicShell,
  normalizeShellEventInput,
  recordShellEvent,
  shellEventSubject,
  shellKeyInfo,
} from "./lib/app-shell";
import {
  getAppButtonConfig,
  normalizeAppButtonConfig,
  upsertAppButtonConfig,
} from "./lib/app-config";
import { getPublicStore } from "./lib/store";
import { MercadoPagoAdapter, paymentTransitionAllowed, type PaymentStatus } from "./lib/payments";
import { fulfillPaidPaymentOrder } from "./lib/payment-service";
import {
  communityAuthorId,
  createCommunityMessage,
  getCommunityAudio,
  listCommunityMessages,
  listCommunityReports,
  reportCommunityMessage,
  setCommunityMessageStatus,
} from "./lib/community";
import {
  getOrganicSnapshot,
  listOrganicVariables,
  normalizeOrganicKey,
  removeOrganicVariable,
  upsertOrganicVariable,
} from "./lib/organic";
import {
  buildModulePayload,
  getRuntimeModule,
  listRuntimeModules,
  normalizeModuleKey,
  removeRuntimeModule,
  upsertRuntimeModule,
} from "./lib/polymorphic";
import {
  buildResilienceProfile,
  createDeliveryMetadata,
  deliveryHeaders,
  type DeliveryMetadata,
} from "./lib/resilience";
import { verifyAssetForShield } from "./lib/asset-verify";
import { verifyStateForShield } from "./lib/attestation";
import { buildChunkPlan, compressChunk, normalizeDeliveryId } from "./lib/chunking";
import {
  issueHardwareChallenge,
  verifyHardwareAttestation,
} from "./lib/hardware-attestation";
import {
  buildEndpointManifest,
  endpointSigningPublicKey,
  evaluateProtectionAttestation,
  getProtectionPolicy,
  issueDestructCommand,
  publicProtectionPolicy,
  signProtectionPayload,
  updateProtectionPolicy,
  type ProtectionPatch,
} from "./lib/protection";
import {
  buildHotfixEnvelope,
  hotfixEtag,
  hotfixHwidHash,
  hotfixSubject,
  recordHotfixEvent,
  resolveHotfixValues,
  resolveRuntimeMap,
  selectHotfixBundle,
} from "./lib/hotfix";
import { buildSignedRuntimeMap } from "./lib/runtime-map";
import {
  ENGINE_HOOKS_VERSION,
  detectEngineTier,
  engineChannelForTier,
  engineHooksEtag,
  engineHookKeys,
  pickEngineHooks,
  type EngineHookValues,
} from "./lib/engine-hooks";
import {
  buildContractPatchEnvelope,
  CONTRACT_PATCH_TARGET_VERSION,
  contractPatchAdminView,
  contractPatchEtag,
  contractPatchHwidHash,
  contractPatchSubject,
  contractPatchSummary,
  createContractPatch,
  deleteContractPatch,
  listContractPatches,
  normalizeContractAppVersion,
  normalizeContractChannel,
  normalizeContractPlatform,
  normalizeContractVersionNumber,
  recordContractPatchEvent,
  selectContractPatch,
  updateContractPatch,
  type ContractPatchInput,
  type ContractPatchUpdate,
} from "./lib/contract-patches";
import { executeRuntimeProgram } from "./lib/programs";
import { resolveVersionPolicy } from "./lib/version-guard";
import { assertRuntimeBuildAllowlisted } from "./lib/package-pins";
import { createRuntimeJob, getRuntimeJob } from "./lib/runtime-jobs";
import {
  attestTrustAnchor,
  getTrustStatus,
  issueTrustChallenge,
  issueTrustAnchorChallenge,
  issueTrustLease,
  registerTrustAnchor,
} from "./lib/trust";
import {
  countRecentShieldSessions,
  createShieldSession,
  encryptShieldResponse,
  getBehaviorProfile,
  getShieldConfig,
  issueShieldChallenge,
  listShieldSessions,
  publicShieldConfig,
  recordBehaviorSample,
  renewShieldSession,
  resolveShieldSession,
  shieldHalPolicy,
  updateShieldConfig,
  verifyAssetGrant,
  verifyShieldChallenge,
} from "./lib/shield";
import { getEffectiveStatus, getPlatformState } from "./lib/platform";
import { publishRelease } from "./lib/releases";
import { generateSafeAutoReply } from "./lib/auto-reply";
import {
  cancelSchedule,
  createSchedule,
  listSchedules,
  runScheduleNow,
} from "./lib/schedules";
import {
  appUpdateState,
  assertHeartbeatSession,
  encryptPayload,
  getSecurity,
  hasAnyTag,
  isHwidBanned,
  issueSessionToken,
  normalizeHwid,
  normalizeTags,
  payloadKeyForSession,
  publicSecurity,
  updateSecurity,
  verifySessionTokenWithSecret,
} from "./lib/security";
import {
  createShadowSnapshot,
  getBaselineSnapshot,
  getShadowConfig,
  getShadowSnapshot,
  listShadowSnapshots,
  openShadowState,
  removeShadowSnapshot,
  restoreShadowSnapshot,
  shadowSubject,
  snapshotMeta,
  updateShadowConfig,
  validateShadowState,
} from "./lib/shadow";
import {
  clearErrors,
  errorStats,
  listErrors,
  recordError,
  resolveError,
} from "./lib/telemetry";
import { createVariant, listVariants, removeVariant, updateVariant } from "./lib/variants";
import {
  listSecrets,
  normalizeSecretKey,
  readSecretValue,
  removeSecret,
  upsertSecret,
  vaultPayloadForSession,
} from "./lib/vault";
import {
  findAppBySlug,
  getPublishedConfig,
  getRuntimeBundle,
  type Environment,
} from "./lib/runtime";
import { assertJsonObject, validateItemData } from "./lib/validate";

type AsyncHandler = (req: Request, res: Response, next: NextFunction) => Promise<unknown>;

const wrap =
  (handler: AsyncHandler) => (req: Request, res: Response, next: NextFunction) => {
    handler(req, res, next).catch(next);
  };

function environmentFrom(req: Request): Environment {
  const raw =
    typeof req.query.environment === "string"
      ? req.query.environment
      : typeof req.query.env === "string"
        ? req.query.env
        : "production";
  if (raw !== "development" && raw !== "staging" && raw !== "production") {
    throw badRequest('env must be "development", "staging" or "production"');
  }
  return raw;
}

function applyDeliveryHeaders(res: Response, delivery: DeliveryMetadata): void {
  for (const [name, value] of Object.entries(deliveryHeaders(delivery))) {
    res.setHeader(name, value);
  }
}

function queryText(value: unknown): string | null {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && typeof value[0] === "string") return value[0];
  return null;
}

function contractPatchCreateInput(body: Record<string, unknown>): ContractPatchInput {
  if (!Array.isArray(body.operations)) {
    throw badRequest("operations must be an array");
  }
  return {
    name: String(body.name ?? ""),
    version: Number(body.version ?? 1),
    sourceContract: Number(body.sourceContract ?? 1),
    targetContract: Number(body.targetContract ?? CONTRACT_PATCH_TARGET_VERSION),
    platform: typeof body.platform === "string" ? body.platform : undefined,
    channel: typeof body.channel === "string" ? body.channel : undefined,
    minAppVersion:
      body.minAppVersion === null || typeof body.minAppVersion === "string"
        ? (body.minAppVersion as string | null)
        : undefined,
    maxAppVersion:
      body.maxAppVersion === null || typeof body.maxAppVersion === "string"
        ? (body.maxAppVersion as string | null)
        : undefined,
    priority: body.priority === undefined ? undefined : Number(body.priority),
    status:
      typeof body.status === "string"
        ? (body.status as ContractPatchInput["status"])
        : undefined,
    operations: body.operations,
    notes:
      body.notes === null || typeof body.notes === "string"
        ? (body.notes as string | null)
        : undefined,
  };
}

function contractPatchUpdateInput(body: Record<string, unknown>): ContractPatchUpdate {
  const update: ContractPatchUpdate = {};
  if ("name" in body) update.name = String(body.name ?? "");
  if ("version" in body) update.version = Number(body.version);
  if ("sourceContract" in body) update.sourceContract = Number(body.sourceContract);
  if ("targetContract" in body) update.targetContract = Number(body.targetContract);
  if ("platform" in body) update.platform = String(body.platform ?? "");
  if ("channel" in body) update.channel = String(body.channel ?? "");
  if ("minAppVersion" in body) {
    update.minAppVersion =
      body.minAppVersion === null ? null : String(body.minAppVersion ?? "");
  }
  if ("maxAppVersion" in body) {
    update.maxAppVersion =
      body.maxAppVersion === null ? null : String(body.maxAppVersion ?? "");
  }
  if ("priority" in body) update.priority = Number(body.priority);
  if ("status" in body) update.status = String(body.status) as ContractPatchUpdate["status"];
  if ("operations" in body) {
    if (!Array.isArray(body.operations)) throw badRequest("operations must be an array");
    update.operations = body.operations;
  }
  if ("notes" in body) {
    update.notes = body.notes === null ? null : String(body.notes ?? "");
  }
  return update;
}

function matchesEtag(req: Request, etag: string): boolean {
  const raw = String(req.headers["if-none-match"] ?? "")
    .replace(/^W\//, "")
    .replace(/"/g, "")
    .trim();
  return raw === etag || raw === "*";
}

function paginationFrom(req: Request) {
  const limitRaw = Number(req.query.limit ?? 50);
  const offsetRaw = Number(req.query.offset ?? 0);
  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(Math.trunc(limitRaw), 1), 200) : 50;
  const offset = Number.isFinite(offsetRaw) ? Math.max(Math.trunc(offsetRaw), 0) : 0;
  return { limit, offset };
}

async function requireDb() {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db;
}

async function resolveAccess(
  req: Request,
  appSlug: string,
  options: { scope: ApiScope; allowPublic?: boolean }
) {
  const app = await findAppBySlug(appSlug);
  const key = await authenticateApiKey(req);

  if (key) {
    if (key.appId !== app.id) {
      throw forbidden("This API key belongs to a different app");
    }
    requireScope(key, options.scope);
    checkRateLimit(`key:${key.id}`, 240);
    return { app, key };
  }

  if (options.allowPublic !== false && options.scope === "read" && app.publicRead) {
    checkRateLimit(`ip:${req.ip ?? "unknown"}`, 60);
    return { app, key: null };
  }

  throw unauthorized(
    app.publicRead
      ? "This endpoint requires an API key for the requested scope"
      : "This app is private; supply an API key"
  );
}

/**
 * Rotas administrativas globais não têm app slug no path. A chave de API é
 * vinculada a um app, então ela própria define o tenant e precisa ter write.
 */
async function requireWriteApiKey(req: Request) {
  const key = await authenticateApiKey(req);
  if (!key) {
    throw unauthorized("This endpoint requires an API key with write scope");
  }
  requireScope(key, "write");
  checkRateLimit(`key:${key.id}`, 120);
  return key;
}

/**
 * Shadow/module endpoints accept either an API key with the requested scope or
 * a short-lived heartbeat/shadow session. The session path lets an installed
 * app sync without embedding a write key, while still binding writes to HWID.
 */
async function resolveProtectedRuntimeAccess(
  req: Request,
  appSlug: string,
  options: {
    scope: ApiScope;
    allowSession?: boolean;
    allowPublic?: boolean;
    sessionToken?: string | null;
    requireBuildAllowlist?: boolean;
  }
) {
  const app = await findAppBySlug(appSlug);
  const key = await authenticateApiKey(req);
  if (key) {
    if (key.appId !== app.id) {
      throw forbidden("This API key belongs to a different app");
    }
    requireScope(key, options.scope);
    checkRateLimit(`key:${key.id}`, 240);
    return { app, key, session: null };
  }
  if (options.allowSession) {
    const security = await getSecurity(app.id);
    const token =
      options.sessionToken ??
      (typeof req.headers["x-cyber-plague-session"] === "string"
        ? req.headers["x-cyber-plague-session"]
        : null);
    const session = verifySessionTokenWithSecret(app, security, token);
    if (session && session.appId === app.id) {
      if (options.requireBuildAllowlist && phase1RuntimeEnforced()) {
        await assertRuntimeBuildAllowlisted({
          appId: app.id,
          packageName: req.headers["x-cyber-plague-package"],
          apkCertSha256: req.headers["x-cyber-plague-cert"],
          versionCode: req.headers["x-cyber-plague-version-code"],
        });
        if (security.hwidEnforcement) {
          const requestHwid = normalizeHwid(req.headers["x-cyber-plague-hwid"]);
          if (requestHwid && session.hwid && requestHwid !== session.hwid) {
            throw forbidden("Heartbeat session does not match this HWID");
          }
        }
      }
      checkRateLimit(`runtime:${req.ip ?? "unknown"}`, 120);
      return { app, key: null, session };
    }
  }
  if (options.allowPublic && options.scope === "read" && app.publicRead) {
    checkRateLimit(`ip:${req.ip ?? "unknown"}`, 60);
    return { app, key: null, session: null };
  }
  throw unauthorized(
    options.scope === "write"
      ? "This endpoint requires a write API key or a valid runtime session"
      : "This endpoint requires a read API key or a valid runtime session"
  );
}

function sessionTokenFromRequest(req: Request): string | null {
  return typeof req.headers["x-cyber-plague-session"] === "string"
    ? req.headers["x-cyber-plague-session"]
    : typeof req.query.session === "string"
      ? req.query.session
      : null;
}

function phase1RuntimeEnforced(): boolean {
  return String(process.env.CYBER_PHASE1_ENFORCE ?? "0").trim() === "1";
}

function licenseKeyFromRequest(req: Request, body?: Record<string, unknown>): string | null {
  const header = req.headers[LICENSE_KEY_HEADER];
  const fromHeader = Array.isArray(header) ? header[0] : header;
  if (typeof fromHeader === "string" && fromHeader.trim()) return fromHeader;
  const fromQuery = queryText(req.query.licenseKey);
  if (fromQuery) return fromQuery;
  const value = body?.key ?? body?.licenseKey;
  return typeof value === "string" ? value : null;
}

function shieldAad(req: Request, app: App): string {
  const requested = typeof req.headers["x-cyber-plague-aad"] === "string" ? req.headers["x-cyber-plague-aad"] : "";
  return (requested || `cyberplague:${app.slug}:shield`).slice(0, 120);
}

function sendShieldJson(
  req: Request,
  res: Response,
  app: App,
  payload: { sessionKey: string },
  config: Awaited<ReturnType<typeof getShieldConfig>>,
  data: unknown,
  status = 200
) {
  if (
    config.enabled &&
    config.responseEncryption &&
    req.headers["x-cyber-plague-encrypt"] === "1"
  ) {
    const envelope = encryptShieldResponse(data, payload.sessionKey, shieldAad(req, app));
    res.status(status);
    res.setHeader("Content-Type", "application/octet-stream");
    res.setHeader("X-Cyber-Plague-Encrypted", "NXRES1");
    res.setHeader("Cache-Control", "private, no-store");
    res.send(envelope);
    return;
  }
  res.status(status).json(data);
}

async function audienceFromRequest(req: Request, appId: number) {
  const group = typeof req.query.group === "string" ? req.query.group : null;
  const member = typeof req.query.member === "string" ? req.query.member : null;
  return resolveAudience(appId, { groupSlug: group, memberKey: member });
}

function keyCanManage(key: Awaited<ReturnType<typeof authenticateApiKey>>): boolean {
  return Boolean(key?.scopes?.includes("write") || key?.scopes?.includes("preview"));
}

async function ensureAssetAccess(
  req: Request,
  appId: number,
  asset: { requiredTagsJson: string[] | null }
) {
  const audience = await audienceFromRequest(req, appId);
  if (!hasAnyTag(asset.requiredTagsJson ?? [], audience.group?.tagsJson ?? [])) {
    throw forbidden("This asset is restricted to another audience group");
  }
  return audience;
}

async function ensureShieldAssetAccess(
  req: Request,
  app: App,
  asset: { key: string; version: number; sha256: string | null }
) {
  const config = await getShieldConfig(app.id);
  if (!config.enabled) return null;
  const security = await getSecurity(app.id);
  const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
    hwid: normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]),
    requireChallenge: true,
  });
  if (config.assetGrantRequired) {
    const grant =
      typeof req.headers["x-cyber-plague-grant"] === "string" ? req.headers["x-cyber-plague-grant"] : null;
    if (
      !verifyAssetGrant({
        app,
        security,
        token: grant,
        session: resolved.session,
        asset: { key: asset.key, version: asset.version, sha256: asset.sha256 ?? "" },
      })
    ) {
      throw new ApiError(403, "asset_grant_required", "A valid server-issued asset grant is required");
    }
  }
  return { config, security, session: resolved.session, payload: resolved.payload };
}

/**
 * Hotfix delivery accepts a read API key, a live Shield session, or public
 * read when Shield is disabled. Shield sessions are bound to the device HWID;
 * they do not need a fresh challenge on every poll, only a valid session.
 */
async function resolveHotfixAccess(
  req: Request,
  appSlug: string,
  options: { allowQueryKey?: boolean } = {}
) {
  const app = await findAppBySlug(appSlug);
  const rawKey = extractApiKey(req, { allowQuery: options.allowQueryKey !== false });
  if (rawKey) {
    const key = await authenticateApiKey(req);
    if (!key || key.appId !== app.id) {
      throw forbidden("This API key belongs to a different app");
    }
    requireScope(key, "read");
    checkRateLimit(`key:${key.id}`, 240);
    return { app, keyMode: "api" as const, secret: rawKey, session: null };
  }
  const config = await getShieldConfig(app.id);
  if (config.enabled) {
    const security = await getSecurity(app.id);
    const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
      hwid: normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]),
      requireChallenge: false,
    });
    return {
      app,
      keyMode: "session" as const,
      secret: resolved.payload.sessionKey,
      session: resolved.session,
    };
  }
  if (app.publicRead) {
    checkRateLimit(`ip:${req.ip ?? "unknown"}`, 60);
    return { app, keyMode: "response" as const, secret: null, session: null };
  }
  throw unauthorized("This app is private; supply an API key or a Shield session");
}

async function resolveHotfixWriteAccess(req: Request, appSlug: string) {
  const app = await findAppBySlug(appSlug);
  const rawKey = extractApiKey(req);
  if (rawKey) {
    const key = await authenticateApiKey(req);
    if (!key || key.appId !== app.id) {
      throw forbidden("This API key belongs to a different app");
    }
    requireScope(key, "write");
    checkRateLimit(`key:${key.id}`, 240);
    return { app, session: null };
  }
  const config = await getShieldConfig(app.id);
  if (config.enabled) {
    const security = await getSecurity(app.id);
    const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
      hwid: normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]),
      requireChallenge: false,
    });
    return { app, session: resolved.session };
  }
  throw unauthorized("This endpoint requires a write API key or a Shield session");
}

type EngineHooksDelivery = {
  bundle: Awaited<ReturnType<typeof selectHotfixBundle>>;
  values: EngineHookValues;
  program?: Awaited<ReturnType<typeof resolveHotfixValues>>["program"];
  channel: string;
};

/**
 * Resolve the first channel that actually contains registered engine hooks.
 * Ordinary hotfix bundles on `stable` are accepted only when every value is an
 * engine hook; arbitrary parameters never reach the engine dispatcher.
 */
async function resolveEngineHooksDelivery(
  appId: number,
  input: {
    platform: string;
    appVersion: string | null;
    tier: ReturnType<typeof detectEngineTier>;
    channel?: string | null;
  }
): Promise<EngineHooksDelivery> {
  const candidates = Array.from(
    new Set(
      [
        input.channel,
        engineChannelForTier(input.tier),
        "engine-safe",
        "stable",
      ].filter((value): value is string => Boolean(value && value.trim()))
    )
  );
  let lastError: unknown = null;
  for (const channel of candidates) {
    try {
      const bundle = await selectHotfixBundle(appId, {
        platform: input.platform,
        channel,
        appVersion: input.appVersion,
      });
      if (bundle.programKey) {
        lastError = notFound(
          `Engine hook bundle in channel "${channel}" cannot use a server-side VM program`
        );
        continue;
      }
      const resolved = await resolveHotfixValues(appId, bundle, {
        appVersion: input.appVersion,
        platform: bundle.platform,
        channel: bundle.channel,
      });
      const values = pickEngineHooks(resolved.values);
      const deliveredKeys = Object.keys(values).length;
      const sourceKeys = Object.keys(resolved.values).length;
      // A partial projection would no longer match the bundle SHA-256. Only
      // deliver a bundle whose values are entirely registered engine hooks.
      if (deliveredKeys === 0 || deliveredKeys !== sourceKeys) {
        lastError = notFound(`No engine hooks are defined in channel "${channel}"`);
        continue;
      }
      return { bundle, values, program: resolved.program, channel };
    } catch (error) {
      lastError = error;
    }
  }
  if (lastError instanceof Error) throw lastError;
  throw notFound("No engine hook bundle is published for this app");
}

function originFrom(req: Request): string {
  return resolvePublicOrigin({
    configured: process.env.PUBLIC_BASE_URL,
    headers: req.headers,
    protocol: req.protocol,
    host: req.get("host"),
  });
}

function parseOptionalDate(value: unknown): Date | null {
  if (value === null || value === undefined || value === "") return null;
  const date = new Date(String(value));
  if (Number.isNaN(date.getTime())) throw badRequest("Invalid date");
  return date;
}

export function registerRestRoutes(app: Express) {
  const router = express.Router();

  function setJumpCors(res: Response) {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "If-None-Match");
    res.setHeader("Access-Control-Expose-Headers", "ETag,X-Cyber-Plague-Jump-Version");
    res.setHeader("Access-Control-Max-Age", "86400");
    res.setHeader("X-Cyber-Plague-Api", "1");
  }

  async function sendJumpLink(req: Request, res: Response) {
    setJumpCors(res);
    const snapshot = await resolveJumpLink(originFrom(req));
    const etag = jumpLinkEtag(snapshot);
    res.setHeader("ETag", etag);
    res.setHeader("Cache-Control", "no-cache, must-revalidate");
    res.setHeader("X-Cyber-Plague-Jump-Version", String(snapshot.version));

    const ifNoneMatch = req.headers["if-none-match"];
    const candidates = Array.isArray(ifNoneMatch)
      ? ifNoneMatch
      : ifNoneMatch
        ? [ifNoneMatch]
        : [];
    const opaqueEtag = etag.replace(/^W\//, "");
    const matches = candidates.some(value => value.replace(/^W\//, "") === opaqueEtag);
    if (matches) {
      res.status(304).end();
      return;
    }

    res.json(snapshot);
  }

  router.use((req, res, next) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS");
    res.setHeader(
      "Access-Control-Allow-Headers",
      "Content-Type,Authorization,X-Api-Key,If-None-Match,X-Cyber-Plague-Session,X-Cyber-Plague-Hwid,X-Cyber-Plague-App-Version,X-Cyber-Plague-Platform,X-Cyber-Plague-Channel,X-Cyber-Plague-Shell-Version,X-Cyber-Plague-Grant,X-Cyber-Plague-Encrypt,X-Cyber-Plague-Aad,X-Cyber-Plague-Delivery,X-Cyber-Plague-Package,X-Cyber-Plague-Cert,X-Cyber-Plague-Version-Code"
    );
    res.setHeader(
      "Access-Control-Expose-Headers",
      "ETag,X-Cyber-Plague-Source,X-Cyber-Plague-Version,X-Cyber-Plague-Channel,X-Cyber-Plague-Group,X-Cyber-Plague-Protection,X-Cyber-Plague-Key-Mode,X-Cyber-Plague-Key,X-Cyber-Plague-Sha256,X-Cyber-Plague-Asset-Version,X-Cyber-Plague-Chunk-Index,X-Cyber-Plague-Chunk-Total,X-Cyber-Plague-Chunk-Sha256,X-Cyber-Plague-Encrypted,X-Cyber-Plague-Risk,X-Cyber-Plague-Bundle,X-Cyber-Plague-Bundle-Version,X-Cyber-Plague-Map-Version,X-Cyber-Plague-Resilience-Version,X-Cyber-Plague-Delivery-Id,X-Cyber-Plague-Delivery-Nonce,X-Cyber-Plague-Cache-Key,X-Cyber-Plague-Delivery-Expires,X-Cyber-Plague-Delivery-Mutation"
    );
    res.setHeader("Access-Control-Max-Age", "86400");
    res.setHeader("X-Cyber-Plague-Api", "1");
    if (req.method === "OPTIONS") {
      res.status(204).end();
      return;
    }
    next();
  });

  router.get("/health", (_req, res) => {
    res.json({ status: "ok", service: "cyberplague", time: new Date().toISOString() });
  });

  router.post("/payments/webhooks/mercadopago", async (req, res) => {
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(req.body ? JSON.stringify(req.body) : "");
    const dataId = typeof req.query["data.id"] === "string" ? req.query["data.id"] : "";
    const signature = Array.isArray(req.headers["x-signature"])
      ? req.headers["x-signature"][0]
      : req.headers["x-signature"];
    const requestId = Array.isArray(req.headers["x-request-id"])
      ? req.headers["x-request-id"][0]
      : req.headers["x-request-id"];
    const adapter = new MercadoPagoAdapter();

    try {
      if (!adapter.verifyWebhook({ signature, requestId }, rawBody, dataId)) {
        res.status(401).json({ error: { code: "invalid_webhook_signature" } });
        return;
      }
      const event = adapter.normalizeWebhook({ requestId }, rawBody, dataId);
      // O webhook pode carregar apenas data.id e nunca é fonte de verdade para
      // status/valor/referência. Tudo é confirmado no endpoint autenticado do PSP.
      const snapshot = await adapter.getPaymentStatus(event.providerPaymentId);
      event.status = snapshot.status;
      event.externalReference = snapshot.externalReference || event.externalReference;
      event.amountMinor = snapshot.amountMinor ?? event.amountMinor;
      event.currency = snapshot.currency || event.currency;
      const db = await getDb();
      if (!db) {
        res.status(503).json({ error: { code: "database_unavailable" } });
        return;
      }
      const existing = await db
        .select({ id: paymentEvents.id, processingStatus: paymentEvents.processingStatus, orderId: paymentEvents.orderId })
        .from(paymentEvents)
        .where(and(eq(paymentEvents.provider, "mercadopago"), eq(paymentEvents.providerEventId, event.providerEventId)))
        .limit(1);
      if (existing.length > 0) {
        if (existing[0].processingStatus === "received" && existing[0].orderId) {
          await fulfillPaidPaymentOrder(existing[0].orderId);
          await db.update(paymentEvents).set({ processingStatus: "processed", processedAt: new Date() }).where(eq(paymentEvents.id, existing[0].id));
        }
        res.status(200).json({ received: true, duplicate: true });
        return;
      }

      const order = event.externalReference
        ? (await db.select().from(paymentOrders).where(eq(paymentOrders.publicReference, event.externalReference)).limit(1))[0]
        : undefined;
      const mismatch = order && (
        (event.amountMinor !== undefined && event.amountMinor !== order.amountMinor) ||
        (event.currency !== undefined && event.currency !== order.currency)
      );
      const nextStatus: PaymentStatus = mismatch ? "failed" : event.status;
      await db.insert(paymentEvents).values({
        provider: "mercadopago",
        providerEventId: event.providerEventId,
        providerPaymentId: event.providerPaymentId,
        orderId: order?.id,
        eventType: event.eventType,
        status: nextStatus,
        payloadHash: event.payloadHash,
        processingStatus: mismatch ? "ignored" : "received",
        errorCode: mismatch ? "order_value_or_currency_mismatch" : null,
        metadataJson: event.metadata,
        processedAt: new Date(),
      });
      if (order && !mismatch && paymentTransitionAllowed(order.status as PaymentStatus, event.status)) {
        await db.update(paymentOrders).set({
          status: event.status,
          providerPaymentId: event.providerPaymentId,
          paidAt: event.status === "paid" ? new Date() : order.paidAt,
          closedAt: ["failed", "cancelled", "refunded", "chargeback"].includes(event.status) ? new Date() : order.closedAt,
          updatedAt: new Date(),
        }).where(eq(paymentOrders.id, order.id));
      }
      if (order && !mismatch && event.status === "paid") {
        await fulfillPaidPaymentOrder(order.id);
      }
      await db.update(paymentEvents).set({ processingStatus: "processed", processedAt: new Date() }).where(
        and(eq(paymentEvents.provider, "mercadopago"), eq(paymentEvents.providerEventId, event.providerEventId))
      );
      // Sempre confirmar recebimento depois de validar e registrar. A emissão de licença
      // permanece em um worker/serviço transacional separado; pending nunca libera acesso.
      res.status(200).json({ received: true });
    } catch (error) {
      console.error("[payments] webhook rejected:", error instanceof Error ? error.message : "unknown error");
      res.status(401).json({ error: { code: "invalid_webhook" } });
    }
  });

  router.get("/openapi.json", (_req, res) => {
    res.json(buildOpenApiDocument(""));
  });

  router.get("/status", async (_req, res) => {
    const platform = await getPlatformState();
    res.json({
      maintenance: platform.maintenance,
      message: platform.message,
      updatedAt: platform.updatedAt,
      time: new Date().toISOString(),
    });
  });

  router.get(
    "/jump",
    wrap(async (req, res) => {
      checkRateLimit(`jump:${req.ip ?? "unknown"}`, 300);
      await sendJumpLink(req, res);
    })
  );

  router.get(
    "/status/:appSlug",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      const [status, platform] = await Promise.all([getEffectiveStatus(app), getPlatformState()]);
      res.json({
        app: { slug: app.slug, name: app.name },
        status,
        global: {
          maintenance: platform.maintenance,
          message: platform.message,
          updatedAt: platform.updatedAt,
        },
      });
    })
  );

  router.get(
    "/admin/app-config",
    wrap(async (req, res) => {
      const key = await requireWriteApiKey(req);
      const environment = environmentFrom(req);
      const config = await getAppButtonConfig(key.appId, environment);
      res.setHeader("Cache-Control", "no-store");
      res.json({
        app: key.app.slug,
        environment,
        ...config,
      });
    })
  );

  router.patch(
    "/admin/app-config",
    wrap(async (req, res) => {
      const key = await requireWriteApiKey(req);
      const body = assertJsonObject(req.body ?? {}, "body");
      const allowed = new Set(["button_text", "button_action"]);
      for (const field of Object.keys(body)) {
        if (!allowed.has(field)) throw badRequest(`Unknown field: ${field}`);
      }
      if (!("button_text" in body) && !("button_action" in body)) {
        throw badRequest("At least one of button_text or button_action is required");
      }

      const environment = environmentFrom(req);
      const current = await getAppButtonConfig(key.appId, environment);
      const config = normalizeAppButtonConfig(body, current);
      const saved = await upsertAppButtonConfig({
        appId: key.appId,
        environment,
        config,
        actor: `api:${key.name}`,
      });
      await logActivity({
        appId: key.appId,
        actor: `api:${key.name}`,
        action: "app-config.button",
        entity: "config",
        entityId: `${environment}/ui.button`,
        meta: { ...saved },
      });

      res.setHeader("Cache-Control", "no-store");
      res.json({
        app: key.app.slug,
        environment,
        ...saved,
      });
    })
  );

  // Leitura pública do botão para o APK. O app não carrega chave de escrita;
  // a rota usa o mesmo controle de `publicRead` das demais rotas de leitura.
  router.get(
    "/apps/:appSlug/app-config",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const environment = environmentFrom(req);
      const config = await getAppButtonConfig(app.id, environment);
      res.setHeader("Cache-Control", "no-store");
      res.json({
        app: app.slug,
        environment,
        ...config,
      });
    })
  );

  // O kill switch global protege todos os endpoints de dados dos apps, não só o
  // runtime. Status, health e OpenAPI continuam acessíveis para diagnóstico.
  router.use(async (req, res, next) => {
    if (
      !req.path.startsWith("/runtime/") &&
      !req.path.startsWith("/apps/") &&
      !req.path.startsWith("/dl/")
    ) {
      next();
      return;
    }
    try {
      const platform = await getPlatformState();
      if (!platform.maintenance) {
        next();
        return;
      }
      res.setHeader("Retry-After", "60");
      res.status(503).json({
        error: { code: "maintenance", message: platform.message },
        maintenance: true,
        updatedAt: platform.updatedAt,
      });
    } catch (error) {
      next(error);
    }
  });

  // Catálogo público consumido pela tela inicial do app. Não exige licença:
  // o cliente precisa consultar os preços antes de comprar uma chave.
  router.get(
    "/config/app-settings",
    wrap(async (req, res) => {
      checkRateLimit(`app-settings:${req.ip ?? "unknown"}`, 120);
      const app = await findAppBySlug("cyber-plague");
      const db = await requireDb();
      const plans = await db
        .select({
          planId: paymentPlans.planId,
          durationDays: paymentPlans.durationDays,
          amountMinor: paymentPlans.amountMinor,
          currency: paymentPlans.currency,
          version: paymentPlans.version,
        })
        .from(paymentPlans)
        .where(and(eq(paymentPlans.appId, app.id), eq(paymentPlans.status, "active")))
        .orderBy(paymentPlans.durationDays);
      const notifications = (await activeAnnouncementsForApp(app.id))
        .filter(row => (row.audienceTagsJson ?? []).length === 0);
      const promotion = notifications[0] ?? null;
      res.setHeader("Cache-Control", "no-store");
      res.json({
        currency: "BRL",
        plans,
        notification: promotion
          ? {
              active: true,
              title: promotion.title,
              message: promotion.body,
              couponCode: promotion.couponCode ?? null,
              dismissible: promotion.dismissible,
              startsAt: promotion.startsAt?.toISOString() ?? null,
              endsAt: promotion.endsAt?.toISOString() ?? null,
            }
          : { active: false, message: "", couponCode: null },
      });
    })
  );

  // Vitrine pública da loja. Não exige API key: é a página que o cliente abre
  // para escolher o plano antes de receber a chave. O kill switch global acima
  // também cobre esta rota.
  router.get(
    "/apps/:appSlug/store",
    wrap(async (req, res) => {
      checkRateLimit(`store:${req.ip ?? "unknown"}`, 120);
      const app = await findAppBySlug(req.params.appSlug);
      const store = await getPublicStore(app);
      res.setHeader("Cache-Control", "no-store");
      res.json(store);
    })
  );

  router.get(
    "/apps/:appSlug/payments/plans",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      const db = await requireDb();
      const plans = await db
        .select({
          planId: paymentPlans.planId,
          durationDays: paymentPlans.durationDays,
          amountMinor: paymentPlans.amountMinor,
          currency: paymentPlans.currency,
          version: paymentPlans.version,
        })
        .from(paymentPlans)
        .where(and(eq(paymentPlans.appId, app.id), eq(paymentPlans.status, "active")))
        .orderBy(paymentPlans.durationDays);
      res.setHeader("Cache-Control", "no-store");
      res.json({ provider: "mercadopago", currency: "BRL", plans });
    })
  );

  router.post(
    "/apps/:appSlug/payments/orders",
    wrap(async (req, res) => {
      checkRateLimit(`payment-order:${req.ip ?? "unknown"}`, 30);
      const app = await findAppBySlug(req.params.appSlug);
      const planId = String(req.body?.planId ?? "").trim();
      if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(planId)) throw badRequest("planId is invalid");
      const payerEmail = typeof req.body?.payerEmail === "string" ? req.body.payerEmail.trim() : undefined;
      if (payerEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(payerEmail)) throw badRequest("payerEmail is invalid");
      const db = await requireDb();
      const plan = (await db
        .select()
        .from(paymentPlans)
        .where(and(eq(paymentPlans.appId, app.id), eq(paymentPlans.planId, planId), eq(paymentPlans.status, "active")))
        .orderBy(paymentPlans.version)
        .limit(1))[0];
      if (!plan || plan.amountMinor <= 0) throw notFound("Payment plan is not configured");
      const publicReference = `pay_${crypto.randomUUID().replace(/-/g, "")}`;
      const notificationUrl = `${originFrom(req)}/api/v1/payments/webhooks/mercadopago`;
      const [inserted] = await db.insert(paymentOrders).values({
        publicReference,
        appId: app.id,
        provider: "mercadopago",
        planId: plan.planId,
        durationDays: plan.durationDays,
        amountMinor: plan.amountMinor,
        currency: "BRL",
        status: "pending",
      });
      const orderId = Number(inserted.insertId);
      const adapter = new MercadoPagoAdapter();
      try {
        const checkout = await adapter.createCheckout({
          orderReference: publicReference,
          planId: plan.planId,
          title: `${app.name} — ${plan.durationDays} dia(s)`,
          amountMinor: plan.amountMinor,
          currency: "BRL",
          notificationUrl,
          payerEmail,
          successUrl: `${originFrom(req)}/payment/success`,
          failureUrl: `${originFrom(req)}/payment/failure`,
          pendingUrl: `${originFrom(req)}/payment/pending`,
        });
        await db.update(paymentOrders).set({ providerCheckoutId: checkout.checkoutId, updatedAt: new Date() }).where(eq(paymentOrders.id, orderId));
        res.status(201).json({ orderReference: publicReference, status: "pending", checkout });
      } catch (error) {
        await db.update(paymentOrders).set({ status: "failed", closedAt: new Date(), updatedAt: new Date() }).where(eq(paymentOrders.id, orderId));
        throw error;
      }
    })
  );

  router.get(
    "/payments/orders/:publicReference",
    wrap(async (req, res) => {
      const reference = String(req.params.publicReference);
      if (!/^pay_[a-f0-9]{32}$/.test(reference)) throw notFound("Payment order not found");
      const db = await requireDb();
      const order = (await db.select().from(paymentOrders).where(eq(paymentOrders.publicReference, reference)).limit(1))[0];
      if (!order) throw notFound("Payment order not found");
      const response: Record<string, unknown> = {
        orderReference: order.publicReference,
        status: order.status,
        planId: order.planId,
        durationDays: order.durationDays,
        amountMinor: order.amountMinor,
        currency: order.currency,
      };
      if (order.status === "fulfilled" && order.licenseId) {
        const license = await getLicense(order.appId, order.licenseId);
        response.licenseKey = license.key;
      }
      res.setHeader("Cache-Control", "no-store");
      res.json(response);
    })
  );

  router.post(
    "/apps/:appSlug/payments/plans",
    wrap(async (req, res) => {
      const key = await requireWriteApiKey(req);
      const app = await findAppBySlug(req.params.appSlug);
      if (key.appId !== app.id) throw forbidden("This API key belongs to a different app");
      const planId = String(req.body?.planId ?? "").trim();
      const durationDays = Number(req.body?.durationDays);
      const amountMinor = Number(req.body?.amountMinor);
      if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(planId)) throw badRequest("planId is invalid");
      if (!Number.isInteger(durationDays) || ![1, 7, 16, 30].includes(durationDays)) throw badRequest("durationDays must be 1, 7, 16 or 30");
      if (!Number.isSafeInteger(amountMinor) || amountMinor <= 0) throw badRequest("amountMinor must be a positive integer");
      const db = await requireDb();
      const latest = (await db.select({ version: paymentPlans.version }).from(paymentPlans).where(and(eq(paymentPlans.appId, app.id), eq(paymentPlans.planId, planId))).orderBy(paymentPlans.version).limit(1))[0];
      const version = (latest?.version ?? 0) + 1;
      await db.update(paymentPlans).set({ status: "archived", updatedAt: new Date() }).where(and(eq(paymentPlans.appId, app.id), eq(paymentPlans.planId, planId), eq(paymentPlans.status, "active")));
      const [inserted] = await db.insert(paymentPlans).values({ appId: app.id, planId, durationDays, amountMinor, currency: "BRL", status: "active", version, createdBy: key.id.toString() });
      res.status(201).json({ id: Number(inserted.insertId), appId: app.id, planId, durationDays, amountMinor, currency: "BRL", version, status: "active" });
    })
  );

  router.get(
    "/runtime/:appSlug",
    wrap(async (req, res) => {
      const preview = req.query.preview === "1" || req.query.preview === "true";
      const platform = await getPlatformState();
      if (platform.maintenance) {
        res.setHeader("Retry-After", "60");
        res.status(503).json({
          error: { code: "maintenance", message: platform.message },
          maintenance: true,
          updatedAt: platform.updatedAt,
        });
        return;
      }
      const { app, key } = await resolveAccess(req, req.params.appSlug, {
        scope: preview ? "preview" : "read",
        allowPublic: !preview,
      });
      const environment = environmentFrom(req);
      const group = typeof req.query.group === "string" ? req.query.group : null;
      const member = typeof req.query.member === "string" ? req.query.member : null;
      const deviceModel =
        typeof req.query.model === "string"
          ? req.query.model
          : typeof req.query.deviceModel === "string"
            ? req.query.deviceModel
            : null;
      const appVersion = typeof req.query.appVersion === "string" ? req.query.appVersion : null;
      const hwid = normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const result = await getRuntimeBundle(app, environment, preview, {
        groupSlug: group,
        memberKey: member,
        deviceModel,
        appVersion,
      });

      const clientEtag = String(req.headers["if-none-match"] ?? "")
        .replace(/^W\//, "")
        .replace(/"/g, "");
      if (clientEtag && clientEtag === result.etag) {
        res.status(304).end();
        return;
      }

      res.setHeader("ETag", `"${result.etag}"`);
      res.setHeader("X-Cyber-Plague-Source", result.source);
      if (result.releaseVersion != null) {
        res.setHeader("X-Cyber-Plague-Version", String(result.releaseVersion));
      }
      res.setHeader("X-Cyber-Plague-Channel", result.bundle.channel);
      if (result.bundle.audience) res.setHeader("X-Cyber-Plague-Group", result.bundle.audience.slug);
      res.setHeader(
        "Cache-Control",
        key ? "private, max-age=0, must-revalidate" : "public, max-age=30, stale-while-revalidate=120"
      );
      res.json(result.bundle);
    })
  );

  /**
   * Runtime capability manifest. The SDK uses stable capability IDs declared
   * here; the engine resolves each ID internally. This endpoint never returns
   * addresses, offsets or executable code.
   */
  router.get(
    "/apps/:appSlug/runtime/manifest",
    wrap(async (req, res) => {
      checkRateLimit(`capabilities:${req.ip ?? "unknown"}`, 240);
      const { app, key, session } = await resolveProtectedRuntimeAccess(
        req,
        req.params.appSlug,
        {
          scope: "read",
          allowSession: true,
          allowPublic: true,
        }
      );
      const manifest = await buildCapabilityManifest(app, {
        platform: queryText(req.query.platform) ?? "android",
        appVersion:
          queryText(req.query.appVersion) ??
          queryText(req.query.version) ??
          null,
        buildId: queryText(req.query.buildId) ?? queryText(req.query.build) ?? null,
        abiVersion: queryText(req.query.abi) ?? queryText(req.query.abiVersion) ?? null,
      });
      res.setHeader("ETag", `"${manifest.manifest.etag}"`);
      res.setHeader("X-Cyber-Plague-Manifest-Version", manifest.manifest.version);
      res.setHeader(
        "Cache-Control",
        key || session ? "private, no-cache" : "public, no-cache"
      );
      if (matchesEtag(req, manifest.manifest.etag)) {
        res.status(304).end();
        return;
      }
      res.json(manifest);
    })
  );

  /**
   * Compatibility telemetry from an installed runtime. Events are deduplicated
   * by the SDK; the API still rate-limits them and never stores raw HWIDs.
   */
  router.post(
    "/apps/:appSlug/runtime/capabilities/events",
    wrap(async (req, res) => {
      checkRateLimit(`capability-events:${req.ip ?? "unknown"}`, 240);
      const { app, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
        allowSession: true,
        allowPublic: false,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const event = normalizeCapabilityEventInput(body);
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const subject = hotfixSubject(hwid, session?.sessionId);
      await recordCapabilityEvent({ appId: app.id, subject, event });
      res.status(202).json({ ok: true });
    })
  );

  /**
   * Signed, declarative app shell. The installed app renders only the
   * allowlisted component/action contract returned here; the API never sends
   * executable code. ETag makes polling cheap and the Ed25519 signature lets
   * the client reject a tampered or truncated payload.
   */
  router.get(
    "/apps/:appSlug/shell",
    wrap(async (req, res) => {
      checkRateLimit(`shell:${req.ip ?? "unknown"}`, 240);
      const { app, key, session } = await resolveProtectedRuntimeAccess(
        req,
        req.params.appSlug,
        {
          scope: "read",
          allowSession: true,
          allowPublic: true,
        }
      );
      const result = await buildPublicShell(app, {
        platform: queryText(req.query.platform),
        appVersion:
          queryText(req.query.appVersion) ?? queryText(req.query.version),
        channel: queryText(req.query.channel),
        shellVersion: queryText(req.query.shellVersion),
      });
      res.setHeader("ETag", `"${result.etag}"`);
      res.setHeader("X-Cyber-Plague-Shell-Version", String(result.version));
      res.setHeader("X-Cyber-Plague-Shell-Source", result.source);
      res.setHeader("X-Cyber-Plague-Key-Id", result.signature.keyId);
      res.setHeader(
        "Cache-Control",
        key || session ? "private, no-cache" : "public, no-cache"
      );
      if (matchesEtag(req, result.etag)) {
        res.status(304).end();
        return;
      }
      res.json(result);
    })
  );

  /** Public Ed25519 key used to verify shell signatures. Pin this in the app. */
  router.get(
    "/apps/:appSlug/shell/key",
    wrap(async (req, res) => {
      checkRateLimit(`shell-key:${req.ip ?? "unknown"}`, 120);
      await findAppBySlug(req.params.appSlug);
      const key = shellKeyInfo();
      if (!key) {
        throw new ApiError(
          503,
          "signing_unavailable",
          "Endpoint signing key is not configured"
        );
      }
      res.setHeader("Cache-Control", "public, max-age=300");
      res.json(key);
    })
  );

  /**
   * Shell telemetry. Events are rate-limited and the subject is a
   * pseudonymous hash; the raw HWID never reaches the database.
   */
  router.post(
    "/apps/:appSlug/shell/events",
    wrap(async (req, res) => {
      checkRateLimit(`shell-events:${req.ip ?? "unknown"}`, 240);
      const { app, session } = await resolveProtectedRuntimeAccess(
        req,
        req.params.appSlug,
        { scope: "write", allowSession: true, allowPublic: false }
      );
      const body = (req.body ?? {}) as Record<string, unknown>;
      const event = normalizeShellEventInput(body);
      const subject = shellEventSubject(
        body.hwid ?? req.headers["x-cyber-plague-hwid"],
        session?.sessionId
      );
      await recordShellEvent({ appId: app.id, subject, event });
      res.status(202).json({ ok: true });
    })
  );

  /**
   * Resilience profile: hardware abstraction, input interpolation, memory
   * shifting plan and mutable delivery policy. The native runtime executes the
   * plan; the API only normalizes and issues the contract.
   */
  router.get(
    "/apps/:appSlug/resilience",
    wrap(async (req, res) => {
      checkRateLimit(`resilience:${req.ip ?? "unknown"}`, 240);
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const metadata: Record<string, unknown> = {};
      for (const key of ["ramMb", "cpuCores", "refreshRate"] as const) {
        const raw = queryText(req.query[key]);
        if (raw !== null) metadata[key] = Number(raw);
      }
      const profile = buildResilienceProfile({
        hwid: queryText(req.query.hwid) ?? req.headers["x-cyber-plague-hwid"],
        deviceModel: queryText(req.query.model) ?? queryText(req.query.deviceModel),
        manufacturer: queryText(req.query.manufacturer),
        osName: queryText(req.query.osName),
        osVersion: queryText(req.query.osVersion),
        platform: queryText(req.query.platform),
        screen: queryText(req.query.screen),
        metadata,
        inputRate: Number(queryText(req.query.inputRate) ?? 0),
        frameTimeMs: Number(queryText(req.query.frameTimeMs) ?? 0),
        jitterMs: Number(queryText(req.query.jitterMs) ?? 0),
      });
      res.setHeader("Cache-Control", "private, no-store, max-age=0, must-revalidate");
      res.setHeader("X-Cyber-Plague-Resilience-Version", "1");
      res.setHeader("Vary", "x-cyber-plague-hwid");
      res.json({
        app: { slug: app.slug, name: app.name },
        ...profile,
      });
    })
  );

  router.get(
    "/apps/:appSlug",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const [configCount] = await db
        .select({ count: sql<number>`count(*)` })
        .from(collections)
        .where(eq(collections.appId, app.id));

      res.json({
        slug: app.slug,
        name: app.name,
        description: app.description,
        publicRead: app.publicRead,
        collections: Number(configCount?.count ?? 0),
        createdAt: app.createdAt.toISOString(),
      });
    })
  );

  router.patch(
    "/apps/:appSlug/status",
    wrap(async (req, res) => {
      const db = await requireDb();
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = req.body as Record<string, unknown>;
      const state = body.state;
      if (state !== "operational" && state !== "maintenance" && state !== "degraded") {
        throw badRequest('state must be "operational", "maintenance" or "degraded"');
      }
      const message =
        typeof body.message === "string" ? body.message.trim().slice(0, 255) : app.statusMessage;

      await db
        .update(apps)
        .set({
          systemStatus: state,
          statusMessage: message || null,
          statusUpdatedAt: new Date(),
        })
        .where(eq(apps.id, app.id));

      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "app.status",
        entity: "app",
        entityId: app.slug,
        meta: { state, message },
      });

      res.json({ ok: true, state, message: message || null });
    })
  );

  /**
   * Signed identity: live copy, splash art and support links. The app pins the
   * Ed25519 public key and verifies `signature` before applying the payload.
   */
  router.get(
    "/apps/:appSlug/identity",
    wrap(async (req, res) => {
      checkRateLimit(`identity:${req.ip ?? "unknown"}`, 180);
      const app = await findAppBySlug(req.params.appSlug);
      const identity = await getAppIdentity(app);
      const security = await getSecurity(app.id);
      const signed = signAppIdentity(app, identity, identityUpdatePolicy(security));
      res.setHeader("ETag", `"${signed.etag}"`);
      res.setHeader("X-Cyber-Plague-Identity-Version", String(signed.version));
      res.setHeader("X-Cyber-Plague-Identity-Key-Id", signed.keyId);
      res.setHeader("Cache-Control", "public, no-cache");
      if (matchesEtag(req, signed.etag)) {
        res.status(304).end();
        return;
      }
      res.json(signed);
    })
  );
  router.get(
    "/apps/:appSlug/identity/key",
    wrap(async (_req, res) => {
      res.setHeader("Cache-Control", "public, max-age=3600");
      res.json(publicIdentityKey());
    })
  );
  /** Update splash state. `version` (or `appVersion`) is the installed build. */
  router.get(
    "/apps/:appSlug/update",
    wrap(async (req, res) => {
      checkRateLimit(`update:${req.ip ?? "unknown"}`, 240);
      const app = await findAppBySlug(req.params.appSlug);
      const security = await getSecurity(app.id);
      const version = queryText(req.query.version) ?? queryText(req.query.appVersion);
      const update = appUpdateState(security, version);
      const etag = crypto
        .createHash("sha1")
        .update(JSON.stringify({ app: app.slug, update }))
        .digest("hex")
        .slice(0, 20);
      res.setHeader("ETag", `"${etag}"`);
      res.setHeader("X-Cyber-Plague-Update-Version", update.latestVersion ?? "");
      res.setHeader("Cache-Control", "public, no-cache");
      if (matchesEtag(req, etag)) {
        res.status(304).end();
        return;
      }
      res.json({
        app: { slug: app.slug, name: app.name },
        ...update,
        etag,
      });
    })
  );
  /**
   * Version kill switch. Public and cheap: the SDK calls it before loading the
   * runtime so an obsolete build never reaches the engine. The response is
   * signed so a tampered cache cannot silently unblock a build.
   */
  router.get(
    "/apps/:appSlug/version-policy",
    wrap(async (req, res) => {
      checkRateLimit(`version-policy:${req.ip ?? "unknown"}`, 240);
      const app = await findAppBySlug(req.params.appSlug);
      const policy = await resolveVersionPolicy({
        appId: app.id,
        version:
          queryText(req.query.version) ??
          queryText(req.query.appVersion) ??
          queryText(req.query.build) ??
          "0",
        platform: queryText(req.query.platform) ?? "android",
        channel: queryText(req.query.channel) ?? "stable",
      });
      const signature = signProtectionPayload({
        type: "cyberplague.version-policy",
        app: app.slug,
        ...policy,
      });
      res.setHeader("Cache-Control", "no-cache, private");
      res.json({ app: { slug: app.slug, name: app.name }, policy, signature });
    })
  );
  /**
   * License activation. Keys are hashed for lookup and encrypted at rest; the
   * raw HWID is HMACed before it reaches the database.
   */
  router.post(
    "/apps/:appSlug/licenses/activate",
    wrap(async (req, res) => {
      checkRateLimit(`license-activate:${req.ip ?? "unknown"}`, 60);
      const app = await findAppBySlug(req.params.appSlug);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const device =
        body.device && typeof body.device === "object"
          ? (body.device as Record<string, unknown>)
          : {};
      const hwid = normalizeHwid(body.hwid ?? device.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const result = await activateLicense(app, {
        key: licenseKeyFromRequest(req, body) ?? "",
        hwid,
        deviceLabel:
          typeof body.deviceLabel === "string"
            ? body.deviceLabel
            : typeof device.label === "string"
              ? device.label
              : null,
        model:
          typeof body.model === "string"
            ? body.model
            : typeof device.model === "string"
              ? device.model
              : null,
        manufacturer:
          typeof body.manufacturer === "string"
            ? body.manufacturer
            : typeof device.manufacturer === "string"
              ? device.manufacturer
              : null,
        osVersion:
          typeof body.osVersion === "string"
            ? body.osVersion
            : typeof device.osVersion === "string"
              ? device.osVersion
              : null,
        appVersion:
          typeof body.appVersion === "string"
            ? body.appVersion
            : typeof device.appVersion === "string"
              ? device.appVersion
              : null,
        metadata:
          body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
            ? (body.metadata as Record<string, unknown>)
            : null,
      });
      const proof = buildLicenseProof(app, hwid, {
        id: result.license.id,
        status: result.license.status,
        expiresAt: result.license.expiresAt,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ ...result, proof });
    })
  );
  router.post(
    "/apps/:appSlug/licenses/validate",
    wrap(async (req, res) => {
      checkRateLimit(`license-validate:${req.ip ?? "unknown"}`, 180);
      const app = await findAppBySlug(req.params.appSlug);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const key = licenseKeyFromRequest(req, body);
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const result = await validateLicense(app, key ?? "", hwid);
      const proof =
        result.valid && result.license
          ? buildLicenseProof(app, hwid, {
              id: result.license.id,
              status: result.license.status,
              expiresAt: result.license.expiresAt,
            })
          : null;
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ ...result, proof });
    })
  );
  router.post(
    "/apps/:appSlug/licenses/deactivate",
    wrap(async (req, res) => {
      checkRateLimit(`license-deactivate:${req.ip ?? "unknown"}`, 60);
      const app = await findAppBySlug(req.params.appSlug);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const key = licenseKeyFromRequest(req, body);
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (!key) throw badRequest("license key is required");
      const result = await deactivateLicense(app, key, hwid);
      res.setHeader("Cache-Control", "private, no-store");
      res.json(result);
    })
  );

  router.get(
    "/apps/:appSlug/groups",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const groups = await listAudienceGroups(app.id);
      res.json({
        groups: groups.map(group => ({
          slug: group.slug,
          name: group.name,
          description: group.description,
          channel: group.channel,
          priority: group.priority,
          isDefault: group.isDefault,
          members: group.memberCount,
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/groups/:groupSlug/members",
    wrap(async (req, res) => {
      const db = await requireDb();
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const groupRows = await db
        .select()
        .from(audienceGroups)
        .where(and(eq(audienceGroups.appId, app.id), eq(audienceGroups.slug, req.params.groupSlug)))
        .limit(1);
      if (groupRows.length === 0) throw notFound(`Group "${req.params.groupSlug}" not found`);
      const body = req.body as Record<string, unknown>;
      const memberKey = normalizeMemberKey(typeof body.memberKey === "string" ? body.memberKey : "");
      if (!memberKey) throw badRequest("memberKey is required");
      const label = typeof body.label === "string" ? body.label.trim().slice(0, 120) : null;
      await db
        .insert(audienceMembers)
        .values({ groupId: groupRows[0].id, memberKey, label })
        .onDuplicateKeyUpdate({ set: { label } });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "group.member.add",
        entity: "group",
        entityId: `${req.params.groupSlug}:${memberKey}`,
      });
      res.status(201).json({ ok: true, memberKey, group: req.params.groupSlug });
    })
  );

  router.delete(
    "/apps/:appSlug/groups/:groupSlug/members/:memberKey",
    wrap(async (req, res) => {
      const db = await requireDb();
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const groupRows = await db
        .select()
        .from(audienceGroups)
        .where(and(eq(audienceGroups.appId, app.id), eq(audienceGroups.slug, req.params.groupSlug)))
        .limit(1);
      if (groupRows.length === 0) throw notFound(`Group "${req.params.groupSlug}" not found`);
      await db
        .delete(audienceMembers)
        .where(
          and(
            eq(audienceMembers.groupId, groupRows[0].id),
            eq(audienceMembers.memberKey, normalizeMemberKey(req.params.memberKey))
          )
        );
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "group.member.remove",
        entity: "group",
        entityId: `${req.params.groupSlug}:${req.params.memberKey}`,
      });
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/asset-endpoints",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const endpoints = await listAssetEndpoints(app.id, true);
      res.json({
        endpoints: endpoints.map(endpoint => ({
          name: endpoint.name,
          url: endpoint.baseUrl,
          priority: endpoint.priority,
          enabled: endpoint.enabled,
          scope: endpoint.appId ? "app" : "global",
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/telemetry/device",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      checkRateLimit(`telemetry:${req.ip ?? "unknown"}`, 60);
      await recordDevice(app, req.body as Record<string, unknown>, {
        ip: req.ip,
        userAgent: req.headers["user-agent"],
      });
      res.status(202).json({ ok: true });
    })
  );

  router.post(
    "/apps/:appSlug/heartbeat",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      checkRateLimit(`heartbeat:${req.ip ?? "unknown"}`, 240);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const security = await getSecurity(app.id);
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (phase1RuntimeEnforced()) {
        await assertRuntimeBuildAllowlisted({
          appId: app.id,
          packageName: body.packageName ?? req.headers["x-cyber-plague-package"],
          apkCertSha256: body.apkCertSha256 ?? req.headers["x-cyber-plague-cert"],
          versionCode: body.versionCode ?? req.headers["x-cyber-plague-version-code"],
        });
      }
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        res.status(403).json({
          ok: false,
          error: {
            code: "hwid_banned",
            message: localizeApiMessage("This device is banned"),
          },
        });
        return;
      }

      const update = appUpdateState(
        security,
        typeof body.appVersion === "string" ? body.appVersion : null
      );
      if (update.required) {
        res.setHeader("Retry-After", "60");
        res.status(426).json({
          ok: false,
          error: { code: "force_update", message: update.forceMessage },
          update,
        });
        return;
      }

      const license = security.licenseRequired
        ? await assertLicenseForHeartbeat(
            app,
            licenseKeyFromRequest(req, body),
            hwid
          )
        : null;

      const session = issueSessionToken(app, security, hwid || null);
      const status = await getEffectiveStatus(app);
      res.json({
        ok: true,
        enabled: security.heartbeatEnabled,
        interval: session.interval,
        grace: security.heartbeatGraceSec,
        token: session.token,
        expiresAt: session.expiresAt,
        serverTime: new Date().toISOString(),
        status,
        update,
        licenseRequired: security.licenseRequired,
        license,
      });
    })
  );

  /**
   * Chat da comunidade. A leitura e a escrita exigem uma sessão de runtime
   * válida (ou uma API key com o escopo correspondente); o autor é sempre um
   * pseudônimo derivado do HWID, nunca o HWID bruto.
   */
  router.get(
    "/apps/:appSlug/chat/messages",
    wrap(async (req, res) => {
      checkRateLimit(`community-list:${req.ip ?? "unknown"}`, 180);
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
        allowPublic: false,
        requireBuildAllowlist: true,
      });
      const messages = await listCommunityMessages(app.id, 100);
      res.setHeader("Cache-Control", "no-store");
      res.json({ messages });
    })
  );

  router.post(
    "/apps/:appSlug/chat/messages",
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const { app, session } = await resolveProtectedRuntimeAccess(
        req,
        req.params.appSlug,
        { scope: "write", allowSession: true, allowPublic: false, requireBuildAllowlist: true }
      );
      const hwid = normalizeHwid(
        session?.hwid ?? body.hwid ?? req.headers["x-cyber-plague-hwid"]
      );
      checkRateLimit(`community-post:${app.id}:${communityAuthorId(hwid)}`, 20);
      const message = await createCommunityMessage({
        appId: app.id,
        hwid,
        body: body.body,
        audio: body.audio,
      });
      res.status(201).json({ ok: true, message });
    })
  );

  /** Sugestão opcional: PII e linguagem proibida são filtradas antes do Gemini. */
  router.post(
    "/apps/:appSlug/chat/auto-reply",
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
        allowSession: true,
        allowPublic: false,
        requireBuildAllowlist: true,
      });
      checkRateLimit(`community-auto-reply:${app.id}:${req.ip ?? "unknown"}`, 20);
      const security = await getSecurity(app.id);
      const apiKey = await readSecretValue(app, security, "GEMINI_API_KEY");
      const model = await readSecretValue(app, security, "GEMINI_MODEL");
      const result = await generateSafeAutoReply({
        body: body.body,
        apiKey: apiKey ?? undefined,
        model: model ?? undefined,
      });
      res.setHeader("Cache-Control", "no-store");
      res.json({ ok: true, result });
    })
  );

  /**
   * Áudio do chat. A sessão pode vir pelo header ou por `?session=` porque o
   * elemento <audio> do WebView não permite cabeçalhos customizados.
   */
  router.get(
    "/apps/:appSlug/chat/audio/:audioId",
    wrap(async (req, res) => {
      checkRateLimit(`community-audio:${req.ip ?? "unknown"}`, 180);
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
        allowPublic: false,
        sessionToken: sessionTokenFromRequest(req),
        requireBuildAllowlist: true,
      });
      const audio = await getCommunityAudio(app.id, String(req.params.audioId ?? ""));
      res.setHeader("Content-Type", audio.mime);
      res.setHeader("Content-Length", String(audio.buffer.length));
      res.setHeader("Cache-Control", "private, max-age=3600");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Content-Disposition", "inline");
      res.end(audio.buffer);
    })
  );

  router.post(
    "/apps/:appSlug/chat/messages/:messageId/reports",
    wrap(async (req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const { app, session } = await resolveProtectedRuntimeAccess(
        req,
        req.params.appSlug,
        { scope: "write", allowSession: true, allowPublic: false, requireBuildAllowlist: true }
      );
      const messageId = String(req.params.messageId ?? "").trim();
      if (!/^msg_[a-f0-9]{24}$/.test(messageId)) {
        throw badRequest("Identificador de mensagem inválido.");
      }
      const hwid = normalizeHwid(
        session?.hwid ?? body.hwid ?? req.headers["x-cyber-plague-hwid"]
      );
      checkRateLimit(`community-report:${app.id}:${communityAuthorId(hwid)}`, 30);
      const result = await reportCommunityMessage({
        appId: app.id,
        messageId,
        hwid,
        reason: body.reason,
      });
      res.status(202).json(result);
    })
  );

  /**
   * Broadcasts usam a tabela de anúncios já existente. O cliente faz polling
   * deste endpoint e transforma o retorno em banner global; `all_clear` remove
   * um banner antigo quando não há anúncio ativo.
   */
  router.get(
    "/apps/:appSlug/broadcasts/poll",
    wrap(async (req, res) => {
      checkRateLimit(`community-broadcasts:${req.ip ?? "unknown"}`, 240);
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
        allowPublic: true,
      });
      const rows = await listAnnouncements(app.id);
      const now = Date.now();
      const events = rows
        .filter(
          row =>
            row.active &&
            (!row.startsAt || row.startsAt.getTime() <= now) &&
            (!row.endsAt || row.endsAt.getTime() >= now)
        )
        .map(row => ({
          id: `announcement:${row.id}`,
          title: row.title,
          body: row.body,
          severity: row.severity,
          created_at: row.createdAt.toISOString(),
          incident_id: null,
          action: null,
        }));
      if (events.length === 0) {
        events.push({
          id: "all-clear",
          title: "Tudo certo",
          body: "",
          severity: "info",
          created_at: new Date().toISOString(),
          incident_id: null,
          action: null,
          all_clear: true,
        } as (typeof events)[number]);
      }
      res.setHeader("Cache-Control", "no-store");
      res.json({ events });
    })
  );

  /** Moderação: lista mensagens (inclusive ocultas) e denúncias. */
  router.get(
    "/apps/:appSlug/community/messages",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const messages = await listCommunityMessages(app.id, 200, true);
      res.setHeader("Cache-Control", "no-store");
      res.json({ messages });
    })
  );

  router.get(
    "/apps/:appSlug/community/reports",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const messages = await listCommunityReports(app.id);
      res.setHeader("Cache-Control", "no-store");
      res.json({ messages });
    })
  );

  router.patch(
    "/apps/:appSlug/community/messages/:messageId",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const messageId = String(req.params.messageId ?? "").trim();
      if (!/^msg_[a-f0-9]{24}$/.test(messageId)) {
        throw badRequest("Identificador de mensagem inválido.");
      }
      if (body.status !== "visible" && body.status !== "hidden") {
        throw badRequest("status deve ser visible ou hidden.");
      }
      const result = await setCommunityMessageStatus(app.id, messageId, body.status);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "community.message.status",
        entity: "community_message",
        entityId: messageId,
      });
      res.json(result);
    })
  );

  router.get(
    "/apps/:appSlug/constants",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const environment = environmentFrom(req);
      const resolved = await resolveConstants(app.id, environment);
      const clientEtag = String(req.headers["if-none-match"] ?? "")
        .replace(/^W\//, "")
        .replace(/"/g, "");
      if (clientEtag && clientEtag === resolved.revision) {
        res.status(304).end();
        return;
      }
      res.setHeader("ETag", `"${resolved.revision}"`);
      res.setHeader("X-Cyber-Plague-Constants-Revision", resolved.revision);
      res.setHeader(
        "Cache-Control",
        key ? "private, max-age=0, must-revalidate" : "public, max-age=30, stale-while-revalidate=120"
      );
      res.json({
        app: { slug: app.slug, name: app.name },
        environment,
        ...resolved,
        etag: resolved.revision,
      });
    })
  );

  router.get(
    "/apps/:appSlug/constants/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const environment = environmentFrom(req);
      const rows = await listConstants(app.id, environment, true);
      const row = rows.find(item => item.key === normalizeConstantKey(req.params.key));
      if (!row || (!row.enabled && !keyCanManage(key))) {
        throw notFound(`Constant "${req.params.key}" not found`);
      }
      res.setHeader("Cache-Control", "private, no-store");
      res.json({
        key: row.key,
        value: row.valueJson,
        type: row.valueType,
        description: row.description,
        version: row.version,
        enabled: row.enabled,
        updatedAt: row.updatedAt.toISOString(),
      });
    })
  );

  router.put(
    "/apps/:appSlug/constants/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const environment = environmentFrom(req);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const row = await upsertConstant({
        appId: app.id,
        environment,
        key: req.params.key,
        value: body.value,
        valueType:
          body.valueType === "string" ||
          body.valueType === "number" ||
          body.valueType === "boolean" ||
          body.valueType === "json"
            ? body.valueType
            : undefined,
        description:
          body.description === null
            ? null
            : typeof body.description === "string"
              ? body.description
              : undefined,
        enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
        actor: `api:${key?.name ?? "key"}`,
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "constant.upsert",
        entity: "constant",
        entityId: `${environment}/${row.key}`,
        meta: { version: row.version, type: row.valueType },
      });
      res.json({
        key: row.key,
        value: row.valueJson,
        type: row.valueType,
        version: row.version,
        enabled: row.enabled,
      });
    })
  );

  router.delete(
    "/apps/:appSlug/constants/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const environment = environmentFrom(req);
      await removeConstant(app.id, environment, req.params.key);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "constant.delete",
        entity: "constant",
        entityId: `${environment}/${normalizeConstantKey(req.params.key)}`,
      });
      res.status(204).end();
    })
  );

  router.post(
    "/apps/:appSlug/vault/open",
    wrap(async (req, res) => {
      checkRateLimit(`vault:${req.ip ?? "unknown"}`, 120);
      const { app } = await resolveAccess(req, req.params.appSlug, {
        scope: "read",
        allowPublic: false,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const session = issueSessionToken(app, security, hwid || null, 3600);
      const payload = await vaultPayloadForSession(app, security, session.sessionKey);
      res.setHeader("Cache-Control", "private, no-store");
      res.json({
        app: { slug: app.slug, name: app.name },
        token: session.token,
        expiresAt: session.expiresAt,
        interval: 3600,
        ...payload,
      });
    })
  );

  router.get(
    "/apps/:appSlug/organic",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const security = await getSecurity(app.id);
      const hwid = normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const member =
        typeof req.query.member === "string" ? normalizeMemberKey(req.query.member) : "";
      const identity =
        hwid ||
        member ||
        `ip:${crypto.createHash("sha256").update(req.ip ?? "unknown").digest("hex").slice(0, 24)}`;
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const snapshot = await getOrganicSnapshot(app.id, identity);
      const clientEtag = String(req.headers["if-none-match"] ?? "")
        .replace(/^W\//, "")
        .replace(/"/g, "");
      if (clientEtag && clientEtag === snapshot.revision) {
        res.status(304).end();
        return;
      }
      res.setHeader("ETag", `"${snapshot.revision}"`);
      res.setHeader("X-Cyber-Plague-Subject", snapshot.subject);
      res.setHeader("Cache-Control", "private, max-age=0, must-revalidate");
      res.json({
        app: { slug: app.slug, name: app.name },
        ...snapshot,
        etag: snapshot.revision,
      });
    })
  );

  router.get(
    "/apps/:appSlug/organic/variables",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const rows = await listOrganicVariables(app.id, true);
      res.json({
        variables: rows.map(row => ({
          ...row,
          createdAt: row.createdAt.toISOString(),
          updatedAt: row.updatedAt.toISOString(),
        })),
      });
    })
  );

  router.put(
    "/apps/:appSlug/organic/variables/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const distribution =
        body.distribution === "normal"
          ? "normal"
          : body.distribution === "uniform"
            ? "uniform"
            : undefined;
      if (body.distribution !== undefined && !distribution) {
        throw badRequest('distribution must be "uniform" or "normal"');
      }
      const row = await upsertOrganicVariable({
        appId: app.id,
        key: req.params.key,
        name: typeof body.name === "string" ? body.name : undefined,
        description:
          body.description === null
            ? null
            : typeof body.description === "string"
              ? body.description
              : undefined,
        baseValue: Number(body.baseValue),
        minValue: Number(body.minValue),
        maxValue: Number(body.maxValue),
        intensity: body.intensity === undefined ? undefined : Number(body.intensity),
        distribution,
        smoothing: body.smoothing === undefined ? undefined : Number(body.smoothing),
        precision: body.precision === undefined ? undefined : Number(body.precision),
        refreshSec: body.refreshSec === undefined ? undefined : Number(body.refreshSec),
        enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
        actor: `api:${key?.name ?? "key"}`,
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "organic.upsert",
        entity: "organic",
        entityId: row.key,
        meta: { version: row.version },
      });
      res.json(row);
    })
  );

  router.delete(
    "/apps/:appSlug/organic/variables/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      await removeOrganicVariable(app.id, req.params.key);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "organic.delete",
        entity: "organic",
        entityId: normalizeOrganicKey(req.params.key),
      });
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/shadow",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const [config, baseline, snapshots] = await Promise.all([
        getShadowConfig(app.id),
        getBaselineSnapshot(app.id),
        listShadowSnapshots(app.id, 20),
      ]);
      res.setHeader("Cache-Control", "private, no-store");
      res.json({
        app: { slug: app.slug, name: app.name },
        config,
        baseline: baseline ? snapshotMeta(baseline) : null,
        snapshots,
      });
    })
  );

  router.put(
    "/apps/:appSlug/shadow/config",
    wrap(async (req, res) => {
      const { app, key } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const config = await updateShadowConfig(app.id, {
        enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
        autoSnapshot: typeof body.autoSnapshot === "boolean" ? body.autoSnapshot : undefined,
        captureOnOpen: typeof body.captureOnOpen === "boolean" ? body.captureOnOpen : undefined,
        intervalSec: typeof body.intervalSec === "number" ? body.intervalSec : undefined,
        maxRegions: typeof body.maxRegions === "number" ? body.maxRegions : undefined,
        maxBytes: typeof body.maxBytes === "number" ? body.maxBytes : undefined,
        restoreMode:
          body.restoreMode === "manual" || body.restoreMode === "auto" || body.restoreMode === "safe"
            ? body.restoreMode
            : undefined,
        conflictPolicy:
          body.conflictPolicy === "prefer_baseline" ||
          body.conflictPolicy === "prefer_current" ||
          body.conflictPolicy === "manual"
            ? body.conflictPolicy
            : undefined,
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "shadow.config",
        entity: "shadow",
        entityId: String(app.id),
      });
      res.json(config);
    })
  );

  router.post(
    "/apps/:appSlug/shadow/open",
    wrap(async (req, res) => {
      const { app, key, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"] ?? session?.hwid);
      if (session?.hwid && hwid && normalizeHwid(session.hwid) !== hwid) {
        throw forbidden("Runtime session does not match this HWID");
      }
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const member = typeof body.member === "string" ? body.member : null;
      const opened = await openShadowState(app, hwid || null, member);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "shadow.open",
        entity: "shadow",
        entityId: String(app.id),
        meta: { hwid: hwid ? "provided" : "none", enabled: opened.config.enabled },
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ app: { slug: app.slug, name: app.name }, ...opened });
    })
  );

  router.post(
    "/apps/:appSlug/shadow/snapshot",
    wrap(async (req, res) => {
      const { app, key, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"] ?? session?.hwid);
      if (session?.hwid && hwid && normalizeHwid(session.hwid) !== hwid) {
        throw forbidden("Runtime session does not match this HWID");
      }
      if (!hwid) throw badRequest("hwid is required");
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const subject = shadowSubject(app.id, hwid, typeof body.member === "string" ? body.member : null);
      const regions = Array.isArray(body.regions) ? body.regions : [];
      if (regions.length === 0) throw badRequest("regions is required");
      const snapshot = await createShadowSnapshot({
        app,
        security,
        subject,
        label: typeof body.label === "string" ? body.label : undefined,
        regions: regions as Array<{
          name: string;
          size: number;
          sha256: string;
          dataBase64?: string;
        }>,
        actor: key ? `api:${key.name}` : "runtime-session",
        setBaseline: body.setBaseline === true,
      });
      await logActivity({
        appId: app.id,
        actor: key ? `api:${key.name}` : "runtime-session",
        action: "shadow.snapshot",
        entity: "shadowSnapshot",
        entityId: String(snapshot.id),
        meta: { regions: snapshot.regionCount, bytes: snapshot.totalBytes, status: snapshot.status },
      });
      res.status(201).json(snapshot);
    })
  );

  router.post(
    "/apps/:appSlug/shadow/validate",
    wrap(async (req, res) => {
      const { app, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"] ?? session?.hwid);
      if (session?.hwid && hwid && normalizeHwid(session.hwid) !== hwid) {
        throw forbidden("Runtime session does not match this HWID");
      }
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const regions = Array.isArray(body.regions) ? body.regions : [];
      if (regions.length === 0) throw badRequest("regions is required");
      const subject = shadowSubject(
        app.id,
        hwid,
        typeof body.member === "string" ? body.member : null
      );
      const validation = await validateShadowState(
        app.id,
        regions as Array<{ name: string; size: number; sha256: string }>,
        subject
      );
      res.setHeader("Cache-Control", "private, no-store");
      res.json(validation);
    })
  );

  router.post(
    "/apps/:appSlug/shadow/restore",
    wrap(async (req, res) => {
      const { app, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"] ?? session?.hwid);
      if (session?.hwid && hwid && normalizeHwid(session.hwid) !== hwid) {
        throw forbidden("Runtime session does not match this HWID");
      }
      if (!hwid) throw badRequest("hwid is required");
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const subject = shadowSubject(app.id, hwid, typeof body.member === "string" ? body.member : null);
      const requestedId = Number(body.snapshotId);
      const snapshot =
        Number.isInteger(requestedId) && requestedId > 0
          ? await getShadowSnapshot(app.id, requestedId)
          : await getBaselineSnapshot(app.id, subject);
      if (!snapshot) throw notFound("No baseline snapshot is available for this device");
      if (snapshot.subject !== subject) {
        throw forbidden("This snapshot belongs to another device");
      }
      const restored = await restoreShadowSnapshot(app, security, snapshot, hwid || null);
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ app: { slug: app.slug, name: app.name }, ...restored });
    })
  );

  router.get(
    "/apps/:appSlug/shadow/snapshots",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ snapshots: await listShadowSnapshots(app.id, 100) });
    })
  );

  router.delete(
    "/apps/:appSlug/shadow/snapshots/:id",
    wrap(async (req, res) => {
      const { app, key } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
      });
      const id = Number(req.params.id);
      if (!Number.isInteger(id) || id <= 0) throw badRequest("Invalid snapshot id");
      await removeShadowSnapshot(app.id, id);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "shadow.delete",
        entity: "shadowSnapshot",
        entityId: String(id),
      });
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/shield",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
      });
      const [config, sessions, sessions24h] = await Promise.all([
        getShieldConfig(app.id),
        listShieldSessions(app.id, 20),
        countRecentShieldSessions(app.id),
      ]);
      res.setHeader("Cache-Control", "private, no-store");
      res.json({
        app: { slug: app.slug, name: app.name },
        config: publicShieldConfig(config),
        hal: shieldHalPolicy(config),
        sessions,
        stats: { sessions24h },
      });
    })
  );

  router.put(
    "/apps/:appSlug/shield/config",
    wrap(async (req, res) => {
      const { app, key } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const config = await updateShieldConfig(app.id, {
        enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
        sessionTtlSec: typeof body.sessionTtlSec === "number" ? body.sessionTtlSec : undefined,
        challengeEnabled:
          typeof body.challengeEnabled === "boolean" ? body.challengeEnabled : undefined,
        challengeIntervalSec:
          typeof body.challengeIntervalSec === "number" ? body.challengeIntervalSec : undefined,
        challengeTtlSec:
          typeof body.challengeTtlSec === "number" ? body.challengeTtlSec : undefined,
        maxChallengeFailures:
          typeof body.maxChallengeFailures === "number" ? body.maxChallengeFailures : undefined,
        blockOnDebugger:
          typeof body.blockOnDebugger === "boolean" ? body.blockOnDebugger : undefined,
        blockOnHook: typeof body.blockOnHook === "boolean" ? body.blockOnHook : undefined,
        blockOnEmulator:
          typeof body.blockOnEmulator === "boolean" ? body.blockOnEmulator : undefined,
        riskThreshold: typeof body.riskThreshold === "number" ? body.riskThreshold : undefined,
        responseEncryption:
          typeof body.responseEncryption === "boolean" ? body.responseEncryption : undefined,
        keepaliveSec: typeof body.keepaliveSec === "number" ? body.keepaliveSec : undefined,
        assetGrantRequired:
          typeof body.assetGrantRequired === "boolean" ? body.assetGrantRequired : undefined,
        grantTtlSec: typeof body.grantTtlSec === "number" ? body.grantTtlSec : undefined,
        vmEnabled: typeof body.vmEnabled === "boolean" ? body.vmEnabled : undefined,
        halEnabled: typeof body.halEnabled === "boolean" ? body.halEnabled : undefined,
        behaviorSync: typeof body.behaviorSync === "boolean" ? body.behaviorSync : undefined,
        offProcessEnabled:
          typeof body.offProcessEnabled === "boolean" ? body.offProcessEnabled : undefined,
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "shield.config",
        entity: "shield",
        entityId: String(app.id),
      });
      res.json(publicShieldConfig(config));
    })
  );

  router.post(
    "/apps/:appSlug/shield/session",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`shield:${req.ip ?? "unknown"}`, 60);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (!hwid) throw badRequest("hwid is required");
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      if (security.licenseRequired) {
        await assertLicenseForHeartbeat(app, licenseKeyFromRequest(req, body), hwid);
      }
      const created = await createShieldSession({
        app,
        security,
        hwid,
        member: typeof body.member === "string" ? body.member : null,
        signals:
          body.signals && typeof body.signals === "object"
            ? (body.signals as Record<string, unknown>)
            : undefined,
        actor: "runtime",
      });
      const appVersion = typeof body.appVersion === "string" ? body.appVersion : null;
      const update = appUpdateState(security, appVersion);
      await logActivity({
        appId: app.id,
        actor: "runtime",
        action: "shield.session",
        entity: "shieldSession",
        entityId: created.sessionId,
        meta: { risk: created.risk, reasons: created.reasons },
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ app: { slug: app.slug, name: app.name }, ...created, update });
    })
  );

  router.post(
    "/apps/:appSlug/shield/challenge",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(req.headers["x-cyber-plague-hwid"]),
      });
      const challenge = await issueShieldChallenge({
        app,
        session: resolved.session,
        config: resolved.config,
      });
      sendShieldJson(req, res, app, resolved.payload, resolved.config, challenge);
    })
  );

  router.post(
    "/apps/:appSlug/shield/challenge/verify",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]),
      });
      const verified = await verifyShieldChallenge({
        app,
        security,
        session: resolved.session,
        payload: resolved.payload,
        config: resolved.config,
        challengeId: String(body.challengeId ?? ""),
        proof: String(body.proof ?? ""),
        signals:
          body.signals && typeof body.signals === "object"
            ? (body.signals as Record<string, unknown>)
            : undefined,
      });
      sendShieldJson(req, res, app, resolved.payload, resolved.config, verified);
    })
  );

  router.post(
    "/apps/:appSlug/shield/keepalive",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(req.headers["x-cyber-plague-hwid"]),
      });
      const renewed = await renewShieldSession({
        app,
        security,
        session: resolved.session,
        config: resolved.config,
      });
      sendShieldJson(req, res, app, resolved.payload, resolved.config, renewed);
    })
  );

  router.post(
    "/apps/:appSlug/trust/anchor/challenge",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`trust:anchor-challenge:${req.ip ?? "unknown"}`, 60);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const challenge = await issueTrustAnchorChallenge({
        app,
        hwid: body.hwid ?? req.headers["x-cyber-plague-hwid"],
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ type: "cyberplague.trust.anchor.challenge", ...challenge });
    })
  );

  router.post(
    "/apps/:appSlug/trust/anchor",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`trust:anchor:${req.ip ?? "unknown"}`, 30);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const result = await registerTrustAnchor({
        app,
        packageName: body.packageName,
        apkCertSha256: body.apkCertSha256,
        publicKey: body.publicKey,
        hwid: body.hwid ?? req.headers["x-cyber-plague-hwid"],
        securityLevel: body.securityLevel,
        appVersion: body.appVersion,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.status(result.existing ? 200 : 201).json({
        type: "cyberplague.trust.anchor",
        ...result,
      });
    })
  );

  router.post(
    "/apps/:appSlug/trust/challenge",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`trust:challenge:${req.ip ?? "unknown"}`, 120);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const challenge = await issueTrustChallenge({
        app,
        anchorId: String(body.anchorId ?? ""),
        hwid: body.hwid ?? req.headers["x-cyber-plague-hwid"],
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ type: "cyberplague.trust.challenge", ...challenge });
    })
  );

  router.post(
    "/apps/:appSlug/trust/anchor/attest",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`trust:anchor-attest:${req.ip ?? "unknown"}`, 30);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const result = await attestTrustAnchor({
        app,
        anchorId: String(body.anchorId ?? ""),
        hwid: body.hwid ?? req.headers["x-cyber-plague-hwid"],
        challengeId: String(body.challengeId ?? ""),
        attestation: body.attestation,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ type: "cyberplague.trust.anchor.attested", ...result });
    })
  );

  router.post(
    "/apps/:appSlug/trust/lease",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`trust:lease:${req.ip ?? "unknown"}`, 120);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const lease = await issueTrustLease({
        app,
        anchorId: String(body.anchorId ?? ""),
        challengeId: String(body.challengeId ?? ""),
        signature: String(body.signature ?? ""),
        hwid: body.hwid ?? req.headers["x-cyber-plague-hwid"],
        packageName: body.packageName,
        apkCertSha256: body.apkCertSha256,
        version: body.version,
        versionCode: body.versionCode,
        ttlSec:
          typeof body.ttlSec === "number" && Number.isFinite(body.ttlSec)
            ? body.ttlSec
            : undefined,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.status(201).json({ type: "cyberplague.trust.lease.issued", ...lease });
    })
  );

  router.get(
    "/apps/:appSlug/trust/status",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      if (app.status !== "active") throw notFound("App not found");
      checkRateLimit(`trust:status:${req.ip ?? "unknown"}`, 120);
      const anchorId = queryText(req.query.anchorId);
      const leaseId = queryText(req.query.leaseId);
      if (!anchorId && !leaseId) throw badRequest("anchorId or leaseId is required");
      const status = await getTrustStatus({ app, anchorId, leaseId });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ type: "cyberplague.trust.status", ...status });
    })
  );

  router.post(
    "/apps/:appSlug/attestation/challenge",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const subject =
        String(body.subject ?? body.member ?? "").trim() ||
        String(req.headers["x-cyber-plague-subject"] ?? "").trim() ||
        "anonymous";
      const deviceHash =
        typeof body.deviceHash === "string" ? body.deviceHash.trim().toLowerCase() : null;
      const challenge = await issueHardwareChallenge({ app, subject, deviceHash });
      const signature = signProtectionPayload({
        type: "cyberplague.hardware-attestation.challenge",
        ...challenge,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ ...challenge, signature });
    })
  );

  router.post(
    "/apps/:appSlug/attestation/verify",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const subject =
        String(body.subject ?? body.member ?? "").trim() ||
        String(req.headers["x-cyber-plague-subject"] ?? "").trim() ||
        "anonymous";
      const deviceHash =
        typeof body.deviceHash === "string" ? body.deviceHash.trim().toLowerCase() : null;
      const report = await verifyHardwareAttestation({
        app,
        challengeId: String(body.challengeId ?? ""),
        subject,
        deviceHash,
        attestation: body.attestation,
      });
      const signature = signProtectionPayload({
        type: "cyberplague.hardware-attestation.report",
        ...report,
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ ...report, signature });
    })
  );

  router.post(
    "/apps/:appSlug/shield/verify-asset",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]),
        requireChallenge: true,
      });
      const verified = await verifyAssetForShield({
        app,
        security,
        session: resolved.session,
        config: resolved.config,
        request: {
          assetKey: String(body.assetKey ?? ""),
          sha256: typeof body.sha256 === "string" ? body.sha256 : undefined,
          size: typeof body.size === "number" ? body.size : undefined,
          version: typeof body.version === "number" ? body.version : undefined,
          programKey: typeof body.programKey === "string" ? body.programKey : undefined,
        },
      });
      await logActivity({
        appId: app.id,
        actor: "runtime",
        action: verified.valid ? "shield.asset.allow" : "shield.asset.deny",
        entity: "asset",
        entityId: String(body.assetKey ?? ""),
        meta: { reasons: verified.reasons },
      });
      sendShieldJson(req, res, app, resolved.payload, resolved.config, verified);
    })
  );

  router.post(
    "/apps/:appSlug/shield/verify-state",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]),
        requireChallenge: false,
      });
      const verified = await verifyStateForShield({
        app,
        security,
        session: resolved.session,
        payload: resolved.payload,
        config: resolved.config,
        stateHash: String(body.stateHash ?? ""),
        components: body.components,
        challengeId: typeof body.challengeId === "string" ? body.challengeId : null,
        proof: typeof body.proof === "string" ? body.proof : null,
      });
      await logActivity({
        appId: app.id,
        actor: "runtime",
        action: verified.valid ? "shield.state.allow" : "shield.state.deny",
        entity: "shieldSession",
        entityId: resolved.session.sessionId,
        meta: {
          reasons: verified.reasons,
          components: verified.components,
          expectedStateHash: verified.expectedStateHash,
        },
      });
      sendShieldJson(req, res, app, resolved.payload, resolved.config, verified);
    })
  );
  router.post(
    "/apps/:appSlug/shield/behavior",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]),
      });
      await recordBehaviorSample({
        appId: app.id,
        subject: resolved.session.subject,
        deviceModel: typeof body.deviceModel === "string" ? body.deviceModel : null,
        inputRate: Number(body.inputRate ?? 0),
        frameTimeMs: Number(body.frameTimeMs ?? 0),
        jitterMs: Number(body.jitterMs ?? 0),
        sample:
          body.sample && typeof body.sample === "object"
            ? (body.sample as Record<string, unknown>)
            : undefined,
      });
      const profile = await getBehaviorProfile(app.id, resolved.session.subject);
      sendShieldJson(req, res, app, resolved.payload, resolved.config, profile);
    })
  );

  router.get(
    "/apps/:appSlug/shield/behavior/profile",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]),
      });
      const profile = await getBehaviorProfile(app.id, resolved.session.subject);
      sendShieldJson(req, res, app, resolved.payload, resolved.config, profile);
    })
  );

  router.post(
    "/apps/:appSlug/shield/jobs",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]),
        requireChallenge: true,
      });
      const type = body.type === "vm" ? "vm" : body.type === "asset_verify" ? "asset_verify" : null;
      if (!type) throw badRequest("type must be asset_verify or vm");
      const payload =
        body.payload && typeof body.payload === "object"
          ? (body.payload as Record<string, unknown>)
          : {};
      const job = await createRuntimeJob({
        app,
        security,
        session: resolved.session,
        config: resolved.config,
        type,
        payload,
      });
      sendShieldJson(req, res, app, resolved.payload, resolved.config, job, 202);
    })
  );

  router.get(
    "/apps/:appSlug/shield/jobs/:jobId",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]),
      });
      const job = await getRuntimeJob(app.id, resolved.session.subject, req.params.jobId);
      sendShieldJson(req, res, app, resolved.payload, resolved.config, job);
    })
  );

  router.post(
    "/apps/:appSlug/vm/:key/execute",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const resolved = await resolveShieldSession(app, security, sessionTokenFromRequest(req), {
        hwid: normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]),
        requireChallenge: true,
      });
      if (!resolved.config.vmEnabled) throw badRequest("CyberPlague VM is disabled for this app");
      const execution = await executeRuntimeProgram(app.id, req.params.key, body.input ?? null);
      sendShieldJson(req, res, app, resolved.payload, resolved.config, execution);
    })
  );

  router.get(
    "/apps/:appSlug/hotfix",
    wrap(async (req, res) => {
      const access = await resolveHotfixAccess(req, req.params.appSlug);
      const platform =
        typeof req.query.platform === "string" ? req.query.platform.slice(0, 20) : "android";
      const channel =
        typeof req.query.channel === "string" ? req.query.channel.slice(0, 40) : "stable";
      const appVersion =
        typeof req.query.appVersion === "string" ? req.query.appVersion.slice(0, 40) : null;
      const requestedBundle = Number(req.query.bundleId);
      const bundleId =
        Number.isInteger(requestedBundle) && requestedBundle > 0 ? requestedBundle : undefined;
      const bundle = await selectHotfixBundle(access.app.id, {
        platform,
        channel,
        appVersion,
        bundleId,
      });
      const resolved = await resolveHotfixValues(access.app.id, bundle, {
        appVersion,
        platform: bundle.platform,
        channel: bundle.channel,
      });
      const etag = hotfixEtag({
        bundle,
        appVersion,
        programDigest: resolved.program?.digest,
      });
      res.setHeader("ETag", `"${etag}"`);
      res.setHeader("Cache-Control", "private, no-store");
      const ifNoneMatch = req.headers["if-none-match"];
      if (
        typeof ifNoneMatch === "string" &&
        (ifNoneMatch === etag || ifNoneMatch === `"${etag}"`)
      ) {
        res.status(304).end();
        return;
      }
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
      const built = buildHotfixEnvelope({
        appSlug: access.app.slug,
        bundle,
        values: resolved.values,
        secret: access.secret,
        keyMode: access.keyMode,
        expiresAt,
        meta: resolved.program
          ? { program: resolved.program.key, programVersion: resolved.program.version }
          : undefined,
      });
      res.setHeader("X-Cyber-Plague-Key-Mode", built.keyMode);
      if (built.key) res.setHeader("X-Cyber-Plague-Key", built.key);
      res.setHeader("X-Cyber-Plague-Bundle", String(bundle.id));
      res.setHeader("X-Cyber-Plague-Bundle-Version", String(bundle.version));
      res.setHeader("X-Cyber-Plague-Sha256", bundle.sha256);
      res.json({
        app: { slug: access.app.slug, name: access.app.name },
        bundle: {
          id: bundle.id,
          version: bundle.version,
          channel: bundle.channel,
          platform: bundle.platform,
          sha256: bundle.sha256,
          minAppVersion: bundle.minAppVersion,
          maxAppVersion: bundle.maxAppVersion,
          notes: bundle.notes,
          publishedAt: bundle.publishedAt,
        },
        envelope: built.envelope.toString("base64"),
        encoding: "base64",
        keyMode: built.keyMode,
        key: built.key ?? null,
        expiresAt: expiresAt.toISOString(),
        ciphertextSha256: built.sha256,
        etag,
      });
    })
  );

  router.get(
    "/apps/:appSlug/engine-hooks",
    wrap(async (req, res) => {
      const access = await resolveHotfixAccess(req, req.params.appSlug);
      const platform =
        typeof req.query.platform === "string" ? req.query.platform.slice(0, 20) : "android";
      const appVersion =
        typeof req.query.appVersion === "string" ? req.query.appVersion.slice(0, 40) : null;
      const rawRam = Number(req.query.ramMb);
      const ramMb = Number.isFinite(rawRam) && rawRam > 0 ? rawRam : null;
      const tier = detectEngineTier({
        ramMb,
        tier: typeof req.query.tier === "string" ? req.query.tier : null,
      });
      const requestedChannel =
        typeof req.query.channel === "string" ? req.query.channel.slice(0, 40) : null;
      const delivery = await resolveEngineHooksDelivery(access.app.id, {
        platform,
        appVersion,
        tier,
        channel: requestedChannel,
      });
      const bundleEtag = hotfixEtag({
        bundle: delivery.bundle,
        appVersion,
        programDigest: delivery.program?.digest,
      });
      const etag = engineHooksEtag({ bundleEtag, tier, channel: delivery.channel });
      res.setHeader("ETag", `"${etag}"`);
      res.setHeader("Cache-Control", "private, no-store");
      res.setHeader("X-Cyber-Plague-Engine-Tier", tier);
      res.setHeader("X-Cyber-Plague-Engine-Channel", delivery.channel);
      res.setHeader("X-Cyber-Plague-Engine-Hooks", String(engineHookKeys(delivery.values).length));
      const ifNoneMatch = req.headers["if-none-match"];
      if (
        typeof ifNoneMatch === "string" &&
        (ifNoneMatch === etag || ifNoneMatch === `"${etag}"`)
      ) {
        res.status(304).end();
        return;
      }
      const expiresAt = new Date(Date.now() + 10 * 60 * 1000);
      const issuedAt = Math.floor(Date.now() / 1000);
      const manifest = {
        type: "cyberplague.engine-hooks",
        app: access.app.slug,
        tier,
        channel: delivery.channel,
        bundle: {
          id: delivery.bundle.id,
          version: delivery.bundle.version,
          sha256: delivery.bundle.sha256,
        },
        hooks: delivery.values,
        iat: issuedAt,
        exp: Math.floor(expiresAt.getTime() / 1000),
      };
      const signature = signProtectionPayload(manifest);
      const built = buildHotfixEnvelope({
        appSlug: access.app.slug,
        bundle: delivery.bundle,
        values: delivery.values,
        secret: access.secret,
        keyMode: access.keyMode,
        expiresAt,
        meta: {
          profile: "engine-hooks",
          version: ENGINE_HOOKS_VERSION,
          tier,
          channel: delivery.channel,
          hooks: engineHookKeys(delivery.values),
          program: delivery.program?.key,
          programVersion: delivery.program?.version,
        },
      });
      res.setHeader("X-Cyber-Plague-Key-Mode", built.keyMode);
      if (built.key) res.setHeader("X-Cyber-Plague-Key", built.key);
      res.setHeader("X-Cyber-Plague-Bundle", String(delivery.bundle.id));
      res.setHeader("X-Cyber-Plague-Bundle-Version", String(delivery.bundle.version));
      res.setHeader("X-Cyber-Plague-Sha256", delivery.bundle.sha256);
      res.json({
        app: { slug: access.app.slug, name: access.app.name },
        engine: {
          tier,
          channel: delivery.channel,
          version: ENGINE_HOOKS_VERSION,
          hooks: delivery.values,
        },
        bundle: {
          id: delivery.bundle.id,
          version: delivery.bundle.version,
          channel: delivery.bundle.channel,
          platform: delivery.bundle.platform,
          sha256: delivery.bundle.sha256,
          minAppVersion: delivery.bundle.minAppVersion,
          maxAppVersion: delivery.bundle.maxAppVersion,
          notes: delivery.bundle.notes,
          publishedAt: delivery.bundle.publishedAt,
        },
        envelope: built.envelope.toString("base64"),
        encoding: "base64",
        keyMode: built.keyMode,
        key: built.key ?? null,
        expiresAt: expiresAt.toISOString(),
        ciphertextSha256: built.sha256,
        manifest,
        signature: signature ?? null,
        etag,
      });
    })
  );

  router.post(
    "/apps/:appSlug/hotfix/ack",
    wrap(async (req, res) => {
      const access = await resolveHotfixWriteAccess(req, req.params.appSlug);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const bundleId = Number(body.bundleId);
      if (!Number.isInteger(bundleId) || bundleId <= 0) {
        throw badRequest("bundleId must be a positive integer");
      }
      const status =
        body.status === "applied" || body.status === "failed" || body.status === "rejected"
          ? body.status
          : null;
      if (!status) throw badRequest("status must be applied, failed or rejected");
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const latency = Number(body.latencyMs);
      const result = await recordHotfixEvent({
        appId: access.app.id,
        bundleId,
        subject: access.session?.subject ?? hotfixSubject(hwid),
        hwidHash: hotfixHwidHash(hwid),
        platform: typeof body.platform === "string" ? body.platform : null,
        appVersion: typeof body.appVersion === "string" ? body.appVersion : null,
        status,
        error: typeof body.error === "string" ? body.error : null,
        latencyMs: Number.isFinite(latency) ? latency : null,
      });
      res.status(202).json(result);
    })
  );

  router.get(
    "/apps/:appSlug/runtime-map",
    wrap(async (req, res) => {
      // `?key=` identifies the runtime map, not an API credential.
      const access = await resolveHotfixAccess(req, req.params.appSlug, {
        allowQueryKey: false,
      });
      const key = typeof req.query.key === "string" ? req.query.key.trim() : "";
      if (!key) throw badRequest("key is required");
      const platform =
        typeof req.query.platform === "string" ? req.query.platform.slice(0, 20) : "android";
      const appVersion =
        typeof req.query.appVersion === "string" ? req.query.appVersion.slice(0, 40) : null;
      const map = await resolveRuntimeMap(access.app.id, key, platform, appVersion);
      const layout = map.mapJson as Record<string, unknown>;
      const isV2 = Number(layout.version) === 2;
      const signedMap = isV2
        ? buildSignedRuntimeMap({ appSlug: access.app.slug, map: layout, ttlSec: 600 })
        : null;
      if (isV2 && !signedMap) {
        throw new ApiError(
          503,
          "runtime_map_signing_unavailable",
          "Runtime map signing key is not configured"
        );
      }
      const etag = map.sha256;
      res.setHeader("ETag", `"${etag}"`);
      res.setHeader("Cache-Control", "private, max-age=60");
      res.setHeader(
        "X-Cyber-Plague-Map-Schema",
        isV2 ? "cyberplague.runtime.map.v2" : "cyberplague.runtime.map.v1"
      );
      if (signedMap) {
        res.setHeader("X-Cyber-Plague-Map-Signature-KeyId", signedMap.keyId);
      }
      const ifNoneMatch = req.headers["if-none-match"];
      if (
        typeof ifNoneMatch === "string" &&
        (ifNoneMatch === etag || ifNoneMatch === `"${etag}"`)
      ) {
        res.status(304).end();
        return;
      }
      res.setHeader("X-Cyber-Plague-Map-Version", String(map.version));
      res.json({
        app: { slug: access.app.slug, name: access.app.name },
        key: map.key,
        platform: map.platform,
        appVersion: map.appVersion,
        version: map.version,
        sha256: map.sha256,
        map: map.mapJson,
        schema: isV2 ? "cyberplague.runtime.map.v2" : "cyberplague.runtime.map.v1",
        signatureRequired: isV2,
        mapSignature: signedMap
          ? {
              alg: signedMap.signature.alg,
              keyId: signedMap.keyId,
              payload: signedMap.signature.payload,
              signature: signedMap.signature.signature,
              digest: signedMap.digest,
              iat: signedMap.signature.iat,
              exp: signedMap.signature.exp,
              issuedAt: signedMap.issuedAt,
              expiresAt: signedMap.expiresAt,
            }
          : null,
        etag,
      });
    })
  );

  router.get(
    "/apps/:appSlug/modules",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ modules: await listRuntimeModules(app.id) });
    })
  );

  router.put(
    "/apps/:appSlug/modules/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (typeof body.sourceBase64 !== "string") throw badRequest("sourceBase64 is required");
      const module = await upsertRuntimeModule({
        appId: app.id,
        key: normalizeModuleKey(req.params.key),
        name: typeof body.name === "string" ? body.name : undefined,
        description:
          body.description === null
            ? null
            : typeof body.description === "string"
              ? body.description
              : undefined,
        sourceBase64: body.sourceBase64,
        loader:
          body.loader === "js" || body.loader === "wasm" || body.loader === "native" || body.loader === "data"
            ? body.loader
            : undefined,
        mime: typeof body.mime === "string" ? body.mime : undefined,
        obfuscation:
          body.obfuscation === "standard" || body.obfuscation === "aggressive"
            ? body.obfuscation
            : undefined,
        enabled: typeof body.enabled === "boolean" ? body.enabled : undefined,
        actor: `api:${key?.name ?? "key"}`,
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "module.upsert",
        entity: "runtimeModule",
        entityId: module.key,
        meta: { version: module.version, size: module.size, loader: module.loader },
      });
      res.json(module);
    })
  );

  router.delete(
    "/apps/:appSlug/modules/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
      });
      await removeRuntimeModule(app.id, req.params.key);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "module.delete",
        entity: "runtimeModule",
        entityId: normalizeModuleKey(req.params.key),
      });
      res.status(204).end();
    })
  );

  router.post(
    "/apps/:appSlug/modules/:key/payload",
    wrap(async (req, res) => {
      const { app, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"] ?? session?.hwid);
      const security = await getSecurity(app.id);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const module = await getRuntimeModule(app.id, req.params.key);
      const payload = await buildModulePayload(app, security, module, hwid || null, 600);
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ app: { slug: app.slug, name: app.name }, ...payload });
    })
  );

  router.get(
    "/apps/:appSlug/assets/:key/payload",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await requireDb();
      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      const asset = rows[0];
      if (!keyCanManage(key)) await ensureAssetAccess(req, app.id, asset);
      const shield = await ensureShieldAssetAccess(req, app, asset);

      const security = await getSecurity(app.id);
      const hwid = normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      if (security.licenseRequired) {
        await assertLicenseForHeartbeat(app, licenseKeyFromRequest(req), hwid);
      }

      const bytes = await readAssetBytes(asset);
      const filename = asset.filename || asset.name;
      const delivery = createDeliveryMetadata({
        assetId: asset.id,
        version: asset.version,
        scope: "payload",
      });
      applyDeliveryHeaders(res, delivery);
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader("Content-Disposition", `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
      res.setHeader("X-Cyber-Plague-Sha256", asset.sha256 ?? crypto.createHash("sha256").update(bytes).digest("hex"));
      res.setHeader("X-Cyber-Plague-Asset-Version", String(asset.version));

      if (!(asset.protectedPayload || security.payloadProtection)) {
        res.setHeader("X-Cyber-Plague-Protection", "none");
        res.send(bytes);
        return;
      }

      const token =
        typeof req.headers["x-cyber-plague-session"] === "string"
          ? req.headers["x-cyber-plague-session"]
          : typeof req.query.session === "string"
            ? req.query.session
            : null;

      let aesKey: Buffer;
      if (shield) {
        aesKey = payloadKeyForSession(
          shield.payload.sessionKey,
          asset,
          shield.payload.keyEpoch ?? 0
        );
        res.setHeader("X-Cyber-Plague-Key-Mode", "shield");
      } else if (security.heartbeatEnabled) {
        const session = assertHeartbeatSession(app, security, token, hwid || null);
        aesKey = payloadKeyForSession(session.sessionKey, asset);
        res.setHeader("X-Cyber-Plague-Key-Mode", "session");
      } else {
        aesKey = crypto.randomBytes(32);
        res.setHeader("X-Cyber-Plague-Key-Mode", "response");
        res.setHeader("X-Cyber-Plague-Key", aesKey.toString("base64"));
      }
      const envelope = encryptPayload(bytes, aesKey);
      res.setHeader("X-Cyber-Plague-Protection", "aes-256-gcm");
      res.setHeader("Content-Length", String(envelope.length));
      res.send(envelope);
    })
  );

  router.get(
    "/apps/:appSlug/assets/:key/manifest",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await requireDb();
      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      if (!keyCanManage(key)) await ensureAssetAccess(req, app.id, rows[0]);
      await ensureShieldAssetAccess(req, app, rows[0]);
      const security = await getSecurity(app.id);
      const hwid = normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (security.licenseRequired) {
        await assertLicenseForHeartbeat(app, licenseKeyFromRequest(req), hwid);
      }
      const bytes = await readAssetBytes(rows[0]);
      const delivery = createDeliveryMetadata({
        assetId: rows[0].id,
        version: rows[0].version,
        scope: "manifest",
      });
      const plan = buildChunkPlan(
        bytes.length,
        delivery.id,
        rows[0].id,
        rows[0].version
      );
      applyDeliveryHeaders(res, delivery);
      res.json({
        key: rows[0].key,
        filename: rows[0].filename || rows[0].name,
        mime: rows[0].mime,
        size: bytes.length,
        chunkSize: plan.chunks[0]?.size ?? 0,
        totalChunks: plan.totalChunks,
        chunking: plan.strategy,
        compression: plan.compression,
        chunks: plan.chunks,
        sha256: rows[0].sha256 ?? crypto.createHash("sha256").update(bytes).digest("hex"),
        protected: rows[0].protectedPayload || security.payloadProtection,
        chunkProtection: rows[0].protectedPayload || security.payloadProtection ? "aes-256-gcm" : "none",
        version: rows[0].version,
        delivery,
      });
    })
  );

  router.get(
    "/apps/:appSlug/assets/:key/chunks/:index",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await requireDb();
      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      if (!keyCanManage(key)) await ensureAssetAccess(req, app.id, rows[0]);
      const shield = await ensureShieldAssetAccess(req, app, rows[0]);

      const bytes = await readAssetBytes(rows[0]);
      const requestedDelivery =
        typeof req.headers["x-cyber-plague-delivery"] === "string"
          ? req.headers["x-cyber-plague-delivery"]
          : queryText(req.query.delivery);
      const deliveryId = normalizeDeliveryId(requestedDelivery);
      if (!deliveryId) {
        throw badRequest("x-cyber-plague-delivery is required for the chunked manifest");
      }
      const delivery = createDeliveryMetadata({
        assetId: rows[0].id,
        version: rows[0].version,
        scope: `chunk:${req.params.index}`,
        id: deliveryId,
      });
      const plan = buildChunkPlan(bytes.length, delivery.id, rows[0].id, rows[0].version);
      const index = Number(req.params.index);
      if (!Number.isInteger(index) || index < 0 || index >= plan.totalChunks) {
        throw badRequest(`index must be between 0 and ${plan.totalChunks - 1}`);
      }
      const entry = plan.chunks[index];
      const chunk = bytes.subarray(entry.offset, entry.offset + entry.size);
      const compressed = compressChunk(chunk, plan.compression);
      const security = await getSecurity(app.id);
      const protectedPayload = rows[0].protectedPayload || security.payloadProtection;
      const chunkHash = crypto.createHash("sha256").update(chunk).digest("hex");
      applyDeliveryHeaders(res, delivery);
      res.setHeader("X-Cyber-Plague-Chunk-Index", String(index));
      res.setHeader("X-Cyber-Plague-Chunk-Total", String(plan.totalChunks));
      res.setHeader("X-Cyber-Plague-Chunk-Offset", String(entry.offset));
      res.setHeader("X-Cyber-Plague-Chunk-Size", String(entry.size));
      res.setHeader("X-Cyber-Plague-Chunk-Sha256", chunkHash);
      res.setHeader("X-Cyber-Plague-Chunk-Compression", compressed.encoding);
      res.setHeader("Content-Type", "application/octet-stream");
      if (!protectedPayload) {
        res.setHeader("X-Cyber-Plague-Protection", "none");
        res.setHeader("Content-Length", String(compressed.body.length));
        res.send(compressed.body);
        return;
      }

      const hwid = normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (security.hwidEnforcement && hwid && (await isHwidBanned(app.id, hwid))) {
        throw forbidden("This device is banned");
      }
      const token =
        typeof req.headers["x-cyber-plague-session"] === "string"
          ? req.headers["x-cyber-plague-session"]
          : typeof req.query.session === "string"
            ? req.query.session
            : null;
      let aesKey: Buffer;
      if (shield) {
        aesKey = payloadKeyForSession(
          shield.payload.sessionKey,
          rows[0],
          shield.payload.keyEpoch ?? 0
        );
        res.setHeader("X-Cyber-Plague-Key-Mode", "shield");
      } else if (security.heartbeatEnabled) {
        const session = assertHeartbeatSession(app, security, token, hwid || null);
        aesKey = payloadKeyForSession(session.sessionKey, rows[0]);
        res.setHeader("X-Cyber-Plague-Key-Mode", "session");
      } else {
        aesKey = crypto.randomBytes(32);
        res.setHeader("X-Cyber-Plague-Key-Mode", "response");
        res.setHeader("X-Cyber-Plague-Key", aesKey.toString("base64"));
      }
      const envelope = encryptPayload(compressed.body, aesKey);
      res.setHeader("X-Cyber-Plague-Protection", "aes-256-gcm");
      res.setHeader("Content-Length", String(envelope.length));
      res.send(envelope);
    })
  );

  router.get(
    "/apps/:appSlug/assets/:key/download",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await requireDb();
      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      if (!keyCanManage(key)) await ensureAssetAccess(req, app.id, rows[0]);
      const shield = await ensureShieldAssetAccess(req, app, rows[0]);
      const security = await getSecurity(app.id);
      const hwid = normalizeHwid(req.query.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (security.licenseRequired) {
        await assertLicenseForHeartbeat(app, licenseKeyFromRequest(req), hwid);
      }
      const bytes = await readAssetBytes(rows[0]);
      const protectedPayload = rows[0].protectedPayload || security.payloadProtection;
      const delivery = createDeliveryMetadata({
        assetId: rows[0].id,
        version: rows[0].version,
        scope: "download",
      });
      applyDeliveryHeaders(res, delivery);
      if (!protectedPayload) {
        res.setHeader("Content-Type", rows[0].mime);
        res.setHeader(
          "Content-Disposition",
          `attachment; filename*=UTF-8''${encodeURIComponent(rows[0].filename || rows[0].name)}`
        );
        res.send(bytes);
        return;
      }
      let aesKey: Buffer;
      if (shield) {
        aesKey = payloadKeyForSession(
          shield.payload.sessionKey,
          rows[0],
          shield.payload.keyEpoch ?? 0
        );
        res.setHeader("X-Cyber-Plague-Key-Mode", "shield");
      } else if (security.heartbeatEnabled) {
        const session = assertHeartbeatSession(
          app,
          security,
          sessionTokenFromRequest(req),
          hwid || null
        );
        aesKey = payloadKeyForSession(session.sessionKey, rows[0]);
        res.setHeader("X-Cyber-Plague-Key-Mode", "session");
      } else {
        aesKey = crypto.randomBytes(32);
        res.setHeader("X-Cyber-Plague-Key-Mode", "response");
        res.setHeader("X-Cyber-Plague-Key", aesKey.toString("base64"));
      }
      const envelope = encryptPayload(bytes, aesKey);
      res.setHeader("Content-Type", "application/octet-stream");
      res.setHeader(
        "Content-Disposition",
        `attachment; filename*=UTF-8''${encodeURIComponent(rows[0].filename || rows[0].name)}`
      );
      res.setHeader("X-Cyber-Plague-Protection", "aes-256-gcm");
      res.send(envelope);
    })
  );

  router.get(
    "/dl/:token",
    wrap(async (req, res) => {
      checkRateLimit(`dl:${req.ip ?? "unknown"}`, 120);
      const { asset } = await resolveAssetLink(req.params.token);
      const shieldConfig = await getShieldConfig(asset.appId);
      if (shieldConfig.enabled) {
        throw forbidden("Temporary links are disabled while Shield is active");
      }
      const security = await getSecurity(asset.appId);
      const bytes = await readAssetBytes(asset);
      const delivery = createDeliveryMetadata({
        assetId: asset.id,
        version: asset.version,
        scope: "link",
      });
      applyDeliveryHeaders(res, delivery);
      res.setHeader("Content-Type", asset.mime);
      res.setHeader(
        "Content-Disposition",
        `attachment; filename*=UTF-8''${encodeURIComponent(asset.filename || asset.name)}`
      );
      if (asset.protectedPayload || security.payloadProtection) {
        const key = crypto.randomBytes(32);
        res.setHeader("X-Cyber-Plague-Key-Mode", "response");
        res.setHeader("X-Cyber-Plague-Key", key.toString("base64"));
        res.setHeader("X-Cyber-Plague-Protection", "aes-256-gcm");
        res.send(encryptPayload(bytes, key));
        return;
      }
      res.send(bytes);
    })
  );

  router.get(
    "/apps/:appSlug/tree",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const environment = environmentFrom(req);
      const tree = await buildFileTree(
        app,
        environment,
        typeof req.query.q === "string" ? req.query.q : undefined
      );
      const hwid = typeof req.query.hwid === "string" ? req.query.hwid : null;
      if (!hwid) {
        res.json(tree);
        return;
      }
      const reports = await listFileReports(app.id, hwid, 1);
      res.json({
        ...tree,
        report: reports[0] ?? null,
        comparison: reports[0] ? compareReport(reports[0], tree) : null,
      });
    })
  );

  router.post(
    "/apps/:appSlug/telemetry/error",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      checkRateLimit(`error:${req.ip ?? "unknown"}`, 120);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const error = await recordError(app, {
        hwid: typeof body.hwid === "string" ? body.hwid : null,
        memberKey: typeof body.member === "string" ? body.member : null,
        level: body.level === "warn" || body.level === "fatal" ? body.level : "error",
        message: typeof body.message === "string" ? body.message : "",
        stack: typeof body.stack === "string" ? body.stack : null,
        appVersion: typeof body.appVersion === "string" ? body.appVersion : null,
        deviceModel: typeof body.deviceModel === "string" ? body.deviceModel : null,
        osVersion: typeof body.osVersion === "string" ? body.osVersion : null,
        context:
          body.context && typeof body.context === "object" && !Array.isArray(body.context)
            ? (body.context as Record<string, unknown>)
            : null,
      });
      res.status(202).json({ ok: true, id: error.id });
    })
  );

  router.post(
    "/apps/:appSlug/telemetry/tamper",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
        allowSession: true,
      });
      checkRateLimit(`tamper:${req.ip ?? "unknown"}`, 30);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const reason = typeof body.reason === "string" ? body.reason.trim().slice(0, 160) : "";
      if (!reason) throw badRequest("reason is required");
      const regionId =
        typeof body.regionId === "string" ? body.regionId.trim().slice(0, 120) : null;
      const sessionId =
        typeof body.sessionId === "string" ? body.sessionId.trim().slice(0, 64) : null;
      const source = typeof body.source === "string" ? body.source.trim().slice(0, 40) : "broker";
      const severity = body.severity === "critical" ? "critical" : "high";
      const metadata =
        body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
          ? (body.metadata as Record<string, unknown>)
          : null;
      if (metadata && Buffer.byteLength(JSON.stringify(metadata), "utf8") > 4096) {
        throw badRequest("metadata exceeds 4096 bytes");
      }
      const eventId = crypto.randomUUID();
      await logActivity({
        appId: app.id,
        actor: "runtime",
        action: "broker.tamper",
        entity: "broker",
        entityId: eventId,
        meta: {
          reason,
          regionId,
          sessionId,
          source,
          severity,
          code: "E_TAMPER",
          ...(metadata ? { metadata } : {}),
        },
      });
      res.status(202).json({ ok: true, eventId, code: "E_TAMPER" });
    })
  );
  router.post(
    "/apps/:appSlug/telemetry/files",
    wrap(async (req, res) => {
      const app = await findAppBySlug(req.params.appSlug);
      checkRateLimit(`files:${req.ip ?? "unknown"}`, 30);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const report = await recordFileReport(app, {
        hwid: typeof body.hwid === "string" ? body.hwid : null,
        memberKey: typeof body.member === "string" ? body.member : null,
        deviceModel: typeof body.deviceModel === "string" ? body.deviceModel : null,
        osVersion: typeof body.osVersion === "string" ? body.osVersion : null,
        appVersion: typeof body.appVersion === "string" ? body.appVersion : null,
        rootPath: typeof body.rootPath === "string" ? body.rootPath : null,
        files: Array.isArray(body.files) ? (body.files as Array<Record<string, unknown>>) : [],
        configs:
          body.configs && typeof body.configs === "object" && !Array.isArray(body.configs)
            ? (body.configs as Record<string, unknown>)
            : null,
      });
      res.status(202).json({ ok: true, id: report.id });
    })
  );

  router.patch(
    "/apps/:appSlug/assets/:key",
    wrap(async (req, res) => {
      const db = await requireDb();
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      const body = req.body as Record<string, unknown>;
      const updated = await updateAsset({
        id: rows[0].id,
        name: typeof body.name === "string" ? body.name.slice(0, 255) : undefined,
        folder: typeof body.folder === "string" ? body.folder : undefined,
        filename: typeof body.filename === "string" ? body.filename : undefined,
        path: typeof body.path === "string" ? body.path : undefined,
        metadata:
          body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
            ? (body.metadata as Record<string, unknown>)
            : undefined,
        tags: Array.isArray(body.tags) ? body.tags.map(String).slice(0, 30) : undefined,
        requiredTags: Array.isArray(body.requiredTags) ? normalizeTags(body.requiredTags) : undefined,
        protectedPayload: typeof body.protected === "boolean" ? body.protected : undefined,
        actor: `api:${key?.name ?? "key"}`,
      });
      res.json(serializeAsset(updated));
    })
  );

  router.get(
    "/apps/:appSlug/config/:key",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const environment = environmentFrom(req);
      const config = await getPublishedConfig(app, environment, req.params.key);
      if (!config) throw notFound(`Config "${req.params.key}" is not published`);

      res.json({
        key: config.key,
        environment,
        version: config.version,
        value: config.valueJson,
        updatedAt: config.updatedAt.toISOString(),
      });
    })
  );

  router.get(
    "/apps/:appSlug/collections",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const rows = await db
        .select({
          id: collections.id,
          slug: collections.slug,
          name: collections.name,
          description: collections.description,
          schemaJson: collections.schemaJson,
          updatedAt: collections.updatedAt,
        })
        .from(collections)
        .where(eq(collections.appId, app.id))
        .orderBy(asc(collections.slug));

      const counts =
        rows.length > 0
          ? await db
              .select({ collectionId: items.collectionId, count: sql<number>`count(*)` })
              .from(items)
              .where(
                and(
                  inArray(
                    items.collectionId,
                    rows.map(row => row.id)
                  ),
                  eq(items.status, "published")
                )
              )
              .groupBy(items.collectionId)
          : [];

      const countMap = new Map(counts.map(row => [row.collectionId, Number(row.count)]));

      res.json({
        collections: rows.map(row => ({
          slug: row.slug,
          name: row.name,
          description: row.description,
          schema: row.schemaJson,
          publishedItems: countMap.get(row.id) ?? 0,
          updatedAt: row.updatedAt.toISOString(),
        })),
      });
    })
  );

  router.get(
    "/apps/:appSlug/collections/:collectionSlug/items",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const collection = await findCollection(app.id, req.params.collectionSlug);
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const { limit, offset } = paginationFrom(req);
      const sort = req.query.sort === "updated" ? "updated" : "key";
      const order = req.query.order === "desc" ? "desc" : "asc";
      const orderBy =
        sort === "updated"
          ? order === "desc"
            ? desc(items.updatedAt)
            : asc(items.updatedAt)
          : order === "desc"
            ? desc(items.itemKey)
            : asc(items.itemKey);

      const where = and(eq(items.collectionId, collection.id), eq(items.status, "published"));

      const [totalRow] = await db
        .select({ count: sql<number>`count(*)` })
        .from(items)
        .where(where);
      const rows = await db
        .select()
        .from(items)
        .where(where)
        .orderBy(orderBy)
        .limit(limit)
        .offset(offset);

      res.json({
        collection: { slug: collection.slug, name: collection.name },
        total: Number(totalRow?.count ?? 0),
        limit,
        offset,
        items: rows.map(serializeItem),
      });
    })
  );

  router.get(
    "/apps/:appSlug/collections/:collectionSlug/items/:itemKey",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const collection = await findCollection(app.id, req.params.collectionSlug);
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const rows = await db
        .select()
        .from(items)
        .where(and(eq(items.collectionId, collection.id), eq(items.itemKey, req.params.itemKey)))
        .limit(1);

      if (rows.length === 0) throw notFound(`Item "${req.params.itemKey}" not found`);
      if (rows[0].status !== "published") throw notFound(`Item "${req.params.itemKey}" is not published`);

      res.json(serializeItem(rows[0]));
    })
  );

  router.post(
    "/apps/:appSlug/collections/:collectionSlug/items",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const collection = await findCollection(app.id, req.params.collectionSlug);

      const body = req.body as Record<string, unknown>;
      const itemKey = typeof body.key === "string" ? body.key : "";
      if (!itemKey) throw badRequest("key is required");
      const data = assertJsonObject(body.data, "data");
      const status = body.status === "draft" ? "draft" : "published";

      const result = await upsertItem({
        collectionId: collection.id,
        itemKey,
        data,
        status,
        schema: collection.schemaJson,
      });

      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: result.created ? "item.create" : "item.update",
        entity: "item",
        entityId: `${collection.slug}/${itemKey}`,
      });

      res.status(result.created ? 201 : 200).json(serializeItem(result.item));
    })
  );

  router.patch(
    "/apps/:appSlug/collections/:collectionSlug/items/:itemKey",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const collection = await findCollection(app.id, req.params.collectionSlug);
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const rows = await db
        .select()
        .from(items)
        .where(and(eq(items.collectionId, collection.id), eq(items.itemKey, req.params.itemKey)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Item "${req.params.itemKey}" not found`);

      const body = req.body as Record<string, unknown>;
      const data =
        body.data === undefined
          ? ((rows[0].dataJson ?? {}) as Record<string, unknown>)
          : assertJsonObject(body.data, "data");
      if (body.data !== undefined) validateItemData(collection.schemaJson, data);

      const status =
        body.status === "draft" || body.status === "published" ? body.status : rows[0].status;

      await db.update(items).set({ dataJson: data, status }).where(eq(items.id, rows[0].id));

      const refreshed = await db.select().from(items).where(eq(items.id, rows[0].id)).limit(1);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "item.update",
        entity: "item",
        entityId: `${collection.slug}/${req.params.itemKey}`,
      });
      res.json(serializeItem(refreshed[0]));
    })
  );

  router.delete(
    "/apps/:appSlug/collections/:collectionSlug/items/:itemKey",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const collection = await findCollection(app.id, req.params.collectionSlug);
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const result = await db
        .delete(items)
        .where(and(eq(items.collectionId, collection.id), eq(items.itemKey, req.params.itemKey)));

      if (Number(result[0].affectedRows) === 0) throw notFound("Item not found");

      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "item.delete",
        entity: "item",
        entityId: `${collection.slug}/${req.params.itemKey}`,
      });
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/assets",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const kind = typeof req.query.kind === "string" ? req.query.kind : null;
      const rows = await db
        .select()
        .from(assets)
        .where(kind ? and(eq(assets.appId, app.id), eq(assets.kind, kind)) : eq(assets.appId, app.id))
        .orderBy(asc(assets.key));

      const audience = keyCanManage(key) ? null : await audienceFromRequest(req, app.id);
      const visible = keyCanManage(key)
        ? rows
        : rows.filter(row => hasAnyTag(row.requiredTagsJson ?? [], audience?.group?.tagsJson ?? []));
      res.json({ assets: visible.map(serializeAsset) });
    })
  );

  router.get(
    "/apps/:appSlug/assets/:key",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      if (!keyCanManage(key)) await ensureAssetAccess(req, app.id, rows[0]);

      res.json(serializeAsset(rows[0]));
    })
  );

  router.post(
    "/apps/:appSlug/assets",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = req.body as Record<string, unknown>;

      const filename = typeof body.filename === "string" ? body.filename : "";
      if (!filename) throw badRequest("filename is required");

      const result = await uploadAsset({
        app,
        filename,
        base64: typeof body.base64 === "string" ? body.base64 : "",
        mime: typeof body.mime === "string" ? body.mime : null,
        key: typeof body.key === "string" ? body.key : null,
        folder: typeof body.folder === "string" ? body.folder : null,
        metadata:
          body.metadata && typeof body.metadata === "object" && !Array.isArray(body.metadata)
            ? (body.metadata as Record<string, unknown>)
            : null,
        tags: Array.isArray(body.tags) ? body.tags.map(String).slice(0, 30) : null,
        requiredTags: Array.isArray(body.requiredTags) ? normalizeTags(body.requiredTags) : null,
        protectedPayload: typeof body.protected === "boolean" ? body.protected : null,
        actor: `api:${key?.name ?? "key"}`,
      });

      res.status(result.created ? 201 : 200).json(serializeAsset(result.asset));
    })
  );

  router.post(
    "/apps/:appSlug/assets/:key/link",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const db = await requireDb();
      const rows = await db
        .select()
        .from(assets)
        .where(and(eq(assets.appId, app.id), eq(assets.key, req.params.key)))
        .limit(1);
      if (rows.length === 0) throw notFound(`Asset "${req.params.key}" not found`);
      const body = (req.body ?? {}) as Record<string, unknown>;
      const expiresMinutes = await validateLinkParams(body.expiresMinutes);
      const result = await createAssetLink({
        app,
        asset: rows[0],
        expiresMinutes,
        maxDownloads:
          typeof body.maxDownloads === "number" ? Math.trunc(body.maxDownloads) : null,
        actor: `api:${key?.name ?? "key"}`,
      });
      res.status(201).json({
        url: `${originFrom(req)}${result.path}`,
        path: result.path,
        expiresAt: result.expiresAt,
        maxDownloads: result.maxDownloads,
      });
    })
  );

  router.get(
    "/apps/:appSlug/libraries",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await getDb();
      if (!db) throw notFound("Database unavailable");

      const rows = await db
        .select()
        .from(libraries)
        .where(sql`${libraries.appId} IS NULL OR ${libraries.appId} = ${app.id}`)
        .orderBy(asc(libraries.slug));

      res.json({
        libraries: rows.map(row => ({
          slug: row.slug,
          name: row.name,
          description: row.description,
          version: row.version,
          entry: row.entryUrl,
          manifest: row.manifestJson,
          scope: row.appId ? "app" : "global",
          updatedAt: row.updatedAt.toISOString(),
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/releases",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const environment = environmentFrom(req);
      const body = req.body as Record<string, unknown>;
      const note = typeof body.note === "string" ? body.note.slice(0, 255) : null;
      const channel =
        typeof body.channel === "string" && body.channel.trim()
          ? body.channel.trim().slice(0, 32)
          : "stable";

      const release = await publishRelease(
        app,
        environment,
        note,
        `api:${key?.name ?? "key"}`,
        channel
      );

      res.status(201).json({
        id: release.id,
        version: release.version,
        environment: release.environment,
        channel: release.channel,
        note: release.note,
        createdAt: release.createdAt.toISOString(),
      });
    })
  );

  router.get(
    "/apps/:appSlug/security",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const security = await getSecurity(app.id);
      res.json(publicSecurity(security));
    })
  );

  router.patch(
    "/apps/:appSlug/security",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const updated = await updateSecurity(app.id, {
        heartbeatEnabled: typeof body.heartbeatEnabled === "boolean" ? body.heartbeatEnabled : undefined,
        heartbeatIntervalSec:
          typeof body.heartbeatIntervalSec === "number" ? body.heartbeatIntervalSec : undefined,
        heartbeatGraceSec:
          typeof body.heartbeatGraceSec === "number" ? body.heartbeatGraceSec : undefined,
        payloadProtection:
          typeof body.payloadProtection === "boolean" ? body.payloadProtection : undefined,
        forceUpdate: typeof body.forceUpdate === "boolean" ? body.forceUpdate : undefined,
        minAppVersion:
          body.minAppVersion === null || typeof body.minAppVersion === "string"
            ? (body.minAppVersion as string | null)
            : undefined,
        forceUpdateMessage:
          typeof body.forceUpdateMessage === "string" ? body.forceUpdateMessage : undefined,
        latestAppVersion:
          body.latestAppVersion === null || typeof body.latestAppVersion === "string"
            ? (body.latestAppVersion as string | null)
            : undefined,
        updateUrl:
          body.updateUrl === null || typeof body.updateUrl === "string"
            ? (body.updateUrl as string | null)
            : undefined,
        updateTitle: typeof body.updateTitle === "string" ? body.updateTitle : undefined,
        updateMessage: typeof body.updateMessage === "string" ? body.updateMessage : undefined,
        updateButtonLabel:
          typeof body.updateButtonLabel === "string" ? body.updateButtonLabel : undefined,
        updateSplashImageUrl:
          body.updateSplashImageUrl === null || typeof body.updateSplashImageUrl === "string"
            ? (body.updateSplashImageUrl as string | null)
            : undefined,
        licenseRequired:
          typeof body.licenseRequired === "boolean" ? body.licenseRequired : undefined,
        hwidEnforcement:
          typeof body.hwidEnforcement === "boolean" ? body.hwidEnforcement : undefined,
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "security.update",
        entity: "app",
        entityId: app.slug,
      });
      res.json(publicSecurity(updated));
    })
  );

  router.get(
    "/apps/:appSlug/protection",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const policy = await getProtectionPolicy(app.id);
      const signing = endpointSigningPublicKey();
      res.setHeader("Cache-Control", "private, no-store");
      res.json({
        app: { slug: app.slug, name: app.name },
        policy: publicProtectionPolicy(policy),
        signing: signing
          ? { algorithm: "Ed25519", keyId: signing.keyId, publicKey: signing.publicKey }
          : null,
      });
    })
  );
  router.patch(
    "/apps/:appSlug/protection",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const policy = await updateProtectionPolicy(app.id, body as ProtectionPatch);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "protection.update",
        entity: "protection",
        entityId: String(app.id),
        meta: {
          selfDestructEnabled: policy.selfDestructEnabled,
          selfDestructMode: policy.selfDestructMode,
          memoryOnlyAssets: policy.memoryOnlyAssets,
          endpointDiscovery: policy.endpointDiscovery,
        },
      });
      res.json(publicProtectionPolicy(policy));
    })
  );
  router.get(
    "/apps/:appSlug/protection/endpoint-key",
    wrap(async (req, res) => {
      checkRateLimit(`protection-key:${req.ip ?? "unknown"}`, 120);
      const app = await findAppBySlug(req.params.appSlug);
      const policy = await getProtectionPolicy(app.id);
      if (!policy.endpointDiscovery) throw notFound("Endpoint discovery is disabled");
      const signing = endpointSigningPublicKey();
      if (!signing) {
        throw new ApiError(503, "signing_unavailable", "Endpoint signing key is not configured");
      }
      res.setHeader("Cache-Control", "public, max-age=60, must-revalidate");
      res.json({ algorithm: "Ed25519", keyId: signing.keyId, publicKey: signing.publicKey });
    })
  );
  router.get(
    "/apps/:appSlug/protection/endpoint-manifest",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
        allowPublic: true,
      });
      const policy = await getProtectionPolicy(app.id);
      if (!policy.endpointDiscovery) throw notFound("Endpoint discovery is disabled");
      const snapshot = await resolveJumpLink(originFrom(req));
      const trustedOrigin =
        Boolean(String(process.env.PUBLIC_BASE_URL ?? "").trim()) ||
        snapshot.source === "configured";
      if (process.env.NODE_ENV === "production" && !trustedOrigin) {
        throw new ApiError(
          503,
          "endpoint_origin_unconfigured",
          "Set PUBLIC_BASE_URL or a workspace apiBaseUrl before signing endpoint manifests"
        );
      }
      const signedUrls = [snapshot.apiBase, ...(snapshot.mirrors ?? [])];
      if (
        process.env.NODE_ENV === "production" &&
        signedUrls.some(url => !url.startsWith("https://"))
      ) {
        throw new ApiError(
          503,
          "endpoint_origin_insecure",
          "Signed endpoint manifests require HTTPS URLs in production"
        );
      }
      const envelope = buildEndpointManifest({
        appSlug: app.slug,
        apiBase: snapshot.apiBase,
        mirrors: snapshot.mirrors ?? [],
        ttlSec: policy.endpointTtlSec,
        policy,
      });
      if (!envelope) {
        throw new ApiError(503, "signing_unavailable", "Endpoint signing key is not configured");
      }
      res.setHeader("Cache-Control", "private, no-store");
      res.json(envelope);
    })
  );
  router.post(
    "/apps/:appSlug/protection/attest",
    wrap(async (req, res) => {
      const { app, key, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
        allowSession: true,
      });
      const security = await getSecurity(app.id);
      const policy = await getProtectionPolicy(app.id);
      const signingConfigured = Boolean(endpointSigningPublicKey());
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      if (!hwid) throw badRequest("hwid is required");
      if (session && (!session.hwid || normalizeHwid(session.hwid) !== hwid)) {
        throw forbidden("The runtime session is not bound to this HWID");
      }
      const licenseKey = licenseKeyFromRequest(req, body);
      const license =
        security.licenseRequired && licenseKey
          ? await validateLicense(app, licenseKey, hwid)
          : security.licenseRequired
            ? { valid: false, reason: "license_missing" }
            : { valid: true };
      const decision = evaluateProtectionAttestation({
        policy,
        licenseRequired: security.licenseRequired,
        licenseValid: Boolean(license.valid),
        binarySha256: typeof body.binarySha256 === "string" ? body.binarySha256 : null,
        signatureSha256:
          typeof body.signatureSha256 === "string" ? body.signatureSha256 : null,
      });
      const destructive =
        decision.action === "quarantine" || decision.action === "purge";
      const command = destructive
        ? issueDestructCommand({
            appSlug: app.slug,
            appId: app.id,
            hwid,
            policy,
            reasons: decision.reasons,
          })
        : null;
      const effectiveAction = destructive && !command ? "lock" : decision.action;
      await logActivity({
        appId: app.id,
        actor: key ? `api:${key.name}` : "runtime",
        action: "protection.attest",
        entity: "protection",
        entityId: String(app.id),
        meta: {
          action: effectiveAction,
          reasons: decision.reasons,
          hasCommand: Boolean(command),
        },
      });
      res.setHeader("Cache-Control", "private, no-store");
      res.status(decision.valid ? 200 : 403).json({
        ...decision,
        action: effectiveAction,
        command,
        commandIssued: Boolean(command),
        signingConfigured,
      });
    })
  );

  router.get(
    "/apps/:appSlug/patches",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const patches = await listContractPatches(app.id);
      res.setHeader("Cache-Control", "private, no-store");
      res.json({ patches: patches.map(contractPatchAdminView) });
    })
  );
  router.post(
    "/apps/:appSlug/patches",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const created = await createContractPatch(
        app.id,
        contractPatchCreateInput(body),
        `api:${key?.name ?? "key"}`
      );
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "compatibility.patch.create",
        entity: "contractPatch",
        entityId: String(created.id),
        meta: {
          name: created.name,
          version: created.version,
          sourceContract: created.sourceContract,
          targetContract: created.targetContract,
          status: created.status,
        },
      });
      res.status(201).json(contractPatchAdminView(created));
    })
  );
  router.patch(
    "/apps/:appSlug/patches/:id",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const patchId = Number(req.params.id);
      if (!Number.isInteger(patchId) || patchId <= 0) throw badRequest("invalid patch id");
      const body = (req.body ?? {}) as Record<string, unknown>;
      const updated = await updateContractPatch(
        app.id,
        patchId,
        contractPatchUpdateInput(body)
      );
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "compatibility.patch.update",
        entity: "contractPatch",
        entityId: String(updated.id),
        meta: { status: updated.status, version: updated.version },
      });
      res.json(contractPatchAdminView(updated));
    })
  );
  router.delete(
    "/apps/:appSlug/patches/:id",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const patchId = Number(req.params.id);
      if (!Number.isInteger(patchId) || patchId <= 0) throw badRequest("invalid patch id");
      await deleteContractPatch(app.id, patchId);
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "compatibility.patch.delete",
        entity: "contractPatch",
        entityId: String(patchId),
      });
      res.status(204).end();
    })
  );
  router.get(
    "/apps/:appSlug/compatibility",
    wrap(async (req, res) => {
      const { app } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "read",
        allowSession: true,
        allowPublic: true,
      });
      const appVersion = normalizeContractAppVersion(
        queryText(req.query.appVersion) ??
          (typeof req.headers["x-cyber-plague-app-version"] === "string"
            ? req.headers["x-cyber-plague-app-version"]
            : null)
      );
      const contractVersion = normalizeContractVersionNumber(
        queryText(req.query.contractVersion) ??
          (typeof req.headers["x-cyber-plague-contract"] === "string"
            ? req.headers["x-cyber-plague-contract"]
            : null)
      );
      const platform = normalizeContractPlatform(queryText(req.query.platform) ?? "android");
      const channel = normalizeContractChannel(queryText(req.query.channel) ?? "stable");
      const patch = await selectContractPatch({
        appId: app.id,
        appVersion,
        contractVersion,
        platform,
        channel,
      });
      const upToDate =
        contractVersion !== null && contractVersion >= CONTRACT_PATCH_TARGET_VERSION;
      res.setHeader("Cache-Control", "private, no-store");
      if (!patch) {
        res.json({
          app: { slug: app.slug, name: app.name },
          appVersion,
          contractVersion,
          targetContract: CONTRACT_PATCH_TARGET_VERSION,
          platform,
          channel,
          patch: null,
          upToDate,
          reason: upToDate ? "up_to_date" : "no_patch",
          signingConfigured: Boolean(endpointSigningPublicKey()),
        });
        return;
      }
      const built = buildContractPatchEnvelope({
        appSlug: app.slug,
        patch,
        appVersion,
      });
      if (!built) {
        throw new ApiError(503, "signing_unavailable", "Contract patch signing key is not configured");
      }
      res.setHeader("ETag", contractPatchEtag(patch, appVersion));
      res.setHeader("X-Cyber-Plague-Patch-Id", String(patch.id));
      res.setHeader("X-Cyber-Plague-Patch-Version", String(patch.version));
      res.json({
        app: { slug: app.slug, name: app.name },
        appVersion,
        contractVersion,
        targetContract: CONTRACT_PATCH_TARGET_VERSION,
        platform,
        channel,
        patch: contractPatchSummary(patch),
        envelope: built.envelope,
        expiresAt: built.expiresAt,
        upToDate: false,
      });
    })
  );
  router.post(
    "/apps/:appSlug/compatibility/ack",
    wrap(async (req, res) => {
      const { app, key, session } = await resolveProtectedRuntimeAccess(req, req.params.appSlug, {
        scope: "write",
        allowSession: true,
      });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const patchId = Number(body.patchId);
      if (!Number.isInteger(patchId) || patchId <= 0) throw badRequest("patchId is required");
      const status = String(body.status ?? "");
      if (status !== "applied" && status !== "failed" && status !== "rejected") {
        throw badRequest("status must be applied, failed or rejected");
      }
      const requestedHwid = normalizeHwid(body.hwid ?? req.headers["x-cyber-plague-hwid"]);
      const sessionHwid = normalizeHwid(session?.hwid);
      if (sessionHwid && requestedHwid && sessionHwid !== requestedHwid) {
        throw forbidden("The runtime session is not bound to this HWID");
      }
      const hwid = requestedHwid || sessionHwid;
      const sourceContract =
        body.sourceContract === undefined || body.sourceContract === null
          ? null
          : Number(body.sourceContract);
      const targetContract =
        body.targetContract === undefined || body.targetContract === null
          ? null
          : Number(body.targetContract);
      if (sourceContract !== null && !Number.isInteger(sourceContract)) {
        throw badRequest("sourceContract must be an integer");
      }
      if (targetContract !== null && !Number.isInteger(targetContract)) {
        throw badRequest("targetContract must be an integer");
      }
      const latencyMs =
        body.latencyMs === undefined || body.latencyMs === null
          ? null
          : Number(body.latencyMs);
      if (latencyMs !== null && (!Number.isFinite(latencyMs) || latencyMs < 0)) {
        throw badRequest("latencyMs must be a non-negative number");
      }
      const subject = contractPatchSubject(hwid, session?.sessionId);
      await recordContractPatchEvent({
        appId: app.id,
        patchId,
        subject,
        hwidHash: contractPatchHwidHash(hwid),
        platform:
          typeof body.platform === "string"
            ? normalizeContractPlatform(body.platform)
            : null,
        appVersion: normalizeContractAppVersion(body.appVersion ?? null),
        sourceContract,
        targetContract,
        status,
        error: typeof body.error === "string" ? body.error : null,
        latencyMs,
      });
      await logActivity({
        appId: app.id,
        actor: key ? `api:${key.name}` : "runtime",
        action: "compatibility.ack",
        entity: "contractPatch",
        entityId: String(patchId),
        meta: { status, subject },
      });
      res.status(202).json({ ok: true, patchId, status, subject });
    })
  );

  router.get(
    "/apps/:appSlug/hwid-bans",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const db = await requireDb();
      const rows = await db
        .select()
        .from(hwidBans)
        .where(eq(hwidBans.appId, app.id))
        .orderBy(desc(hwidBans.createdAt))
        .limit(500);
      res.json({
        bans: rows.map(row => ({
          id: row.id,
          hwid: row.hwid,
          reason: row.reason,
          active: row.active,
          expiresAt: row.expiresAt?.toISOString() ?? null,
          createdAt: row.createdAt.toISOString(),
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/hwid-bans",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const db = await requireDb();
      const body = (req.body ?? {}) as Record<string, unknown>;
      const hwid = normalizeHwid(body.hwid);
      if (!hwid) throw badRequest("hwid is required");
      const expiresAt = parseOptionalDate(body.expiresAt);
      await db
        .insert(hwidBans)
        .values({
          appId: app.id,
          hwid,
          reason: typeof body.reason === "string" ? body.reason.slice(0, 255) : null,
          expiresAt,
          createdBy: `api:${key?.name ?? "key"}`,
        })
        .onDuplicateKeyUpdate({
          set: {
            active: true,
            reason: typeof body.reason === "string" ? body.reason.slice(0, 255) : null,
            expiresAt,
          },
        });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "hwid.ban",
        entity: "hwid",
        entityId: hwid,
      });
      res.status(201).json({ ok: true, hwid, expiresAt: expiresAt?.toISOString() ?? null });
    })
  );

  router.delete(
    "/apps/:appSlug/hwid-bans/:id",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const db = await requireDb();
      const id = Number(req.params.id);
      if (!Number.isInteger(id)) throw badRequest("id must be an integer");
      await db.delete(hwidBans).where(and(eq(hwidBans.appId, app.id), eq(hwidBans.id, id)));
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "hwid.remove",
        entity: "hwid",
        entityId: id,
      });
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/announcements",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const rows = await listAnnouncements(app.id);
      const now = new Date();
      const audience = await audienceFromRequest(req, app.id);
      const audienceTags = (audience.group?.tagsJson ?? []) as string[];
      const visible = keyCanManage(key)
        ? rows
        : rows.filter(
            row =>
              row.active &&
              (!row.startsAt || row.startsAt <= now) &&
              (!row.endsAt || row.endsAt >= now) &&
              hasAnyTag(row.audienceTagsJson ?? [], audienceTags)
          );
      res.json({
        announcements: visible.map(row => ({
          id: row.id,
          title: row.title,
          body: row.body,
          couponCode: row.couponCode,
          severity: row.severity,
          audienceTags: row.audienceTagsJson ?? [],
          startsAt: row.startsAt?.toISOString() ?? null,
          endsAt: row.endsAt?.toISOString() ?? null,
          active: row.active,
          dismissible: row.dismissible,
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/announcements",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const created = await createAnnouncement({
        appId: app.id,
        title: typeof body.title === "string" ? body.title : "",
        body: typeof body.body === "string" ? body.body : "",
        couponCode: typeof body.couponCode === "string" ? body.couponCode : null,
        severity:
          body.severity === "warning" || body.severity === "critical" ? body.severity : "info",
        audienceTags: normalizeTags(body.audienceTags),
        startsAt: parseOptionalDate(body.startsAt),
        endsAt: parseOptionalDate(body.endsAt),
        active: body.active !== false,
        dismissible: body.dismissible !== false,
        createdBy: `api:${key?.name ?? "key"}`,
      });
      res.status(201).json({ id: created.id, title: created.title });
    })
  );

  router.patch(
    "/apps/:appSlug/announcements/:id",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const updated = await updateAnnouncement(Number(req.params.id), {
        ...(typeof body.title === "string" ? { title: body.title } : {}),
        ...(typeof body.body === "string" ? { body: body.body } : {}),
        ...(body.couponCode !== undefined
          ? { couponCode: typeof body.couponCode === "string" ? body.couponCode : null }
          : {}),
        ...(body.severity === "info" || body.severity === "warning" || body.severity === "critical"
          ? { severity: body.severity }
          : {}),
        ...(body.audienceTags !== undefined ? { audienceTags: normalizeTags(body.audienceTags) } : {}),
        ...(body.startsAt !== undefined ? { startsAt: parseOptionalDate(body.startsAt) } : {}),
        ...(body.endsAt !== undefined ? { endsAt: parseOptionalDate(body.endsAt) } : {}),
        ...(typeof body.active === "boolean" ? { active: body.active } : {}),
        ...(typeof body.dismissible === "boolean" ? { dismissible: body.dismissible } : {}),
      });
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "announcement.update",
        entity: "announcement",
        entityId: updated.id,
      });
      res.json({ ok: true, id: updated.id });
    })
  );

  router.delete(
    "/apps/:appSlug/announcements/:id",
    wrap(async (req, res) => {
      const { app, key } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      await removeAnnouncement(Number(req.params.id));
      await logActivity({
        appId: app.id,
        actor: `api:${key?.name ?? "key"}`,
        action: "announcement.delete",
        entity: "announcement",
        entityId: req.params.id,
      });
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/variants",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const rows = await listVariants(app.id);
      res.json({
        variants: rows.map(row => ({
          id: row.id,
          name: row.name,
          group: row.groupSlug,
          devicePattern: row.devicePattern,
          priority: row.priority,
          enabled: row.enabled,
          payload: row.payloadJson,
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/variants",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const payload = assertJsonObject(body.payload, "payload");
      const created = await createVariant({
        appId: app.id,
        name: typeof body.name === "string" ? body.name : "",
        groupSlug: typeof body.group === "string" ? body.group : null,
        devicePattern: typeof body.devicePattern === "string" ? body.devicePattern : null,
        payload,
        priority: typeof body.priority === "number" ? body.priority : 100,
        enabled: body.enabled !== false,
      });
      res.status(201).json({ id: created.id, name: created.name });
    })
  );

  router.patch(
    "/apps/:appSlug/variants/:id",
    wrap(async (req, res) => {
      await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const updated = await updateVariant(Number(req.params.id), {
        ...(typeof body.name === "string" ? { name: body.name } : {}),
        ...(body.group !== undefined
          ? { groupSlug: typeof body.group === "string" ? body.group : null }
          : {}),
        ...(body.devicePattern !== undefined
          ? { devicePattern: typeof body.devicePattern === "string" ? body.devicePattern : null }
          : {}),
        ...(body.payload !== undefined ? { payload: assertJsonObject(body.payload, "payload") } : {}),
        ...(typeof body.priority === "number" ? { priority: body.priority } : {}),
        ...(typeof body.enabled === "boolean" ? { enabled: body.enabled } : {}),
      });
      res.json({ ok: true, id: updated.id });
    })
  );

  router.delete(
    "/apps/:appSlug/variants/:id",
    wrap(async (req, res) => {
      await resolveAccess(req, req.params.appSlug, { scope: "write" });
      await removeVariant(Number(req.params.id));
      res.status(204).end();
    })
  );

  router.get(
    "/apps/:appSlug/schedules",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const rows = await listSchedules(app.id);
      res.json({
        schedules: rows.map(row => ({
          id: row.id,
          name: row.name,
          action: row.action,
          payload: row.payloadJson,
          runAt: row.runAt.toISOString(),
          status: row.status,
          lastError: row.lastError,
          appliedAt: row.appliedAt?.toISOString() ?? null,
        })),
      });
    })
  );

  router.post(
    "/apps/:appSlug/schedules",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      const action = body.action;
      if (
        action !== "config.set" &&
        action !== "flag.set" &&
        action !== "status.set" &&
        action !== "announcement.create"
      ) {
        throw badRequest("Unsupported schedule action");
      }
      const runAt = parseOptionalDate(body.runAt);
      if (!runAt) throw badRequest("runAt is required");
      const created = await createSchedule({
        appId: app.id,
        name: typeof body.name === "string" ? body.name : "Mudança agendada",
        action,
        payload: assertJsonObject(body.payload, "payload"),
        runAt,
      });
      res.status(201).json({ id: created.id, runAt: created.runAt.toISOString() });
    })
  );

  router.patch(
    "/apps/:appSlug/schedules/:id/cancel",
    wrap(async (req, res) => {
      await resolveAccess(req, req.params.appSlug, { scope: "write" });
      await cancelSchedule(Number(req.params.id));
      res.json({ ok: true });
    })
  );

  router.post(
    "/apps/:appSlug/schedules/:id/run",
    wrap(async (req, res) => {
      await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const result = await runScheduleNow(Number(req.params.id));
      res.json(result);
    })
  );

  router.get(
    "/apps/:appSlug/errors",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "read" });
      const { limit, offset } = paginationFrom(req);
      const level =
        req.query.level === "warn" || req.query.level === "error" || req.query.level === "fatal"
          ? req.query.level
          : undefined;
      const [stats, list] = await Promise.all([
        errorStats(app.id),
        listErrors({
          appId: app.id,
          limit,
          offset,
          q: typeof req.query.q === "string" ? req.query.q : undefined,
          level,
          resolved:
            req.query.resolved === "true" ? true : req.query.resolved === "false" ? false : undefined,
        }),
      ]);
      res.json({ stats, ...list });
    })
  );

  router.patch(
    "/apps/:appSlug/errors/:id",
    wrap(async (req, res) => {
      await resolveAccess(req, req.params.appSlug, { scope: "write" });
      const body = (req.body ?? {}) as Record<string, unknown>;
      await resolveError(Number(req.params.id), body.resolved !== false);
      res.json({ ok: true });
    })
  );

  router.delete(
    "/apps/:appSlug/errors",
    wrap(async (req, res) => {
      const { app } = await resolveAccess(req, req.params.appSlug, { scope: "write" });
      await clearErrors(app.id);
      res.status(204).end();
    })
  );

  router.use((req, _res, next) => {
    next(new ApiError(404, "not_found", `No route for ${req.method} ${req.originalUrl}`));
  });

  router.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (error instanceof ApiError) {
      if (error.code === "rate_limited") {
        const retryAfter = (error.details as { retryAfter?: number } | undefined)?.retryAfter ?? 60;
        res.setHeader("Retry-After", String(retryAfter));
      }
      res.locals.errorCode = error.code;
      res.locals.errorMessage = error.message;
      res.status(error.status).json({
        error: {
          code: error.code,
          message: localizeApiMessage(error.message),
          ...(error.details !== undefined ? { details: error.details } : {}),
        },
      });
      return;
    }

    console.error("[API] Unhandled error:", error);
    res.locals.errorCode = "internal_error";
    res.locals.errorMessage = error instanceof Error ? error.message : String(error);
    res.status(500).json({
      error: {
        code: "internal_error",
        message: localizeApiMessage("Unexpected server error"),
      },
    });
  });

  app.options("/.well-known/cyberplague.json", (_req, res) => {
    setJumpCors(res);
    res.status(204).end();
  });
  app.get("/.well-known/cyberplague.json", wrap(sendJumpLink));
  // The platform keeps /api/* public on private sites, so this alias works
  // even before the owner switches the published site to public visibility.
  app.options("/api/.well-known/cyberplague.json", (_req, res) => {
    setJumpCors(res);
    res.status(204).end();
  });
  app.get("/api/.well-known/cyberplague.json", wrap(sendJumpLink));

  app.use("/api/v1", router);
}
