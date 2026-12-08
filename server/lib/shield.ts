import crypto from "node:crypto";
import { and, desc, eq, gte } from "drizzle-orm";
import {
  appShield,
  behaviorSamples,
  shieldChallenges,
  shieldSessions,
  type App,
  type AppSecurity,
  type ShieldSignals,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { ApiError, badRequest, forbidden, notFound, unauthorized } from "./http-error";
import {
  issueSessionToken,
  normalizeHwid,
  signAppPayload,
  verifyAppPayload,
  verifySessionTokenWithSecret,
  type SessionTokenPayload,
} from "./security";
import { shadowSubject } from "./shadow";

export const SHIELD_LIMITS = {
  minSessionTtlSec: 60,
  maxSessionTtlSec: 3600,
  minChallengeIntervalSec: 30,
  maxChallengeIntervalSec: 3600,
  minChallengeTtlSec: 5,
  maxChallengeTtlSec: 120,
  minKeepaliveSec: 15,
  maxKeepaliveSec: 300,
  minGrantTtlSec: 30,
  maxGrantTtlSec: 900,
  maxBehaviorSamples: 120,
} as const;

export type ShieldPolicyPatch = {
  enabled?: boolean;
  sessionTtlSec?: number;
  challengeEnabled?: boolean;
  challengeIntervalSec?: number;
  challengeTtlSec?: number;
  maxChallengeFailures?: number;
  blockOnDebugger?: boolean;
  blockOnHook?: boolean;
  blockOnEmulator?: boolean;
  riskThreshold?: number;
  responseEncryption?: boolean;
  keepaliveSec?: number;
  assetGrantRequired?: boolean;
  grantTtlSec?: number;
  vmEnabled?: boolean;
  halEnabled?: boolean;
  behaviorSync?: boolean;
  offProcessEnabled?: boolean;
};

export type ShieldAssessment = {
  risk: number;
  reasons: string[];
  blocked: boolean;
};

export type ShieldProfile = {
  smoothing: number;
  inputSmoothing: number;
  pollingMs: number;
  burstLimit: number;
  confidence: number;
  samples: number;
  source: "default" | "observed";
};

export type ShieldHalPolicy = {
  enabled: boolean;
  maxReadBytes: number;
  timeoutMs: number;
  retries: number;
  retryDelayMs: number;
  alignment: number;
  fallback: "safe";
};

const RESPONSE_MAGIC = Buffer.from("NXRES1");
const GRANT_TYPE = "asset_grant";

function clamp(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

function toInt(value: unknown): number | undefined {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? Math.trunc(parsed) : undefined;
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function randomId(bytes = 16): string {
  return crypto.randomBytes(bytes).toString("hex");
}

export function normalizeShieldSignals(input: unknown): ShieldSignals {
  const source = (input ?? {}) as Record<string, unknown>;
  const signature = typeof source.signature === "string" ? source.signature : undefined;
  return {
    debugger: source.debugger === true,
    hooked: source.hooked === true || source.hook === true,
    emulator: source.emulator === true,
    rooted: source.rooted === true,
    tampered: source.tampered === true,
    analysis: source.analysis === true,
    signature: signature ? sha256Hex(signature).slice(0, 32) : undefined,
    appVersion:
      typeof source.appVersion === "string" ? source.appVersion.trim().slice(0, 40) : undefined,
    uptimeSec: Math.max(0, Math.min(toInt(source.uptimeSec) ?? 0, 31_536_000)),
    source: typeof source.source === "string" ? source.source.trim().slice(0, 40) : undefined,
  };
}

export function evaluateShieldSignals(
  input: ShieldSignals,
  policy: {
    blockOnDebugger: boolean;
    blockOnHook: boolean;
    blockOnEmulator: boolean;
    riskThreshold: number;
  }
): ShieldAssessment {
  const reasons: string[] = [];
  let risk = 0;

  if (input.tampered) {
    risk += 100;
    reasons.push("tampered");
  }
  if (input.debugger) {
    risk += 70;
    reasons.push("debugger");
  }
  if (input.hooked) {
    risk += 60;
    reasons.push("hook");
  }
  if (input.analysis) {
    risk += 55;
    reasons.push("analysis");
  }
  if (input.rooted) {
    risk += 25;
    reasons.push("root");
  }
  if (input.emulator) {
    risk += 15;
    reasons.push("emulator");
  }

  const blocked =
    Boolean(input.tampered) ||
    (policy.blockOnDebugger && Boolean(input.debugger)) ||
    (policy.blockOnHook && Boolean(input.hooked)) ||
    (policy.blockOnEmulator && Boolean(input.emulator)) ||
    risk >= policy.riskThreshold;

  if (risk >= policy.riskThreshold && !reasons.includes("risk_threshold")) {
    reasons.push("risk_threshold");
  }

  return { risk: clamp(risk, 0, 100), reasons, blocked };
}

export async function getShieldConfig(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const existing = await db.select().from(appShield).where(eq(appShield.appId, appId)).limit(1);
  if (existing.length > 0) return existing[0];
  await db.insert(appShield).values({ appId }).onDuplicateKeyUpdate({ set: { appId } });
  const created = await db.select().from(appShield).where(eq(appShield.appId, appId)).limit(1);
  return created[0];
}

export function publicShieldConfig(config: typeof appShield.$inferSelect) {
  return {
    enabled: config.enabled,
    sessionTtlSec: config.sessionTtlSec,
    challengeEnabled: config.challengeEnabled,
    challengeIntervalSec: config.challengeIntervalSec,
    challengeTtlSec: config.challengeTtlSec,
    maxChallengeFailures: config.maxChallengeFailures,
    blockOnDebugger: config.blockOnDebugger,
    blockOnHook: config.blockOnHook,
    blockOnEmulator: config.blockOnEmulator,
    riskThreshold: config.riskThreshold,
    responseEncryption: config.responseEncryption,
    keepaliveSec: config.keepaliveSec,
    assetGrantRequired: config.assetGrantRequired,
    grantTtlSec: config.grantTtlSec,
    vmEnabled: config.vmEnabled,
    halEnabled: config.halEnabled,
    behaviorSync: config.behaviorSync,
    offProcessEnabled: config.offProcessEnabled,
  };
}

export function shieldHalPolicy(config: typeof appShield.$inferSelect): ShieldHalPolicy {
  return {
    enabled: config.halEnabled,
    maxReadBytes: 4096,
    timeoutMs: 120,
    retries: 2,
    retryDelayMs: 25,
    alignment: 8,
    fallback: "safe",
  };
}

export async function updateShieldConfig(appId: number, patch: ShieldPolicyPatch) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await getShieldConfig(appId);

  const ranges: Array<[keyof ShieldPolicyPatch, number, number, string]> = [
    ["sessionTtlSec", SHIELD_LIMITS.minSessionTtlSec, SHIELD_LIMITS.maxSessionTtlSec, "sessionTtlSec"],
    [
      "challengeIntervalSec",
      SHIELD_LIMITS.minChallengeIntervalSec,
      SHIELD_LIMITS.maxChallengeIntervalSec,
      "challengeIntervalSec",
    ],
    ["challengeTtlSec", SHIELD_LIMITS.minChallengeTtlSec, SHIELD_LIMITS.maxChallengeTtlSec, "challengeTtlSec"],
    ["maxChallengeFailures", 1, 10, "maxChallengeFailures"],
    ["riskThreshold", 0, 100, "riskThreshold"],
    ["keepaliveSec", SHIELD_LIMITS.minKeepaliveSec, SHIELD_LIMITS.maxKeepaliveSec, "keepaliveSec"],
    ["grantTtlSec", SHIELD_LIMITS.minGrantTtlSec, SHIELD_LIMITS.maxGrantTtlSec, "grantTtlSec"],
  ];
  for (const [key, min, max, label] of ranges) {
    const value = patch[key];
    if (value === undefined) continue;
    if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
      throw badRequest(`${label} must be between ${min} and ${max}`);
    }
  }

  await db.update(appShield).set(patch).where(eq(appShield.appId, appId));
  return getShieldConfig(appId);
}

export async function createShieldSession(input: {
  app: App;
  security: AppSecurity;
  hwid: string;
  member?: string | null;
  signals?: ShieldSignals;
  actor?: string;
}) {
  const hwid = normalizeHwid(input.hwid);
  if (!hwid) throw badRequest("hwid is required");
  const config = await getShieldConfig(input.app.id);
  const signals = normalizeShieldSignals(input.signals);
  const assessment = evaluateShieldSignals(signals, config);
  if (config.enabled && assessment.blocked) {
    throw new ApiError(
      403,
      "integrity_blocked",
      "Integrity signals exceeded the allowed risk for this app",
      { risk: assessment.risk, reasons: assessment.reasons }
    );
  }

  const sessionId = randomId(16);
  const keyEpoch = crypto.randomBytes(4).readUInt32BE(0) & 0x7fffffff;
  const subject = shadowSubject(input.app.id, hwid, input.member ?? null);
  const expiresAt = new Date(Date.now() + config.sessionTtlSec * 1000);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.insert(shieldSessions).values({
    appId: input.app.id,
    sessionId,
    subject,
    hwidHash: sha256Hex(hwid),
    keyEpoch,
    risk: assessment.risk,
    signalsJson: { ...signals },
    expiresAt,
  });
  const session = issueSessionToken(
    input.app,
    input.security,
    hwid,
    config.sessionTtlSec,
    { sessionId, keyEpoch }
  );
  return {
    token: session.token,
    expiresAt: session.expiresAt,
    sessionId,
    subject,
    keyEpoch,
    risk: assessment.risk,
    reasons: assessment.reasons,
    config: publicShieldConfig(config),
    challenge: {
      enabled: config.enabled && config.challengeEnabled,
      intervalSec: config.challengeIntervalSec,
      ttlSec: config.challengeTtlSec,
    },
    keepaliveSec: config.keepaliveSec,
    encryption: config.enabled && config.responseEncryption ? "NXRES1" : "none",
    hal: shieldHalPolicy(config),
  };
}

export async function getShieldSession(appId: number, sessionId: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(shieldSessions)
    .where(and(eq(shieldSessions.appId, appId), eq(shieldSessions.sessionId, sessionId)))
    .limit(1);
  return rows[0] ?? null;
}

export async function resolveShieldSession(
  app: App,
  security: AppSecurity,
  token: string | null | undefined,
  options: { hwid?: string | null; requireChallenge?: boolean } = {}
): Promise<{
  session: typeof shieldSessions.$inferSelect;
  payload: SessionTokenPayload;
  config: typeof appShield.$inferSelect;
}> {
  const payload = verifySessionTokenWithSecret(app, security, token);
  if (!payload?.sessionId) throw unauthorized("A valid Shield session is required");
  const session = await getShieldSession(app.id, payload.sessionId);
  if (!session) throw unauthorized("Shield session not found");
  if (session.status === "blocked") {
    throw new ApiError(403, "session_blocked", "This Shield session has been blocked");
  }
  if (session.status === "expired" || session.expiresAt.getTime() <= Date.now()) {
    if (session.status !== "expired") {
      const db = await getDb();
      if (db) {
        await db
          .update(shieldSessions)
          .set({ status: "expired" })
          .where(eq(shieldSessions.id, session.id));
      }
    }
    throw unauthorized("Shield session expired");
  }

  const hwid = normalizeHwid(options.hwid);
  if (!hwid) {
    throw unauthorized("HWID is required for this Shield session");
  }
  if (session.hwidHash !== sha256Hex(hwid)) {
    throw forbidden("Shield session does not match this HWID");
  }

  const config = await getShieldConfig(app.id);
  if (config.enabled && config.challengeEnabled && options.requireChallenge) {
    const last = session.lastChallengeAt?.getTime() ?? 0;
    const maxAge = config.challengeIntervalSec * 2000;
    if (!last || Date.now() - last > maxAge) {
      throw new ApiError(
        403,
        "challenge_required",
        "A recent integrity challenge is required before this operation"
      );
    }
  }

  if (Date.now() - session.lastSeenAt.getTime() > 15_000) {
    const db = await getDb();
    if (db) {
      await db
        .update(shieldSessions)
        .set({ lastSeenAt: new Date() })
        .where(eq(shieldSessions.id, session.id));
    }
  }

  return { session, payload, config };
}

export async function blockShieldSession(appId: number, sessionId: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .update(shieldSessions)
    .set({ status: "blocked", risk: 100 })
    .where(and(eq(shieldSessions.appId, appId), eq(shieldSessions.sessionId, sessionId)));
}

export async function renewShieldSession(input: {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  config: typeof appShield.$inferSelect;
}) {
  const expiresAt = new Date(Date.now() + input.config.sessionTtlSec * 1000);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .update(shieldSessions)
    .set({ expiresAt, lastSeenAt: new Date() })
    .where(eq(shieldSessions.id, input.session.id));
  const renewed = issueSessionToken(
    input.app,
    input.security,
    null,
    input.config.sessionTtlSec,
    { sessionId: input.session.sessionId, keyEpoch: input.session.keyEpoch }
  );
  return {
    token: renewed.token,
    expiresAt: renewed.expiresAt,
    nextKeepaliveSec: input.config.keepaliveSec,
  };
}

export async function revokeShieldSession(appId: number, sessionId: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .update(shieldSessions)
    .set({ status: "blocked" })
    .where(and(eq(shieldSessions.appId, appId), eq(shieldSessions.sessionId, sessionId)));
}

export async function listShieldSessions(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select({
      id: shieldSessions.id,
      sessionId: shieldSessions.sessionId,
      subject: shieldSessions.subject,
      hwidHash: shieldSessions.hwidHash,
      status: shieldSessions.status,
      risk: shieldSessions.risk,
      keyEpoch: shieldSessions.keyEpoch,
      lastSeenAt: shieldSessions.lastSeenAt,
      lastChallengeAt: shieldSessions.lastChallengeAt,
      challengeFailures: shieldSessions.challengeFailures,
      createdAt: shieldSessions.createdAt,
      expiresAt: shieldSessions.expiresAt,
    })
    .from(shieldSessions)
    .where(eq(shieldSessions.appId, appId))
    .orderBy(desc(shieldSessions.createdAt))
    .limit(Math.min(Math.max(limit, 1), 200));
}

export async function issueShieldChallenge(input: {
  app: App;
  session: typeof shieldSessions.$inferSelect;
  config: typeof appShield.$inferSelect;
}) {
  if (!input.config.enabled || !input.config.challengeEnabled) {
    return { required: false as const };
  }
  const nonce = randomId(24);
  const now = Date.now();
  const context = `cyberplague:${input.app.id}:${input.session.sessionId}:${nonce}:${now}`;
  const expiresAt = new Date(now + input.config.challengeTtlSec * 1000);
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.insert(shieldChallenges).values({
    appId: input.app.id,
    sessionId: input.session.sessionId,
    nonce,
    context,
    expiresAt,
  });
  return {
    required: true as const,
    challengeId: nonce,
    nonce,
    context,
    algorithm: "HMAC-SHA256",
    expiresAt: expiresAt.toISOString(),
    ttlSec: input.config.challengeTtlSec,
  };
}

export async function verifyShieldChallenge(input: {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  payload: SessionTokenPayload;
  config: typeof appShield.$inferSelect;
  challengeId: string;
  proof: string;
  signals?: ShieldSignals;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(shieldChallenges)
    .where(
      and(
        eq(shieldChallenges.appId, input.app.id),
        eq(shieldChallenges.sessionId, input.session.sessionId),
        eq(shieldChallenges.nonce, input.challengeId)
      )
    )
    .limit(1);
  const challenge = rows[0];
  if (!challenge) throw notFound("Challenge not found");
  if (challenge.status !== "pending") throw badRequest("Challenge was already used");
  if (challenge.expiresAt.getTime() <= Date.now()) {
    await db.update(shieldChallenges).set({ status: "failed" }).where(eq(shieldChallenges.id, challenge.id));
    throw new ApiError(410, "challenge_expired", "Challenge expired");
  }

  const expected = crypto
    .createHmac("sha256", Buffer.from(input.payload.sessionKey, "base64url"))
    .update(challenge.context)
    .digest();
  let provided: Buffer;
  try {
    provided = Buffer.from(String(input.proof ?? ""), "base64url");
  } catch {
    provided = Buffer.alloc(0);
  }
  const valid =
    provided.length === expected.length && crypto.timingSafeEqual(provided, expected);

  const signals = normalizeShieldSignals(input.signals);
  const assessment = evaluateShieldSignals(signals, input.config);
  if (!valid) {
    const failures = input.session.challengeFailures + 1;
    await db
      .update(shieldChallenges)
      .set({ status: "failed", risk: assessment.risk, signalsJson: { ...signals }, verifiedAt: new Date() })
      .where(eq(shieldChallenges.id, challenge.id));
    await db
      .update(shieldSessions)
      .set({
        challengeFailures: failures,
        risk: Math.max(input.session.risk, assessment.risk),
        status: failures >= input.config.maxChallengeFailures ? "blocked" : input.session.status,
      })
      .where(eq(shieldSessions.id, input.session.id));
    throw new ApiError(403, "challenge_failed", "Challenge proof did not match", {
      failures,
      blocked: failures >= input.config.maxChallengeFailures,
    });
  }

  if (input.config.enabled && assessment.blocked) {
    await db
      .update(shieldChallenges)
      .set({ status: "failed", risk: assessment.risk, signalsJson: { ...signals }, verifiedAt: new Date() })
      .where(eq(shieldChallenges.id, challenge.id));
    await blockShieldSession(input.app.id, input.session.sessionId);
    throw new ApiError(403, "integrity_blocked", "Integrity signals exceeded the allowed risk", {
      risk: assessment.risk,
      reasons: assessment.reasons,
    });
  }

  await db
    .update(shieldChallenges)
    .set({ status: "passed", risk: assessment.risk, signalsJson: { ...signals }, verifiedAt: new Date() })
    .where(eq(shieldChallenges.id, challenge.id));
  await db
    .update(shieldSessions)
    .set({
      lastChallengeAt: new Date(),
      challengeFailures: 0,
      risk: Math.max(input.session.risk, assessment.risk),
    })
    .where(eq(shieldSessions.id, input.session.id));
  return {
    ok: true,
    risk: Math.max(input.session.risk, assessment.risk),
    nextChallengeSec: input.config.challengeIntervalSec,
    reasons: assessment.reasons,
  };
}

export function issueAssetGrant(input: {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  asset: { key: string; version: number; sha256: string };
  ttlSec: number;
}) {
  const expiresAt = Math.floor(Date.now() / 1000) + clamp(input.ttlSec, 30, 900);
  return {
    token: signAppPayload(input.app, input.security, {
      typ: GRANT_TYPE,
      a: input.app.id,
      sid: input.session.sessionId,
      s: input.session.subject,
      k: input.asset.key,
      v: input.asset.version,
      h: input.asset.sha256,
      e: expiresAt,
    }),
    expiresAt: new Date(expiresAt * 1000).toISOString(),
  };
}

export function verifyAssetGrant(input: {
  app: App;
  security: AppSecurity;
  token: string | null | undefined;
  session: typeof shieldSessions.$inferSelect;
  asset: { key: string; version: number; sha256: string };
}): boolean {
  const payload = verifyAppPayload(input.app, input.security, input.token);
  if (!payload) return false;
  if (payload.typ !== GRANT_TYPE || payload.a !== input.app.id) return false;
  if (payload.sid !== input.session.sessionId || payload.s !== input.session.subject) return false;
  if (
    payload.k !== input.asset.key ||
    payload.v !== input.asset.version ||
    (input.asset.sha256 ? payload.h !== input.asset.sha256 : false)
  ) {
    return false;
  }
  const expiresAt = Number(payload.e);
  return Number.isFinite(expiresAt) && expiresAt * 1000 > Date.now();
}

export function responseKey(sessionKey: string): Buffer {
  return crypto.createHash("sha256").update(Buffer.from(sessionKey, "base64url")).update("response").digest();
}

export function encryptShieldResponse(
  data: unknown,
  sessionKey: string,
  aad: string
): Buffer {
  const key = responseKey(sessionKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(JSON.stringify(data), "utf8")),
    cipher.final(),
  ]);
  key.fill(0);
  return Buffer.concat([RESPONSE_MAGIC, iv, cipher.getAuthTag(), ciphertext]);
}

export function decryptShieldResponse(envelope: Buffer, sessionKey: string, aad: string): unknown {
  if (envelope.length < RESPONSE_MAGIC.length + 28) {
    throw badRequest("Invalid Shield response envelope");
  }
  const key = responseKey(sessionKey);
  const iv = envelope.subarray(RESPONSE_MAGIC.length, RESPONSE_MAGIC.length + 12);
  const tag = envelope.subarray(RESPONSE_MAGIC.length + 12, RESPONSE_MAGIC.length + 28);
  const ciphertext = envelope.subarray(RESPONSE_MAGIC.length + 28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(tag);
  const plain = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  key.fill(0);
  return JSON.parse(plain.toString("utf8"));
}

export function buildBehaviorProfile(
  samples: Array<{ inputRate: number; frameTimeMs: number; jitterMs: number }>
): ShieldProfile {
  if (samples.length === 0) {
    return {
      smoothing: 0.35,
      inputSmoothing: 0.3,
      pollingMs: 33,
      burstLimit: 6,
      confidence: 0,
      samples: 0,
      source: "default",
    };
  }
  const count = samples.length;
  const avg = (key: "inputRate" | "frameTimeMs" | "jitterMs") =>
    samples.reduce((sum, sample) => sum + Number(sample[key] || 0), 0) / count;
  const inputRate = avg("inputRate");
  const frameTime = avg("frameTimeMs");
  const jitter = avg("jitterMs");
  return {
    smoothing: Number(clamp(0.15 + jitter / 80 + frameTime / 120, 0.1, 0.9).toFixed(3)),
    inputSmoothing: Number(clamp(0.2 + inputRate / 200, 0.1, 0.85).toFixed(3)),
    pollingMs: Math.round(clamp(frameTime, 16, 50)),
    burstLimit: Math.round(clamp(12 - jitter / 10, 3, 12)),
    confidence: Number(Math.min(count / 30, 1).toFixed(3)),
    samples: count,
    source: "observed",
  };
}

export async function recordBehaviorSample(input: {
  appId: number;
  subject: string;
  deviceModel?: string | null;
  inputRate: number;
  frameTimeMs: number;
  jitterMs: number;
  sample?: Record<string, unknown>;
}) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const inputRate = clamp(Number(input.inputRate) || 0, 0, 240);
  const frameTimeMs = clamp(Number(input.frameTimeMs) || 0, 0, 1000);
  const jitterMs = clamp(Number(input.jitterMs) || 0, 0, 1000);
  await db.insert(behaviorSamples).values({
    appId: input.appId,
    subject: input.subject,
    deviceModel: input.deviceModel?.slice(0, 120) ?? null,
    inputRate,
    frameTimeMs,
    jitterMs,
    sampleJson: input.sample ?? null,
  });
  return { ok: true, inputRate, frameTimeMs, jitterMs };
}

export async function getBehaviorProfile(appId: number, subject: string): Promise<ShieldProfile> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select({
      inputRate: behaviorSamples.inputRate,
      frameTimeMs: behaviorSamples.frameTimeMs,
      jitterMs: behaviorSamples.jitterMs,
    })
    .from(behaviorSamples)
    .where(and(eq(behaviorSamples.appId, appId), eq(behaviorSamples.subject, subject)))
    .orderBy(desc(behaviorSamples.createdAt))
    .limit(50);
  return buildBehaviorProfile(rows);
}

export async function listBehaviorSamples(appId: number, limit = 50) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(behaviorSamples)
    .where(eq(behaviorSamples.appId, appId))
    .orderBy(desc(behaviorSamples.createdAt))
    .limit(Math.min(Math.max(limit, 1), SHIELD_LIMITS.maxBehaviorSamples));
}

export async function countRecentShieldSessions(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const rows = await db
    .select({ id: shieldSessions.id })
    .from(shieldSessions)
    .where(and(eq(shieldSessions.appId, appId), gte(shieldSessions.createdAt, since)));
  return rows.length;
}
