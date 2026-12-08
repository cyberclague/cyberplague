import crypto from "node:crypto";
import { and, eq } from "drizzle-orm";
import {
  appShield,
  assets,
  shieldChallenges,
  shieldSessions,
  type App,
  type AppSecurity,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { ApiError, badRequest, notFound } from "./http-error";
import type { SessionTokenPayload } from "./security";

/**
 * Validação híbrida de estado.
 *
 * O cliente envia um único hash canônico do estado que consegue observar. O
 * servidor compara esse hash com o estado publicado no Control Plane e, quando
 * recebe a lista de componentes, confere cada hash contra o asset armazenado.
 * O servidor nunca recebe bytes de memória nem confia em um hash sem challenge:
 * quando o Shield exige challenge, o proof HMAC precisa vincular o hash ao
 * contexto emitido pelo servidor.
 */
export const STATE_LIMITS = {
  maxComponents: 128,
  maxVersion: 1_000_000,
} as const;

export type StateComponent = {
  key: string;
  sha256: string;
  version: number;
};

export type StateVerifyInput = {
  app: App;
  security: AppSecurity;
  session: typeof shieldSessions.$inferSelect;
  payload: SessionTokenPayload;
  config: typeof appShield.$inferSelect;
  stateHash: string;
  components?: unknown;
  challengeId?: string | null;
  proof?: string | null;
};

export type StateVerifyResult = {
  valid: boolean;
  reasons: string[];
  stateHash: string;
  expectedStateHash: string;
  components: number;
  mismatches: string[];
  unhashedAssets: number;
  challengeVerified: boolean;
  policyVersion: string;
  checkedAt: string;
};

function sha256Hex(value: string | Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export function normalizeStateHash(value: unknown): string | null {
  const text = typeof value === "string" ? value.trim().toLowerCase() : "";
  return /^[a-f0-9]{64}$/.test(text) ? text : null;
}

export function normalizeStateComponents(input: unknown): StateComponent[] {
  if (input === undefined || input === null) return [];
  if (!Array.isArray(input)) throw badRequest("components must be an array");
  if (input.length > STATE_LIMITS.maxComponents) {
    throw badRequest(`components accepts at most ${STATE_LIMITS.maxComponents} entries`);
  }
  const byKey = new Map<string, StateComponent>();
  for (const raw of input) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw badRequest("each component must be an object");
    }
    const item = raw as Record<string, unknown>;
    const key = typeof item.key === "string" ? item.key.trim().slice(0, 120) : "";
    if (!key || !/^[A-Za-z0-9._:/-]+$/.test(key)) {
      throw badRequest("component key is invalid");
    }
    const hash = normalizeStateHash(item.sha256);
    if (!hash) throw badRequest(`component "${key}" has an invalid sha256`);
    const rawVersion = item.version === undefined ? 0 : Number(item.version);
    if (
      !Number.isSafeInteger(rawVersion) ||
      rawVersion < 0 ||
      rawVersion > STATE_LIMITS.maxVersion
    ) {
      throw badRequest(`component "${key}" has an invalid version`);
    }
    if (byKey.has(key)) throw badRequest(`component "${key}" is duplicated`);
    byKey.set(key, { key, sha256: hash, version: rawVersion });
  }
  return Array.from(byKey.values()).sort((a, b) => a.key.localeCompare(b.key));
}

/** Hash canônico compartilhado com o SDK: chaves ordenadas, sem espaços. */
export function canonicalStateHash(components: StateComponent[]): string {
  const canonical = components
    .slice()
    .sort((a, b) => a.key.localeCompare(b.key))
    .map(item => ({ key: item.key, sha256: item.sha256, version: item.version }));
  return sha256Hex(JSON.stringify(canonical));
}

export async function expectedStateForApp(appId: number): Promise<{
  stateHash: string;
  components: StateComponent[];
  unhashedAssets: number;
}> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select({ key: assets.key, sha256: assets.sha256, version: assets.version })
    .from(assets)
    .where(eq(assets.appId, appId));
  const components: StateComponent[] = [];
  let unhashedAssets = 0;
  for (const row of rows) {
    const hash = normalizeStateHash(row.sha256);
    if (!hash) {
      unhashedAssets += 1;
      continue;
    }
    components.push({ key: row.key, sha256: hash, version: row.version });
  }
  components.sort((a, b) => a.key.localeCompare(b.key));
  return { stateHash: canonicalStateHash(components), components, unhashedAssets };
}

async function verifyStateChallenge(input: {
  appId: number;
  session: typeof shieldSessions.$inferSelect;
  payload: SessionTokenPayload;
  challengeId: string;
  proof: string;
  stateHash: string;
  maxFailures: number;
}): Promise<boolean> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(shieldChallenges)
    .where(
      and(
        eq(shieldChallenges.appId, input.appId),
        eq(shieldChallenges.sessionId, input.session.sessionId),
        eq(shieldChallenges.nonce, input.challengeId)
      )
    )
    .limit(1);
  const challenge = rows[0];
  if (!challenge) throw notFound("Challenge not found");
  if (challenge.status !== "pending") throw badRequest("Challenge was already used");
  if (challenge.expiresAt.getTime() <= Date.now()) {
    await db
      .update(shieldChallenges)
      .set({ status: "failed" })
      .where(eq(shieldChallenges.id, challenge.id));
    throw new ApiError(410, "challenge_expired", "Challenge expired");
  }

  const expected = crypto
    .createHmac("sha256", Buffer.from(input.payload.sessionKey, "base64url"))
    .update(`${challenge.context}|state|${input.stateHash}`)
    .digest();
  const provided = Buffer.from(String(input.proof ?? ""), "base64url");
  const valid =
    provided.length === expected.length && crypto.timingSafeEqual(provided, expected);

  if (!valid) {
    const failures = input.session.challengeFailures + 1;
    await db
      .update(shieldChallenges)
      .set({ status: "failed", verifiedAt: new Date() })
      .where(eq(shieldChallenges.id, challenge.id));
    await db
      .update(shieldSessions)
      .set({
        challengeFailures: failures,
        status: failures >= input.maxFailures ? "blocked" : input.session.status,
      })
      .where(eq(shieldSessions.id, input.session.id));
    throw new ApiError(403, "challenge_failed", "State challenge proof did not match", {
      failures,
    });
  }

  await db
    .update(shieldChallenges)
    .set({ status: "passed", verifiedAt: new Date() })
    .where(eq(shieldChallenges.id, challenge.id));
  await db
    .update(shieldSessions)
    .set({ lastChallengeAt: new Date(), challengeFailures: 0 })
    .where(eq(shieldSessions.id, input.session.id));
  return true;
}

export async function verifyStateForShield(input: StateVerifyInput): Promise<StateVerifyResult> {
  const stateHash = normalizeStateHash(input.stateHash);
  if (!stateHash) throw badRequest("stateHash must be a 64-character sha256 hex string");
  const components = normalizeStateComponents(input.components);
  const expected = await expectedStateForApp(input.app.id);

  const actual = new Map(expected.components.map(item => [item.key, item]));
  const mismatches: string[] = [];
  for (const component of components) {
    const stored = actual.get(component.key);
    if (!stored || stored.sha256 !== component.sha256 || stored.version !== component.version) {
      mismatches.push(component.key);
    }
  }

  const computedHash = components.length > 0 ? canonicalStateHash(components) : expected.stateHash;
  const hashMatches = stateHash === computedHash;
  const serverHashMatches = stateHash === expected.stateHash;
  let challengeVerified = false;

  if (input.config.enabled && input.config.challengeEnabled) {
    if (!input.challengeId || !input.proof) {
      throw new ApiError(
        403,
        "challenge_required",
        "A state challenge is required before server-side validation"
      );
    }
    challengeVerified = await verifyStateChallenge({
      appId: input.app.id,
      session: input.session,
      payload: input.payload,
      challengeId: input.challengeId,
      proof: input.proof,
      stateHash,
      maxFailures: input.config.maxChallengeFailures,
    });
  }

  const reasons = [
    ...(hashMatches ? [] : ["state_hash_mismatch"]),
    ...(serverHashMatches ? [] : ["server_state_mismatch"]),
    ...(mismatches.length > 0 ? ["component_mismatch"] : []),
    ...(expected.unhashedAssets > 0 ? ["unhashed_assets_present"] : []),
  ];
  return {
    valid: hashMatches && serverHashMatches && mismatches.length === 0,
    reasons,
    stateHash: computedHash,
    expectedStateHash: expected.stateHash,
    components: components.length > 0 ? components.length : expected.components.length,
    mismatches: mismatches.slice(0, 32),
    unhashedAssets: expected.unhashedAssets,
    challengeVerified,
    policyVersion: input.config.updatedAt.toISOString(),
    checkedAt: new Date().toISOString(),
  };
}
