import crypto from "node:crypto";
import { and, asc, eq, sql } from "drizzle-orm";
import { organicVariables, type OrganicVariable } from "../../drizzle/schema";
import { ENV } from "../_core/env";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

export type OrganicDistribution = "uniform" | "normal";

export type OrganicSpec = Pick<
  OrganicVariable,
  | "appId"
  | "key"
  | "name"
  | "description"
  | "baseValue"
  | "minValue"
  | "maxValue"
  | "intensity"
  | "distribution"
  | "smoothing"
  | "precision"
  | "refreshSec"
  | "version"
  | "enabled"
>;

export type OrganicValue = {
  key: string;
  value: number;
  base: number;
  min: number;
  max: number;
  intensity: number;
  distribution: OrganicDistribution;
  smoothing: number;
  refreshSec: number;
  nextRefreshAt: string;
};

export type OrganicSnapshot = {
  subject: string;
  values: Record<string, number>;
  specs: OrganicValue[];
  revision: string;
  generatedAt: string;
  refreshAt: string;
};

function organicSecret(): string {
  const secret = ENV.organicSecret;
  if (!secret) {
    throw new Error(
      "Organic secret is not configured. Set CYBER_PLAGUE_MASTER_KEY or CYBER_PLAGUE_ORGANIC_SECRET in the server environment."
    );
  }
  return secret;
}

export function normalizeOrganicKey(value: unknown): string {
  return String(value ?? "")
    .trim()
    .replace(/\s+/g, "-")
    .replace(/[^A-Za-z0-9._-]/g, "")
    .slice(0, 80);
}

export function clampNumber(value: number, min: number, max: number): number {
  return Math.min(Math.max(value, min), max);
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let value = state;
    value = Math.imul(value ^ (value >>> 15), value | 1);
    value ^= value + Math.imul(value ^ (value >>> 7), value | 61);
    return ((value ^ (value >>> 14)) >>> 0) / 4_294_967_296;
  };
}

function sampleUnit(
  spec: Pick<OrganicSpec, "appId" | "key">,
  identity: string,
  bucket: number,
  distribution: OrganicDistribution,
  secret: string
): number {
  const digest = crypto
    .createHmac("sha256", secret)
    .update(`cyberplague:organic:v1:${spec.appId}:${spec.key}:${identity}:${bucket}`)
    .digest();
  const random = mulberry32(digest.readUInt32LE(0));
  if (distribution === "normal") {
    const u1 = Math.max(random(), 1e-9);
    const u2 = random();
    const gaussian = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    return clampNumber(0.5 + gaussian * 0.16, 0.01, 0.99);
  }
  return random();
}

function sampleValue(
  spec: OrganicSpec,
  identity: string,
  bucket: number,
  secret: string
): number {
  const min = Number(spec.minValue);
  const max = Number(spec.maxValue);
  const base = clampNumber(Number(spec.baseValue), min, max);
  const unit = sampleUnit(spec, identity, bucket, spec.distribution, secret);
  const raw = min + unit * (max - min);
  const factor = clampNumber(Number(spec.intensity), 0, 100) / 100;
  return base + (raw - base) * factor;
}

function roundTo(value: number, precision: number): number {
  const factor = 10 ** clampNumber(Math.trunc(precision), 0, 6);
  return Math.round(value * factor) / factor;
}

export function computeOrganicValue(
  spec: OrganicSpec,
  identity: string,
  at: Date = new Date(),
  secret = organicSecret()
): OrganicValue {
  const min = Number(spec.minValue);
  const max = Number(spec.maxValue);
  const base = clampNumber(Number(spec.baseValue), min, max);
  const refreshSec = clampNumber(Math.trunc(Number(spec.refreshSec) || 300), 30, 86_400);
  const bucket = Math.floor(at.getTime() / 1000 / refreshSec);
  let value = sampleValue(spec, identity, bucket, secret);

  const smoothing = clampNumber(Number(spec.smoothing), 0, 100) / 100;
  if (smoothing > 0) {
    const slowBucket = Math.floor(bucket / 12);
    const slowValue = sampleValue(spec, identity, slowBucket, secret);
    value = value * (1 - smoothing) + slowValue * smoothing;
  }

  value = roundTo(clampNumber(value, min, max), Number(spec.precision));
  const nextRefreshAt = new Date((bucket + 1) * refreshSec * 1000);
  return {
    key: spec.key,
    value,
    base,
    min,
    max,
    intensity: clampNumber(Number(spec.intensity), 0, 100),
    distribution: spec.distribution,
    smoothing: clampNumber(Number(spec.smoothing), 0, 100),
    refreshSec,
    nextRefreshAt: nextRefreshAt.toISOString(),
  };
}

export function organicRevision(rows: Array<Pick<OrganicVariable, "key" | "version" | "enabled">>): string {
  const material = rows
    .filter(row => row.enabled)
    .sort((a, b) => a.key.localeCompare(b.key))
    .map(row => [row.key, row.version]);
  return crypto.createHash("sha1").update(JSON.stringify(material)).digest("hex").slice(0, 20);
}

export function buildOrganicSnapshot(
  appId: number,
  rows: OrganicSpec[],
  identity: string,
  at: Date = new Date(),
  secret = organicSecret()
): OrganicSnapshot {
  const specs = rows
    .filter(row => row.enabled)
    .sort((a, b) => a.key.localeCompare(b.key))
    .map(row => computeOrganicValue(row, identity, at, secret));
  const values: Record<string, number> = {};
  for (const spec of specs) values[spec.key] = spec.value;
  const refreshAt =
    specs.length > 0
      ? new Date(Math.min(...specs.map(spec => new Date(spec.nextRefreshAt).getTime()))).toISOString()
      : new Date(at.getTime() + 60_000).toISOString();
  const revision = crypto
    .createHash("sha1")
    .update(
      JSON.stringify({
        appId,
        specs: organicRevision(rows),
        subject: crypto.createHash("sha256").update(identity).digest("hex").slice(0, 16),
        values,
      })
    )
    .digest("hex")
    .slice(0, 20);
  return {
    subject: crypto.createHash("sha256").update(identity).digest("hex").slice(0, 16),
    values,
    specs,
    revision,
    generatedAt: at.toISOString(),
    refreshAt,
  };
}

export async function listOrganicVariables(appId: number, includeDisabled = true): Promise<OrganicVariable[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(organicVariables)
    .where(
      and(eq(organicVariables.appId, appId), includeDisabled ? undefined : eq(organicVariables.enabled, true))
    )
    .orderBy(asc(organicVariables.key));
}

export async function getOrganicSnapshot(
  appId: number,
  identity: string,
  at: Date = new Date()
): Promise<OrganicSnapshot> {
  const rows = await listOrganicVariables(appId, false);
  return buildOrganicSnapshot(appId, rows, identity || "anonymous", at);
}

export type UpsertOrganicInput = {
  appId: number;
  key: string;
  name?: string;
  description?: string | null;
  baseValue: number;
  minValue: number;
  maxValue: number;
  intensity?: number;
  distribution?: OrganicDistribution;
  smoothing?: number;
  precision?: number;
  refreshSec?: number;
  enabled?: boolean;
  actor?: string;
};

function finite(value: unknown, field: string): number {
  const number = Number(value);
  if (!Number.isFinite(number)) throw badRequest(`${field} must be a finite number`);
  return number;
}

export async function upsertOrganicVariable(input: UpsertOrganicInput): Promise<OrganicVariable> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const key = normalizeOrganicKey(input.key);
  if (!key) throw badRequest("Organic key is required");
  const min = finite(input.minValue, "minValue");
  const max = finite(input.maxValue, "maxValue");
  if (min >= max) throw badRequest("minValue must be lower than maxValue");
  const base = finite(input.baseValue, "baseValue");
  if (base < min || base > max) throw badRequest("baseValue must be inside the min/max range");
  const intensity = finite(input.intensity ?? 100, "intensity");
  if (intensity < 0 || intensity > 100) throw badRequest("intensity must be between 0 and 100");
  const smoothing = finite(input.smoothing ?? 0, "smoothing");
  if (smoothing < 0 || smoothing > 100) throw badRequest("smoothing must be between 0 and 100");
  const precision = Math.trunc(finite(input.precision ?? 2, "precision"));
  if (precision < 0 || precision > 4) throw badRequest("precision must be between 0 and 4");
  const refreshSec = Math.trunc(finite(input.refreshSec ?? 300, "refreshSec"));
  if (refreshSec < 30 || refreshSec > 86_400) {
    throw badRequest("refreshSec must be between 30 and 86400");
  }
  const distribution: OrganicDistribution = input.distribution === "normal" ? "normal" : "uniform";
  const description =
    input.description === undefined
      ? undefined
      : input.description === null
        ? null
        : input.description.trim().slice(0, 255) || null;
  const name = (input.name?.trim() || key).slice(0, 160);

  const existing = await db
    .select()
    .from(organicVariables)
    .where(and(eq(organicVariables.appId, input.appId), eq(organicVariables.key, key)))
    .limit(1);

  if (existing.length > 0) {
    await db
      .update(organicVariables)
      .set({
        ...(input.name !== undefined ? { name } : {}),
        ...(description !== undefined ? { description } : {}),
        baseValue: base,
        minValue: min,
        maxValue: max,
        intensity,
        distribution,
        smoothing,
        precision,
        refreshSec,
        ...(input.enabled !== undefined ? { enabled: input.enabled } : {}),
        version: sql`${organicVariables.version} + 1`,
      })
      .where(eq(organicVariables.id, existing[0].id));
    const refreshed = await db
      .select()
      .from(organicVariables)
      .where(eq(organicVariables.id, existing[0].id))
      .limit(1);
    return refreshed[0];
  }

  const result = await db.insert(organicVariables).values({
    appId: input.appId,
    key,
    name,
    description: description ?? null,
    baseValue: base,
    minValue: min,
    maxValue: max,
    intensity,
    distribution,
    smoothing,
    precision,
    refreshSec,
    version: 1,
    enabled: input.enabled ?? true,
    createdBy: input.actor?.slice(0, 120) ?? null,
  });
  const created = await db
    .select()
    .from(organicVariables)
    .where(eq(organicVariables.id, Number(result[0].insertId)))
    .limit(1);
  return created[0];
}

export async function removeOrganicVariable(appId: number, key: string): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(organicVariables)
    .where(and(eq(organicVariables.appId, appId), eq(organicVariables.key, normalizeOrganicKey(key))));
}
