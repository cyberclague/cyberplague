import { and, desc, eq } from "drizzle-orm";
import { appVersionBlocks } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

export type VersionBlockStatus = "obsolete" | "blocked";

export type VersionBlockInput = {
  appId: number;
  version: string;
  platform?: string;
  channel?: string;
  status?: VersionBlockStatus;
  active?: boolean;
  blockEngine?: boolean;
  title?: string;
  message?: string;
  buttonLabel?: string;
  updateUrl?: string | null;
  splashImageUrl?: string | null;
  reason?: string | null;
  createdBy?: string | null;
};

export type VersionPolicy = {
  blocked: boolean;
  status: "allowed" | VersionBlockStatus;
  version: string;
  platform: string;
  channel: string;
  title: string;
  message: string;
  buttonLabel: string;
  updateUrl: string | null;
  splashImageUrl: string | null;
  blockEngine: boolean;
  reason: string | null;
  checkedAt: string;
};

function normalizeToken(value: unknown, label: string, max = 32): string {
  const normalized = String(value ?? "")
    .trim()
    .toLowerCase();
  if (!normalized || normalized.length > max || !/^[a-z0-9._-]+$/.test(normalized)) {
    throw badRequest(`${label} must contain only letters, numbers, dot, dash or underscore`);
  }
  return normalized;
}

export function normalizeVersion(value: unknown): string {
  const normalized = String(value ?? "").trim();
  if (!normalized || normalized.length > 64 || !/^[0-9A-Za-z._+-]+$/.test(normalized)) {
    throw badRequest("version must be a build identifier (letters, numbers, . _ + -)");
  }
  return normalized;
}

function normalizeUrl(value: unknown, label: string): string | null {
  if (value === null || value === undefined || value === "") return null;
  const raw = String(value).trim();
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw badRequest(`${label} must be a valid URL`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw badRequest(`${label} must use http(s)`);
  }
  return parsed.toString().slice(0, 1024);
}

function normalizeText(value: unknown, fallback: string, max: number): string {
  const text = String(value ?? "").trim();
  return (text || fallback).slice(0, max);
}

export async function listVersionBlocks(appId: number, limit = 100) {
  const db = await getDb();
  if (!db) return [];
  return db
    .select()
    .from(appVersionBlocks)
    .where(eq(appVersionBlocks.appId, appId))
    .orderBy(desc(appVersionBlocks.updatedAt))
    .limit(Math.min(Math.max(limit, 1), 200));
}

export async function upsertVersionBlock(input: VersionBlockInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const version = normalizeVersion(input.version);
  const platform = normalizeToken(input.platform ?? "android", "platform");
  const channel = normalizeToken(input.channel ?? "stable", "channel");
  const status: VersionBlockStatus = input.status === "blocked" ? "blocked" : "obsolete";
  const values = {
    appId: input.appId,
    version,
    platform,
    channel,
    status,
    active: input.active !== false,
    blockEngine: input.blockEngine !== false,
    title: normalizeText(input.title, "Manutenção obrigatória", 160),
    message: normalizeText(
      input.message,
      "Esta versão foi desativada. Atualize para continuar.",
      255
    ),
    buttonLabel: normalizeText(input.buttonLabel, "Abrir canal de atualizações", 64),
    updateUrl: normalizeUrl(input.updateUrl, "updateUrl"),
    splashImageUrl: normalizeUrl(input.splashImageUrl, "splashImageUrl"),
    reason: input.reason ? String(input.reason).trim().slice(0, 255) : null,
    createdBy: input.createdBy ? String(input.createdBy).trim().slice(0, 120) : null,
  };
  await db
    .insert(appVersionBlocks)
    .values(values)
    .onDuplicateKeyUpdate({
      set: {
        status: values.status,
        active: values.active,
        blockEngine: values.blockEngine,
        title: values.title,
        message: values.message,
        buttonLabel: values.buttonLabel,
        updateUrl: values.updateUrl,
        splashImageUrl: values.splashImageUrl,
        reason: values.reason,
        createdBy: values.createdBy,
      },
    });
  const rows = await db
    .select()
    .from(appVersionBlocks)
    .where(
      and(
        eq(appVersionBlocks.appId, input.appId),
        eq(appVersionBlocks.version, version),
        eq(appVersionBlocks.platform, platform),
        eq(appVersionBlocks.channel, channel)
      )
    )
    .limit(1);
  return rows[0];
}

export async function removeVersionBlock(appId: number, id: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .delete(appVersionBlocks)
    .where(and(eq(appVersionBlocks.id, id), eq(appVersionBlocks.appId, appId)));
  return { ok: true };
}

export async function resolveVersionPolicy(input: {
  appId: number;
  version: string;
  platform?: string;
  channel?: string;
}): Promise<VersionPolicy> {
  const version = normalizeVersion(input.version);
  const platform = normalizeToken(input.platform ?? "android", "platform");
  const channel = normalizeToken(input.channel ?? "stable", "channel");
  const db = await getDb();
  const base: VersionPolicy = {
    blocked: false,
    status: "allowed",
    version,
    platform,
    channel,
    title: "Manutenção obrigatória",
    message: "Esta versão foi desativada. Atualize para continuar.",
    buttonLabel: "Abrir canal de atualizações",
    updateUrl: null,
    splashImageUrl: null,
    blockEngine: false,
    reason: null,
    checkedAt: new Date().toISOString(),
  };
  if (!db) return base;
  const rows = await db
    .select()
    .from(appVersionBlocks)
    .where(
      and(
        eq(appVersionBlocks.appId, input.appId),
        eq(appVersionBlocks.version, version),
        eq(appVersionBlocks.platform, platform),
        eq(appVersionBlocks.channel, channel),
        eq(appVersionBlocks.active, true)
      )
    )
    .limit(1);
  const block = rows[0];
  if (!block) return base;
  return {
    blocked: true,
    status: block.status,
    version: block.version,
    platform: block.platform,
    channel: block.channel,
    title: block.title,
    message: block.message,
    buttonLabel: block.buttonLabel,
    updateUrl: block.updateUrl,
    splashImageUrl: block.splashImageUrl,
    blockEngine: block.blockEngine,
    reason: block.reason,
    checkedAt: new Date().toISOString(),
  };
}
