import crypto from "node:crypto";
import { and, desc, eq, like, or, sql } from "drizzle-orm";
import { deviceLogs, type App } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { resolveAudience } from "./audiences";

export type DeviceInput = {
  memberKey?: string | null;
  deviceModel?: string | null;
  manufacturer?: string | null;
  osName?: string | null;
  osVersion?: string | null;
  appVersion?: string | null;
  sdkVersion?: string | null;
  platform?: string | null;
  locale?: string | null;
  screen?: string | null;
  metadata?: Record<string, unknown> | null;
};

function text(value: unknown, max: number): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().replace(/\s+/g, " ");
  return trimmed ? trimmed.slice(0, max) : null;
}

export function normalizeDevicePayload(input: DeviceInput) {
  const deviceModel = text(input.deviceModel, 120);
  const osVersion = text(input.osVersion, 40);
  if (!deviceModel) throw badRequest("deviceModel é obrigatório");
  if (!osVersion) throw badRequest("osVersion é obrigatório");

  return {
    memberKey: text(input.memberKey, 120),
    deviceModel,
    manufacturer: text(input.manufacturer, 80),
    osName: text(input.osName, 32) ?? "Android",
    osVersion,
    appVersion: text(input.appVersion, 40),
    sdkVersion: text(input.sdkVersion, 40),
    platform: text(input.platform, 32) ?? "android",
    locale: text(input.locale, 20),
    screen: text(input.screen, 40),
    metadata:
      input.metadata && typeof input.metadata === "object" && !Array.isArray(input.metadata)
        ? input.metadata
        : null,
  };
}

export async function recordDevice(
  app: App,
  input: DeviceInput,
  request: { ip?: string | null; userAgent?: string | null }
) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const payload = normalizeDevicePayload(input);

  let groupId: number | null = null;
  try {
    const audience = await resolveAudience(app.id, { memberKey: payload.memberKey });
    groupId = audience.group?.id ?? null;
  } catch {
    groupId = null;
  }

  const ipHash = request.ip
    ? crypto.createHash("sha256").update(request.ip).digest("hex").slice(0, 32)
    : null;

  await db.insert(deviceLogs).values({
    appId: app.id,
    groupId,
    memberKey: payload.memberKey,
    deviceModel: payload.deviceModel,
    manufacturer: payload.manufacturer,
    osName: payload.osName,
    osVersion: payload.osVersion,
    appVersion: payload.appVersion,
    sdkVersion: payload.sdkVersion,
    platform: payload.platform,
    locale: payload.locale,
    screen: payload.screen,
    userAgent: request.userAgent?.slice(0, 512) ?? null,
    ipHash,
    metadataJson: payload.metadata,
  });

  return { ok: true };
}

export async function deviceStats(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const [totals] = await db
    .select({
      total: sql<number>`count(*)`,
      models: sql<number>`count(distinct ${deviceLogs.deviceModel})`,
      osVersions: sql<number>`count(distinct ${deviceLogs.osVersion})`,
      lastSeen: sql<Date | null>`max(${deviceLogs.createdAt})`,
    })
    .from(deviceLogs)
    .where(eq(deviceLogs.appId, appId));

  const [topModels, osBreakdown, recent] = await Promise.all([
    db
      .select({ model: deviceLogs.deviceModel, count: sql<number>`count(*)` })
      .from(deviceLogs)
      .where(eq(deviceLogs.appId, appId))
      .groupBy(deviceLogs.deviceModel)
      .orderBy(desc(sql`count(*)`))
      .limit(6),
    db
      .select({
        osVersion: deviceLogs.osVersion,
        osName: deviceLogs.osName,
        count: sql<number>`count(*)`,
      })
      .from(deviceLogs)
      .where(eq(deviceLogs.appId, appId))
      .groupBy(deviceLogs.osVersion, deviceLogs.osName)
      .orderBy(desc(sql`count(*)`))
      .limit(6),
    db
      .select()
      .from(deviceLogs)
      .where(eq(deviceLogs.appId, appId))
      .orderBy(desc(deviceLogs.createdAt))
      .limit(8),
  ]);

  return {
    total: Number(totals?.total ?? 0),
    models: Number(totals?.models ?? 0),
    osVersions: Number(totals?.osVersions ?? 0),
    lastSeen: totals?.lastSeen ? new Date(totals.lastSeen).toISOString() : null,
    topModels: topModels.map(row => ({ ...row, count: Number(row.count) })),
    osBreakdown: osBreakdown.map(row => ({ ...row, count: Number(row.count) })),
    recent,
  };
}

export async function listDevices(
  appId: number,
  options: { limit?: number; offset?: number; q?: string; model?: string; osVersion?: string } = {}
) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const limit = Math.min(Math.max(options.limit ?? 50, 1), 200);
  const offset = Math.max(options.offset ?? 0, 0);
  const filters = [eq(deviceLogs.appId, appId)];

  if (options.q) {
    const term = `%${options.q.slice(0, 80)}%`;
    filters.push(
      or(
        like(deviceLogs.deviceModel, term),
        like(deviceLogs.memberKey, term),
        like(deviceLogs.osVersion, term)
      )!
    );
  }
  if (options.model) filters.push(eq(deviceLogs.deviceModel, options.model));
  if (options.osVersion) filters.push(eq(deviceLogs.osVersion, options.osVersion));

  const where = and(...filters);
  const [rows, count] = await Promise.all([
    db
      .select()
      .from(deviceLogs)
      .where(where)
      .orderBy(desc(deviceLogs.createdAt))
      .limit(limit)
      .offset(offset),
    db.select({ count: sql<number>`count(*)` }).from(deviceLogs).where(where),
  ]);

  return { items: rows, total: Number(count[0]?.count ?? 0), limit, offset };
}

export async function clearDevices(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.delete(deviceLogs).where(eq(deviceLogs.appId, appId));
  return { ok: true };
}
