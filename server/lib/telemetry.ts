import crypto from "node:crypto";
import { and, desc, eq, gte, like, or, sql } from "drizzle-orm";
import { errorLogs, type App, type ErrorLog } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { normalizeHwid } from "./security";

export type ErrorInput = {
  hwid?: string | null;
  memberKey?: string | null;
  level?: "warn" | "error" | "fatal";
  message: string;
  stack?: string | null;
  appVersion?: string | null;
  deviceModel?: string | null;
  osVersion?: string | null;
  context?: Record<string, unknown> | null;
};

function fingerprint(message: string, stack?: string | null): string {
  const firstFrame = String(stack ?? "")
    .split("\n")
    .slice(0, 2)
    .join("\n");
  return crypto.createHash("sha1").update(`${message}\n${firstFrame}`).digest("hex").slice(0, 32);
}

export async function recordError(app: App, input: ErrorInput): Promise<ErrorLog> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const message = String(input.message ?? "").trim();
  if (!message) throw badRequest("message is required");
  const level = input.level === "warn" || input.level === "fatal" ? input.level : "error";

  const result = await db.insert(errorLogs).values({
    appId: app.id,
    hwid: normalizeHwid(input.hwid) || null,
    memberKey: input.memberKey?.trim().slice(0, 120) || null,
    level,
    message: message.slice(0, 1000),
    stack: input.stack ? String(input.stack).slice(0, 20_000) : null,
    fingerprint: fingerprint(message, input.stack),
    appVersion: input.appVersion?.trim().slice(0, 40) || null,
    deviceModel: input.deviceModel?.trim().slice(0, 120) || null,
    osVersion: input.osVersion?.trim().slice(0, 40) || null,
    contextJson: input.context && typeof input.context === "object" ? input.context : null,
  });

  const rows = await db
    .select()
    .from(errorLogs)
    .where(eq(errorLogs.id, Number(result[0].insertId)))
    .limit(1);
  return rows[0];
}

export async function errorStats(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const since = new Date(Date.now() - 24 * 60 * 60 * 1000);
  const [total, unresolved, last24h, fatal, top] = await Promise.all([
    db.select({ count: sql<number>`count(*)` }).from(errorLogs).where(eq(errorLogs.appId, appId)),
    db
      .select({ count: sql<number>`count(*)` })
      .from(errorLogs)
      .where(and(eq(errorLogs.appId, appId), eq(errorLogs.resolved, false))),
    db
      .select({ count: sql<number>`count(*)` })
      .from(errorLogs)
      .where(and(eq(errorLogs.appId, appId), gte(errorLogs.createdAt, since))),
    db
      .select({ count: sql<number>`count(*)` })
      .from(errorLogs)
      .where(and(eq(errorLogs.appId, appId), eq(errorLogs.level, "fatal"))),
    db
      .select({
        fingerprint: errorLogs.fingerprint,
        message: errorLogs.message,
        count: sql<number>`count(*)`,
      })
      .from(errorLogs)
      .where(eq(errorLogs.appId, appId))
      .groupBy(errorLogs.fingerprint, errorLogs.message)
      .orderBy(desc(sql`count(*)`))
      .limit(5),
  ]);

  return {
    total: Number(total[0]?.count ?? 0),
    unresolved: Number(unresolved[0]?.count ?? 0),
    last24h: Number(last24h[0]?.count ?? 0),
    fatal: Number(fatal[0]?.count ?? 0),
    top: top.map(row => ({ ...row, count: Number(row.count) })),
  };
}

export type ErrorListInput = {
  appId: number;
  limit?: number;
  offset?: number;
  q?: string;
  level?: "warn" | "error" | "fatal";
  resolved?: boolean;
};

export async function listErrors(input: ErrorListInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const limit = Math.min(Math.max(input.limit ?? 50, 1), 200);
  const offset = Math.max(input.offset ?? 0, 0);
  const conditions = [eq(errorLogs.appId, input.appId)];
  if (input.level) conditions.push(eq(errorLogs.level, input.level));
  if (input.resolved !== undefined) conditions.push(eq(errorLogs.resolved, input.resolved));
  if (input.q?.trim()) {
    const term = `%${input.q.trim()}%`;
    conditions.push(
      or(
        like(errorLogs.message, term),
        like(errorLogs.stack, term),
        like(errorLogs.hwid, term),
        like(errorLogs.deviceModel, term)
      )!
    );
  }

  const where = and(...conditions);
  const [rows, total] = await Promise.all([
    db
      .select()
      .from(errorLogs)
      .where(where)
      .orderBy(desc(errorLogs.createdAt))
      .limit(limit)
      .offset(offset),
    db.select({ count: sql<number>`count(*)` }).from(errorLogs).where(where),
  ]);

  return {
    total: Number(total[0]?.count ?? 0),
    limit,
    offset,
    errors: rows.map(row => ({
      ...row,
      createdAt: row.createdAt.toISOString(),
    })),
  };
}

export async function resolveError(id: number, resolved: boolean) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.update(errorLogs).set({ resolved }).where(eq(errorLogs.id, id));
}

export async function clearErrors(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.delete(errorLogs).where(eq(errorLogs.appId, appId));
}
