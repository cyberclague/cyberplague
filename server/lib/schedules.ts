import { and, asc, eq, lte } from "drizzle-orm";
import {
  apps,
  configVersions,
  configs,
  scheduledChanges,
  type ScheduledChange,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { createAnnouncement } from "./announcements";
import { logActivity } from "./audit";
import { badRequest, notFound } from "./http-error";

export type ScheduleInput = {
  appId: number;
  name: string;
  action: "config.set" | "flag.set" | "status.set" | "announcement.create";
  payload: Record<string, unknown>;
  runAt: Date;
  createdBy?: string | null;
};

const ACTIONS = new Set(["config.set", "flag.set", "status.set", "announcement.create"]);

export async function listSchedules(appId: number): Promise<ScheduledChange[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(scheduledChanges)
    .where(eq(scheduledChanges.appId, appId))
    .orderBy(asc(scheduledChanges.runAt))
    .limit(300);
}

export async function createSchedule(input: ScheduleInput): Promise<ScheduledChange> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  if (!ACTIONS.has(input.action)) throw badRequest("Unsupported schedule action");
  if (!input.name.trim()) throw badRequest("name is required");
  if (Number.isNaN(input.runAt.getTime())) throw badRequest("runAt must be a valid date");
  if (!input.payload || typeof input.payload !== "object" || Array.isArray(input.payload)) {
    throw badRequest("payload must be a JSON object");
  }

  const result = await db.insert(scheduledChanges).values({
    appId: input.appId,
    name: input.name.trim().slice(0, 160),
    action: input.action,
    payloadJson: input.payload,
    runAt: input.runAt,
    createdBy: input.createdBy ?? null,
  });
  const rows = await db
    .select()
    .from(scheduledChanges)
    .where(eq(scheduledChanges.id, Number(result[0].insertId)))
    .limit(1);
  return rows[0];
}

export async function cancelSchedule(id: number): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db
    .update(scheduledChanges)
    .set({ status: "canceled" })
    .where(and(eq(scheduledChanges.id, id), eq(scheduledChanges.status, "pending")));
}

async function setConfigValue(
  appId: number,
  environment: "development" | "staging" | "production",
  key: string,
  value: unknown,
  actor: string
) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(configs)
    .where(and(eq(configs.appId, appId), eq(configs.environment, environment), eq(configs.key, key)))
    .limit(1);

  if (rows.length === 0) {
    const inserted = await db.insert(configs).values({
      appId,
      environment,
      key: key.slice(0, 80),
      draftJson: value,
      valueJson: value,
      version: 1,
      updatedBy: actor,
    });
    await db.insert(configVersions).values({
      configId: Number(inserted[0].insertId),
      version: 1,
      valueJson: value,
      note: "Criado pelo agendador",
      createdBy: actor,
    });
    return;
  }

  const nextVersion = rows[0].version + 1;
  await db.insert(configVersions).values({
    configId: rows[0].id,
    version: nextVersion,
    valueJson: value,
    note: "Aplicado pelo agendador",
    createdBy: actor,
  });
  await db
    .update(configs)
    .set({ draftJson: value, valueJson: value, version: nextVersion, updatedBy: actor })
    .where(eq(configs.id, rows[0].id));
}

export async function applyScheduledChange(change: ScheduledChange): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const payload = (change.payloadJson ?? {}) as Record<string, unknown>;
  const actor = `schedule:${change.name}`.slice(0, 120);

  if (change.action === "config.set") {
    const key = typeof payload.key === "string" ? payload.key.trim() : "";
    if (!key) throw badRequest("payload.key is required");
    const environment =
      payload.environment === "development" || payload.environment === "staging"
        ? payload.environment
        : "production";
    await setConfigValue(change.appId, environment, key, payload.value ?? null, actor);
  } else if (change.action === "flag.set") {
    const key = typeof payload.key === "string" ? payload.key.trim() : "";
    if (!key) throw badRequest("payload.key is required");
    const rows = await db
      .select()
      .from(configs)
      .where(and(eq(configs.appId, change.appId), eq(configs.environment, "production"), eq(configs.key, "flags")))
      .limit(1);
    const current = (rows[0]?.valueJson ?? {}) as Record<string, unknown>;
    const next = { ...current, [key]: payload.value ?? null };
    await setConfigValue(change.appId, "production", "flags", next, actor);
  } else if (change.action === "status.set") {
    const state = payload.state;
    if (state !== "operational" && state !== "maintenance" && state !== "degraded") {
      throw badRequest("payload.state must be operational, maintenance or degraded");
    }
    const message = typeof payload.message === "string" ? payload.message.slice(0, 255) : null;
    await db
      .update(apps)
      .set({ systemStatus: state, statusMessage: message, statusUpdatedAt: new Date() })
      .where(eq(apps.id, change.appId));
  } else if (change.action === "announcement.create") {
    await createAnnouncement({
      appId: change.appId,
      title: String(payload.title ?? change.name),
      body: String(payload.body ?? ""),
      severity:
        payload.severity === "warning" || payload.severity === "critical" ? payload.severity : "info",
      audienceTags: Array.isArray(payload.audienceTags) ? payload.audienceTags.map(String) : [],
      startsAt: payload.startsAt ? new Date(String(payload.startsAt)) : null,
      endsAt: payload.endsAt ? new Date(String(payload.endsAt)) : null,
      active: true,
      dismissible: payload.dismissible !== false,
      createdBy: actor,
    });
  } else {
    throw badRequest(`Unsupported action ${change.action}`);
  }

  await logActivity({
    appId: change.appId,
    actor,
    action: "schedule.apply",
    entity: "schedule",
    entityId: change.id,
    meta: { name: change.name, action: change.action },
  });
}

export async function runDueSchedules(now = new Date()): Promise<{ applied: number; failed: number }> {
  const db = await getDb();
  if (!db) return { applied: 0, failed: 0 };

  const due = await db
    .select()
    .from(scheduledChanges)
    .where(and(eq(scheduledChanges.status, "pending"), lte(scheduledChanges.runAt, now)))
    .orderBy(asc(scheduledChanges.runAt))
    .limit(25);

  let applied = 0;
  let failed = 0;
  for (const change of due) {
    const claim = await db
      .update(scheduledChanges)
      .set({ status: "running" })
      .where(and(eq(scheduledChanges.id, change.id), eq(scheduledChanges.status, "pending")));
    if (Number(claim[0].affectedRows) === 0) continue;

    try {
      await applyScheduledChange(change);
      await db
        .update(scheduledChanges)
        .set({ status: "applied", appliedAt: new Date(), lastError: null })
        .where(eq(scheduledChanges.id, change.id));
      applied += 1;
    } catch (error) {
      failed += 1;
      await db
        .update(scheduledChanges)
        .set({ status: "failed", lastError: String((error as Error).message).slice(0, 500) })
        .where(eq(scheduledChanges.id, change.id));
    }
  }
  return { applied, failed };
}

export async function runScheduleNow(id: number): Promise<{ applied: number; failed: number }> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db.select().from(scheduledChanges).where(eq(scheduledChanges.id, id)).limit(1);
  if (rows.length === 0) throw notFound("Schedule not found");
  if (rows[0].status !== "pending") throw badRequest("Only pending schedules can run now");
  const claim = await db
    .update(scheduledChanges)
    .set({ status: "running" })
    .where(and(eq(scheduledChanges.id, id), eq(scheduledChanges.status, "pending")));
  if (Number(claim[0].affectedRows) === 0) return { applied: 0, failed: 0 };
  try {
    await applyScheduledChange(rows[0]);
    await db
      .update(scheduledChanges)
      .set({ status: "applied", appliedAt: new Date(), lastError: null })
      .where(eq(scheduledChanges.id, id));
    return { applied: 1, failed: 0 };
  } catch (error) {
    await db
      .update(scheduledChanges)
      .set({ status: "failed", lastError: String((error as Error).message).slice(0, 500) })
      .where(eq(scheduledChanges.id, id));
    return { applied: 0, failed: 1 };
  }
}

declare global {
  // eslint-disable-next-line no-var
  var __cyberplagueSchedulerStarted: boolean | undefined;
}

export function startScheduler() {
  if (globalThis.__cyberplagueSchedulerStarted) return;
  globalThis.__cyberplagueSchedulerStarted = true;
  const tick = () => {
    runDueSchedules().catch(error => console.error("[scheduler]", error));
  };
  tick();
  const interval = setInterval(tick, 30_000);
  interval.unref?.();
}
