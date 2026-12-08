import { and, desc, eq } from "drizzle-orm";
import { announcements, type Announcement } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import { normalizeTags } from "./security";

export type AnnouncementInput = {
  appId: number;
  title: string;
  body: string;
  couponCode?: string | null;
  severity?: "info" | "warning" | "critical";
  audienceTags?: string[];
  startsAt?: Date | null;
  endsAt?: Date | null;
  active?: boolean;
  dismissible?: boolean;
  createdBy?: string | null;
};

export async function listAnnouncements(appId: number): Promise<Announcement[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  return db
    .select()
    .from(announcements)
    .where(eq(announcements.appId, appId))
    .orderBy(desc(announcements.createdAt))
    .limit(200);
}

export async function createAnnouncement(input: AnnouncementInput): Promise<Announcement> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const title = input.title.trim();
  const body = input.body.trim();
  if (!title) throw badRequest("title is required");
  if (!body) throw badRequest("body is required");
  if (input.startsAt && input.endsAt && input.startsAt > input.endsAt) {
    throw badRequest("startsAt must be before endsAt");
  }

  const result = await db.insert(announcements).values({
    appId: input.appId,
    title: title.slice(0, 160),
    body: body.slice(0, 4000),
    couponCode: input.couponCode?.trim().replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || null,
    severity: input.severity ?? "info",
    audienceTagsJson: normalizeTags(input.audienceTags ?? []),
    startsAt: input.startsAt ?? null,
    endsAt: input.endsAt ?? null,
    active: input.active ?? true,
    dismissible: input.dismissible ?? true,
    createdBy: input.createdBy ?? null,
  });

  const rows = await db
    .select()
    .from(announcements)
    .where(eq(announcements.id, Number(result[0].insertId)))
    .limit(1);
  return rows[0];
}

export type AnnouncementPatch = Partial<Omit<AnnouncementInput, "appId" | "createdBy">>;

export async function updateAnnouncement(id: number, patch: AnnouncementPatch): Promise<Announcement> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db.select().from(announcements).where(eq(announcements.id, id)).limit(1);
  if (rows.length === 0) throw notFound("Announcement not found");

  const startsAt = patch.startsAt !== undefined ? patch.startsAt : rows[0].startsAt;
  const endsAt = patch.endsAt !== undefined ? patch.endsAt : rows[0].endsAt;
  if (startsAt && endsAt && startsAt > endsAt) throw badRequest("startsAt must be before endsAt");

  await db
    .update(announcements)
    .set({
      ...(patch.title !== undefined ? { title: patch.title.trim().slice(0, 160) } : {}),
      ...(patch.body !== undefined ? { body: patch.body.trim().slice(0, 4000) } : {}),
      ...(patch.couponCode !== undefined
        ? { couponCode: patch.couponCode?.trim().replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || null }
        : {}),
      ...(patch.severity !== undefined ? { severity: patch.severity } : {}),
      ...(patch.audienceTags !== undefined
        ? { audienceTagsJson: normalizeTags(patch.audienceTags) }
        : {}),
      ...(patch.startsAt !== undefined ? { startsAt: patch.startsAt } : {}),
      ...(patch.endsAt !== undefined ? { endsAt: patch.endsAt } : {}),
      ...(patch.active !== undefined ? { active: patch.active } : {}),
      ...(patch.dismissible !== undefined ? { dismissible: patch.dismissible } : {}),
    })
    .where(eq(announcements.id, id));

  const refreshed = await db.select().from(announcements).where(eq(announcements.id, id)).limit(1);
  return refreshed[0];
}

export async function removeAnnouncement(id: number): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.delete(announcements).where(eq(announcements.id, id));
}

export async function activeAnnouncementsForApp(appId: number): Promise<Announcement[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const now = new Date();
  return db
    .select()
    .from(announcements)
    .where(and(eq(announcements.appId, appId), eq(announcements.active, true)))
    .orderBy(desc(announcements.createdAt))
    .limit(50)
    .then(rows =>
      rows.filter(
        row =>
          (!row.startsAt || row.startsAt <= now) && (!row.endsAt || row.endsAt >= now)
      )
    );
}
