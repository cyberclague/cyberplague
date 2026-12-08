import { and, desc, eq, sql } from "drizzle-orm";
import { audienceGroups, audienceMembers, type AudienceGroup } from "../../drizzle/schema";
import { getDb } from "../db";
import { notFound } from "./http-error";

export type AudienceResolution = {
  group: AudienceGroup | null;
  channel: string;
  source: "group" | "member" | "default" | "stable";
};

export function normalizeChannel(value: string | null | undefined): string {
  const channel = String(value ?? "stable")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return channel || "stable";
}

export function normalizeMemberKey(value: string): string {
  return value.trim().slice(0, 120);
}

/**
 * Resolve the audience for a runtime request.
 * - explicit `group` slug wins;
 * - otherwise a `member` key is looked up (highest-priority group wins);
 * - otherwise the app's default group is used;
 * - otherwise the stable channel is used.
 */
export async function resolveAudience(
  appId: number,
  options: { groupSlug?: string | null; memberKey?: string | null } = {}
): Promise<AudienceResolution> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  if (options.groupSlug) {
    const rows = await db
      .select()
      .from(audienceGroups)
      .where(and(eq(audienceGroups.appId, appId), eq(audienceGroups.slug, options.groupSlug)))
      .limit(1);
    // Um grupo removido não deve derrubar builds antigos que ainda o enviam.
    // Nesse caso, seguimos para o membro, o grupo padrão ou stable.
    if (rows.length > 0) {
      return { group: rows[0], channel: normalizeChannel(rows[0].channel), source: "group" };
    }
  }

  if (options.memberKey) {
    const rows = await db
      .select({ group: audienceGroups })
      .from(audienceMembers)
      .innerJoin(audienceGroups, eq(audienceMembers.groupId, audienceGroups.id))
      .where(
        and(
          eq(audienceGroups.appId, appId),
          eq(audienceMembers.memberKey, normalizeMemberKey(options.memberKey))
        )
      )
      .orderBy(desc(audienceGroups.priority))
      .limit(1);
    if (rows.length > 0) {
      return {
        group: rows[0].group,
        channel: normalizeChannel(rows[0].group.channel),
        source: "member",
      };
    }
  }

  const defaults = await db
    .select()
    .from(audienceGroups)
    .where(and(eq(audienceGroups.appId, appId), eq(audienceGroups.isDefault, true)))
    .orderBy(desc(audienceGroups.priority))
    .limit(1);

  if (defaults.length > 0) {
    return { group: defaults[0], channel: normalizeChannel(defaults[0].channel), source: "default" };
  }

  return { group: null, channel: "stable", source: "stable" };
}

export async function listAudienceGroups(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const [groups, counts] = await Promise.all([
    db
      .select()
      .from(audienceGroups)
      .where(eq(audienceGroups.appId, appId))
      .orderBy(desc(audienceGroups.priority), audienceGroups.slug),
    db
      .select({ groupId: audienceMembers.groupId, count: sql<number>`count(*)` })
      .from(audienceMembers)
      .groupBy(audienceMembers.groupId),
  ]);

  const countMap = new Map(counts.map(row => [row.groupId, Number(row.count)]));
  return groups.map(group => ({ ...group, memberCount: countMap.get(group.id) ?? 0 }));
}

export async function getAudienceGroup(appId: number, slug: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(audienceGroups)
    .where(and(eq(audienceGroups.appId, appId), eq(audienceGroups.slug, slug)))
    .limit(1);
  if (rows.length === 0) throw notFound(`Group "${slug}" not found`);
  return rows[0];
}
