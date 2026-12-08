import { TRPCError } from "@trpc/server";
import { desc, eq, gte, inArray, isNull, sql } from "drizzle-orm";
import {
  activity,
  apiKeys,
  apps,
  assets,
  audienceMembers,
  collections,
  configs,
  contractPatchEvents,
  contractPatches,
  deviceLogs,
  licenseDevices,
  licenses,
  releases,
} from "../../drizzle/schema";
import { protectedProcedure, router } from "../_core/trpc";
import { getDb } from "../db";

export const dashboardRouter = router({
  stats: protectedProcedure.query(async () => {
    const db = await getDb();
    if (!db)
      throw new TRPCError({
        code: "INTERNAL_SERVER_ERROR",
        message: "Database unavailable",
      });

    const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);

    const [
      appCount,
      assetAgg,
      configCount,
      collectionCount,
      releaseCount,
      keyCount,
      recentRows,
      appRows,
      seriesRaw,
      kindRows,
    ] = await Promise.all([
      db
        .select({ count: sql<number>`count(*)` })
        .from(apps)
        .where(eq(apps.status, "active")),
      db
        .select({
          count: sql<number>`count(*)`,
          bytes: sql<number>`coalesce(sum(${assets.size}), 0)`,
        })
        .from(assets),
      db.select({ count: sql<number>`count(*)` }).from(configs),
      db.select({ count: sql<number>`count(*)` }).from(collections),
      db.select({ count: sql<number>`count(*)` }).from(releases),
      db
        .select({ count: sql<number>`count(*)` })
        .from(apiKeys)
        .where(isNull(apiKeys.revokedAt)),
      db.select().from(activity).orderBy(desc(activity.createdAt)).limit(12),
      db
        .select({
          id: apps.id,
          slug: apps.slug,
          name: apps.name,
          description: apps.description,
          publicRead: apps.publicRead,
          updatedAt: apps.updatedAt,
        })
        .from(apps)
        .where(eq(apps.status, "active"))
        .orderBy(desc(apps.updatedAt))
        .limit(6),
      db
        .select({ createdAt: activity.createdAt })
        .from(activity)
        .where(gte(activity.createdAt, since)),
      db
        .select({
          kind: assets.kind,
          count: sql<number>`count(*)`,
          bytes: sql<number>`coalesce(sum(${assets.size}), 0)`,
        })
        .from(assets)
        .groupBy(assets.kind),
    ]);

    const seriesMap = new Map<string, number>();
    for (const row of seriesRaw) {
      const day = row.createdAt.toISOString().slice(0, 10);
      seriesMap.set(day, (seriesMap.get(day) ?? 0) + 1);
    }

    const appIds = Array.from(
      new Set(
        recentRows
          .map(row => row.appId)
          .filter((id): id is number => id !== null)
      )
    );
    const activityApps =
      appIds.length > 0
        ? await db
            .select({ id: apps.id, slug: apps.slug, name: apps.name })
            .from(apps)
            .where(inArray(apps.id, appIds))
        : [];
    const appMap = new Map(activityApps.map(row => [row.id, row]));

    return {
      apps: Number(appCount[0]?.count ?? 0),
      assets: Number(assetAgg[0]?.count ?? 0),
      storageBytes: Number(assetAgg[0]?.bytes ?? 0),
      configs: Number(configCount[0]?.count ?? 0),
      collections: Number(collectionCount[0]?.count ?? 0),
      releases: Number(releaseCount[0]?.count ?? 0),
      activeKeys: Number(keyCount[0]?.count ?? 0),
      recentActivity: recentRows.map(row => ({
        ...row,
        app: row.appId ? (appMap.get(row.appId) ?? null) : null,
      })),
      recentApps: appRows,
      activitySeries: Array.from(seriesMap.entries())
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([day, count]) => ({ day, count })),
      storageByKind: kindRows.map(row => ({
        kind: row.kind,
        count: Number(row.count),
        bytes: Number(row.bytes),
      })),
    };
  }),
  telemetry: protectedProcedure.query(async () => {
    const db = await getDb();
    if (!db)
      throw new TRPCError({
        code: "INTERNAL_SERVER_ERROR",
        message: "Database unavailable",
      });

    const now = new Date();
    const since24h = new Date(now.getTime() - 24 * 60 * 60 * 1000);
    const since7d = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const since14d = new Date(now.getTime() - 14 * 24 * 60 * 60 * 1000);
    const patchDay = sql<string>`date_format(${contractPatchEvents.createdAt}, '%Y-%m-%d')`;
    const deviceDay = sql<string>`date_format(${deviceLogs.createdAt}, '%Y-%m-%d')`;

    const [
      patchStatusRows,
      patchEventDayRows,
      patchEventAppRows,
      recentPatchRows,
      appRows,
      deviceDayRows,
      deviceTotalsRows,
      device24hRows,
      audienceRows,
      licenseRows,
      licenseDeviceRows,
      topModelRows,
    ] = await Promise.all([
      db
        .select({
          appId: contractPatches.appId,
          status: contractPatches.status,
          count: sql<number>`count(*)`,
        })
        .from(contractPatches)
        .groupBy(contractPatches.appId, contractPatches.status),
      db
        .select({
          day: patchDay,
          status: contractPatchEvents.status,
          count: sql<number>`count(*)`,
        })
        .from(contractPatchEvents)
        .where(gte(contractPatchEvents.createdAt, since14d))
        .groupBy(sql`1`, contractPatchEvents.status),
      db
        .select({
          appId: contractPatchEvents.appId,
          status: contractPatchEvents.status,
          count: sql<number>`count(*)`,
        })
        .from(contractPatchEvents)
        .where(gte(contractPatchEvents.createdAt, since7d))
        .groupBy(contractPatchEvents.appId, contractPatchEvents.status),
      db
        .select({
          id: contractPatchEvents.id,
          appId: contractPatchEvents.appId,
          subject: contractPatchEvents.subject,
          platform: contractPatchEvents.platform,
          appVersion: contractPatchEvents.appVersion,
          status: contractPatchEvents.status,
          error: contractPatchEvents.error,
          latencyMs: contractPatchEvents.latencyMs,
          createdAt: contractPatchEvents.createdAt,
        })
        .from(contractPatchEvents)
        .orderBy(desc(contractPatchEvents.createdAt))
        .limit(8),
      db
        .select({
          id: apps.id,
          slug: apps.slug,
          name: apps.name,
          publicRead: apps.publicRead,
          systemStatus: apps.systemStatus,
        })
        .from(apps)
        .where(eq(apps.status, "active"))
        .orderBy(desc(apps.updatedAt)),
      db
        .select({
          day: deviceDay,
          logins: sql<number>`count(*)`,
          devices: sql<number>`count(distinct coalesce(${deviceLogs.memberKey}, concat(${deviceLogs.deviceModel}, ':', ${deviceLogs.osVersion})))`,
        })
        .from(deviceLogs)
        .where(gte(deviceLogs.createdAt, since14d))
        .groupBy(sql`1`),
      db
        .select({
          total: sql<number>`count(*)`,
          last24h: sql<number>`sum(case when ${deviceLogs.createdAt} >= ${since24h} then 1 else 0 end)`,
          last7d: sql<number>`sum(case when ${deviceLogs.createdAt} >= ${since7d} then 1 else 0 end)`,
        })
        .from(deviceLogs),
      db
        .select({
          unique24h: sql<number>`count(distinct coalesce(${deviceLogs.memberKey}, concat(${deviceLogs.deviceModel}, ':', ${deviceLogs.osVersion})))`,
          unique7d: sql<number>`count(distinct case when ${deviceLogs.createdAt} >= ${since7d} then coalesce(${deviceLogs.memberKey}, concat(${deviceLogs.deviceModel}, ':', ${deviceLogs.osVersion})) end)`,
        })
        .from(deviceLogs)
        .where(gte(deviceLogs.createdAt, since7d)),
      db.select({ count: sql<number>`count(*)` }).from(audienceMembers),
      db
        .select({ status: licenses.status, count: sql<number>`count(*)` })
        .from(licenses)
        .groupBy(licenses.status),
      db
        .select({
          active: sql<number>`sum(case when ${licenseDevices.status} = 'active' then 1 else 0 end)`,
          active24h: sql<number>`sum(case when ${licenseDevices.status} = 'active' and ${licenseDevices.lastSeenAt} >= ${since24h} then 1 else 0 end)`,
        })
        .from(licenseDevices),
      db
        .select({ model: deviceLogs.deviceModel, count: sql<number>`count(*)` })
        .from(deviceLogs)
        .where(gte(deviceLogs.createdAt, since7d))
        .groupBy(deviceLogs.deviceModel)
        .orderBy(desc(sql`count(*)`))
        .limit(5),
    ]);

    const patchStatus = { published: 0, draft: 0, archived: 0 };
    for (const row of patchStatusRows) {
      patchStatus[row.status] += Number(row.count);
    }

    const eventStatus = { applied: 0, failed: 0, rejected: 0 };
    for (const row of patchEventDayRows) {
      const day = String(row.day);
      if (new Date(`${day}T00:00:00`).getTime() >= since7d.getTime()) {
        eventStatus[row.status] += Number(row.count);
      }
    }
    const eventTotal =
      eventStatus.applied + eventStatus.failed + eventStatus.rejected;
    const successRate =
      eventTotal > 0 ? eventStatus.applied / eventTotal : null;

    const appMap = new Map(appRows.map(app => [app.id, app]));
    const patchByApp = new Map<
      number,
      {
        published: number;
        draft: number;
        archived: number;
        failed: number;
        total: number;
      }
    >();
    for (const row of patchStatusRows) {
      const entry = patchByApp.get(row.appId) ?? {
        published: 0,
        draft: 0,
        archived: 0,
        failed: 0,
        total: 0,
      };
      entry[row.status] += Number(row.count);
      entry.total += Number(row.count);
      patchByApp.set(row.appId, entry);
    }
    for (const row of patchEventAppRows) {
      if (row.status !== "failed" && row.status !== "rejected") continue;
      const entry = patchByApp.get(row.appId) ?? {
        published: 0,
        draft: 0,
        archived: 0,
        failed: 0,
        total: 0,
      };
      entry.failed += Number(row.count);
      patchByApp.set(row.appId, entry);
    }

    const eventSeriesMap = new Map<
      string,
      { applied: number; failed: number; rejected: number }
    >();
    for (const row of patchEventDayRows) {
      const day = String(row.day);
      const entry = eventSeriesMap.get(day) ?? {
        applied: 0,
        failed: 0,
        rejected: 0,
      };
      entry[row.status] += Number(row.count);
      eventSeriesMap.set(day, entry);
    }

    const deviceSeriesMap = new Map<
      string,
      { logins: number; devices: number }
    >();
    for (const row of deviceDayRows) {
      deviceSeriesMap.set(String(row.day), {
        logins: Number(row.logins),
        devices: Number(row.devices),
      });
    }

    const licenseCounts = { active: 0, blocked: 0, revoked: 0 };
    for (const row of licenseRows) {
      licenseCounts[row.status] += Number(row.count);
    }

    return {
      generatedAt: now.toISOString(),
      patch: {
        total: patchStatus.published + patchStatus.draft + patchStatus.archived,
        published: patchStatus.published,
        draft: patchStatus.draft,
        archived: patchStatus.archived,
        events: { ...eventStatus, total: eventTotal },
        successRate,
        recent: recentPatchRows.map(row => {
          const app = appMap.get(row.appId);
          return {
            ...row,
            app: app ? { id: app.id, slug: app.slug, name: app.name } : null,
          };
        }),
        byApp: appRows.map(app => {
          const entry = patchByApp.get(app.id) ?? {
            published: 0,
            draft: 0,
            archived: 0,
            failed: 0,
            total: 0,
          };
          return {
            appId: app.id,
            slug: app.slug,
            name: app.name,
            publicRead: app.publicRead,
            systemStatus: app.systemStatus,
            ...entry,
          };
        }),
        series: Array.from(eventSeriesMap.entries())
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([day, counts]) => ({ day, ...counts })),
      },
      users: {
        mapped: Number(audienceRows[0]?.count ?? 0),
        totalLogins: Number(deviceTotalsRows[0]?.total ?? 0),
        logins24h: Number(deviceTotalsRows[0]?.last24h ?? 0),
        logins7d: Number(deviceTotalsRows[0]?.last7d ?? 0),
        unique24h: Number(device24hRows[0]?.unique24h ?? 0),
        unique7d: Number(device24hRows[0]?.unique7d ?? 0),
        activeLicenses: licenseCounts.active,
        blockedLicenses: licenseCounts.blocked + licenseCounts.revoked,
        activeDevices: Number(licenseDeviceRows[0]?.active ?? 0),
        activeDevices24h: Number(licenseDeviceRows[0]?.active24h ?? 0),
        series: Array.from(deviceSeriesMap.entries())
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([day, counts]) => ({ day, ...counts })),
        topModels: topModelRows.map(row => ({
          model: row.model,
          count: Number(row.count),
        })),
      },
    };
  }),
});
