import { and, desc, eq } from "drizzle-orm";
import { releases, type App } from "../../drizzle/schema";
import { getDb } from "../db";
import { logActivity } from "./audit";
import { notFound } from "./http-error";
import { compileRuntimeBundle, type Environment } from "./runtime";
import { normalizeChannel } from "./audiences";

export async function publishRelease(
  app: App,
  environment: Environment,
  note: string | null,
  actor: string,
  channel = "stable"
) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const latest = await db
    .select({ version: releases.version })
    .from(releases)
    .where(and(eq(releases.appId, app.id), eq(releases.environment, environment)))
    .orderBy(desc(releases.version))
    .limit(1);

  const version = (latest[0]?.version ?? 0) + 1;
  // The snapshot must carry restricted assets too; audience filtering happens at read time.
  const bundle = await compileRuntimeBundle(app, environment, false, null, undefined, true);
  const releaseChannel = normalizeChannel(channel);

  const result = await db.insert(releases).values({
    appId: app.id,
    environment,
    channel: releaseChannel,
    version,
    bundleJson: JSON.stringify(bundle),
    note: note?.slice(0, 255) ?? null,
    createdBy: actor,
  });

  await logActivity({
    appId: app.id,
    actor,
    action: "release.publish",
    entity: "release",
    entityId: version,
    meta: { environment, note, channel: releaseChannel },
  });

  const inserted = await db
    .select()
    .from(releases)
    .where(eq(releases.id, Number(result[0].insertId)))
    .limit(1);

  return inserted[0];
}

export async function rollbackRelease(releaseId: number, actor: string) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const sourceRows = await db.select().from(releases).where(eq(releases.id, releaseId)).limit(1);
  if (sourceRows.length === 0) throw notFound("Release not found");
  const source = sourceRows[0];

  const latest = await db
    .select({ version: releases.version })
    .from(releases)
    .where(and(eq(releases.appId, source.appId), eq(releases.environment, source.environment)))
    .orderBy(desc(releases.version))
    .limit(1);

  const version = (latest[0]?.version ?? 0) + 1;
  const result = await db.insert(releases).values({
    appId: source.appId,
    environment: source.environment,
    channel: source.channel,
    version,
    bundleJson: source.bundleJson,
    note: `Rollback para v${source.version}`.slice(0, 255),
    createdBy: actor,
  });

  await logActivity({
    appId: source.appId,
    actor,
    action: "release.rollback",
    entity: "release",
    entityId: version,
    meta: { fromVersion: source.version, environment: source.environment, channel: source.channel },
  });

  const inserted = await db
    .select()
    .from(releases)
    .where(eq(releases.id, Number(result[0].insertId)))
    .limit(1);

  return inserted[0];
}
