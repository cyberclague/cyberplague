import { eq } from "drizzle-orm";
import { workspace, type App } from "../../drizzle/schema";
import { getDb } from "../db";

export type PlatformState = {
  maintenance: boolean;
  message: string;
  updatedAt: string | null;
  updatedBy: string | null;
};

export type AppSystemStatus = "operational" | "maintenance" | "degraded";

export type EffectiveStatus = {
  state: AppSystemStatus;
  message: string | null;
  safeToUse: boolean;
  updatedAt: string | null;
  source: "global" | "app";
};

const DEFAULT_MESSAGE = "Manutenção Emergencial";

async function readWorkspace() {
  const db = await getDb();
  if (!db) return null;
  const rows = await db.select().from(workspace).where(eq(workspace.id, 1)).limit(1);
  return rows[0] ?? null;
}

export async function getPlatformState(): Promise<PlatformState> {
  const row = await readWorkspace();
  return {
    maintenance: Boolean(row?.killSwitch),
    message: row?.killSwitchMessage || DEFAULT_MESSAGE,
    updatedAt: row?.killSwitchUpdatedAt?.toISOString() ?? null,
    updatedBy: row?.killSwitchUpdatedBy ?? null,
  };
}

export async function setKillSwitch(enabled: boolean, message: string, actor: string) {
  const db = await getDb();
  if (!db) throw new Error("Database unavailable");

  const existing = await readWorkspace();
  if (!existing) {
    await db.insert(workspace).values({
      id: 1,
      name: "CyberPlague",
      killSwitch: enabled,
      killSwitchMessage: message || DEFAULT_MESSAGE,
      killSwitchUpdatedAt: new Date(),
      killSwitchUpdatedBy: actor,
    });
    return;
  }

  await db
    .update(workspace)
    .set({
      killSwitch: enabled,
      killSwitchMessage: message || DEFAULT_MESSAGE,
      killSwitchUpdatedAt: new Date(),
      killSwitchUpdatedBy: actor,
    })
    .where(eq(workspace.id, 1));
}

/**
 * The global kill switch always wins. Otherwise the app's own status is used.
 * This is evaluated live on every runtime request, never frozen into a release.
 */
export async function getEffectiveStatus(app: App): Promise<EffectiveStatus> {
  const platform = await getPlatformState();
  if (platform.maintenance) {
    return {
      state: "maintenance",
      message: platform.message,
      safeToUse: false,
      updatedAt: platform.updatedAt,
      source: "global",
    };
  }

  const state = app.systemStatus as AppSystemStatus;
  return {
    state,
    message: app.statusMessage ?? null,
    safeToUse: state === "operational",
    updatedAt: app.statusUpdatedAt?.toISOString() ?? null,
    source: "app",
  };
}
