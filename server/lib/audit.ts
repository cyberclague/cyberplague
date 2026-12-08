import { activity } from "../../drizzle/schema";
import { getDb } from "../db";

type ActivityInput = {
  appId?: number | null;
  actor: string;
  action: string;
  entity: string;
  entityId?: string | number | null;
  meta?: Record<string, unknown>;
};

/** Audit writes never break the operation they describe. */
export async function logActivity(input: ActivityInput): Promise<void> {
  try {
    const db = await getDb();
    if (!db) return;
    await db.insert(activity).values({
      appId: input.appId ?? null,
      actor: input.actor.slice(0, 120),
      action: input.action.slice(0, 80),
      entity: input.entity.slice(0, 40),
      entityId: input.entityId != null ? String(input.entityId).slice(0, 80) : null,
      metaJson: input.meta ?? null,
    });
  } catch (error) {
    console.warn("[Audit] Failed to record activity:", (error as Error).message);
  }
}
