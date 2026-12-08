import { and, eq, ne } from "drizzle-orm";
import { securityIncidents } from "../../drizzle/schema";
import { getDb } from "../db";
import { logActivity } from "./audit";
import { attachIpBlockIncident, blockIp } from "./ip-blocklist";
import type { PrngReport } from "./prng-analyzer";
import {
  buildPrngResponsePlan,
  type ResponseAction,
  type ResponseOptions,
  type ResponsePlan,
} from "./response-policy";
import { revokeShieldSession } from "./shield";
import { revokeTrustAnchor, revokeTrustLease } from "./trust";

export type ResponseActionExecution = {
  action: ResponseAction;
  ok: boolean;
  detail: string;
  data?: Record<string, unknown>;
};

export type ResponseExecution = {
  incidentId: number | null;
  incidentKey: string | null;
  status: "skipped" | "open" | "contained";
  durationMs: number;
  containmentMs: number;
  cacheAppliedMs: number | null;
  actions: ResponseActionExecution[];
  plan: ResponsePlan;
};

function primarySubject(plan: ResponsePlan): { type: string; id: string } | null {
  if (plan.subject.sessionId) return { type: "session", id: plan.subject.sessionId };
  if (plan.subject.leaseId) return { type: "lease", id: plan.subject.leaseId };
  if (plan.subject.anchorId) return { type: "anchor", id: plan.subject.anchorId };
  if (plan.subject.deviceHash) return { type: "device", id: plan.subject.deviceHash };
  if (plan.subject.subject) return { type: "subject", id: plan.subject.subject };
  return null;
}

async function upsertIncident(
  appId: number,
  plan: ResponsePlan
): Promise<number | null> {
  if (!plan.incidentKey) return null;
  const db = await getDb();
  if (!db) return null;

  const subject = primarySubject(plan);
  const values = {
    appId,
    incidentKey: plan.incidentKey,
    triggerType: plan.trigger,
    severity: plan.severity,
    status: "open" as const,
    subjectType: subject?.type ?? null,
    subjectId: subject?.id.slice(0, 128) ?? null,
    ip: plan.subject.ip ?? null,
    summary: plan.summary.slice(0, 255),
    signalsJson: {
      signals: plan.signals,
      notes: plan.notes,
      sampleSha256: plan.sampleSha256,
      mode: plan.mode,
      subject: plan.subject,
    } as Record<string, unknown>,
  };

  try {
    const existing = await db
      .select({ id: securityIncidents.id })
      .from(securityIncidents)
      .where(eq(securityIncidents.incidentKey, plan.incidentKey))
      .limit(1);

    if (existing.length > 0) {
      await db
        .update(securityIncidents)
        .set({
          triggerType: values.triggerType,
          severity: values.severity,
          subjectType: values.subjectType,
          subjectId: values.subjectId,
          ip: values.ip,
          summary: values.summary,
          signalsJson: values.signalsJson,
        })
        .where(eq(securityIncidents.id, existing[0].id));
      return existing[0].id;
    }

    const inserted = await db.insert(securityIncidents).values(values);
    const header = Array.isArray(inserted) ? inserted[0] : inserted;
    const id = (header as { insertId?: number }).insertId;
    return typeof id === "number" ? id : null;
  } catch (error) {
    console.warn("[ResponsePlaybook] Incident write failed:", (error as Error).message);
    // A concurrent analysis may have inserted the same incidentKey. Re-read it
    // instead of dropping the link between the alert and the incident.
    try {
      const rows = await db
        .select({ id: securityIncidents.id })
        .from(securityIncidents)
        .where(eq(securityIncidents.incidentKey, plan.incidentKey))
        .limit(1);
      return rows[0]?.id ?? null;
    } catch {
      return null;
    }
  }
}

async function finalizeIncident(
  incidentId: number | null,
  plan: ResponsePlan,
  actions: ResponseActionExecution[],
  status: "open" | "contained",
  durationMs: number
): Promise<void> {
  if (incidentId === null) return;
  const db = await getDb();
  if (!db) return;
  try {
    await db
      .update(securityIncidents)
      .set({
        status,
        actionsJson: {
          mode: plan.mode,
          planned: plan.actions,
          executed: actions,
          durationMs,
          notes: plan.notes,
        } as Record<string, unknown>,
        resolvedAt: status === "contained" ? new Date() : null,
      })
      .where(
        and(
          eq(securityIncidents.id, incidentId),
          // An observe-only re-analysis must not downgrade an incident that
          // was already contained by an earlier enforce run.
          status === "open" ? ne(securityIncidents.status, "contained") : undefined
        )
      );
  } catch (error) {
    console.warn("[ResponsePlaybook] Incident finalize failed:", (error as Error).message);
  }
}

const ACTION_PRIORITY: Record<ResponseAction, number> = {
  block_ip: 0,
  revoke_session: 1,
  revoke_lease: 2,
  revoke_anchor: 3,
  alert: 9,
};

async function executeAction(
  action: ResponseAction,
  appId: number,
  plan: ResponsePlan,
  incidentId: number | null,
  actor: string
): Promise<ResponseActionExecution> {
  try {
    if (action === "alert") {
      await logActivity({
        appId,
        actor,
        action: "security.alert",
        entity: "incident",
        entityId: incidentId ?? plan.sampleSha256.slice(0, 16),
        meta: {
          severity: plan.severity,
          trigger: plan.trigger,
          summary: plan.summary,
          mode: plan.mode,
          incidentId,
          sampleSha256: plan.sampleSha256,
          subject: plan.subject,
          ip: plan.subject.ip ?? null,
          signals: plan.signals,
          notes: plan.notes,
        },
      });
      return { action, ok: true, detail: "Alerta crítico registrado no feed." };
    }

    if (action === "block_ip") {
      if (!plan.subject.ip) return { action, ok: false, detail: "missing_ip" };
      const result = await blockIp({
        ip: plan.subject.ip,
        reason: `playbook:${plan.trigger}`.slice(0, 255),
        ttlSec: plan.ttlSec,
        incidentId,
        createdBy: actor,
      });
      return {
        action,
        ok: result.ok && result.persisted,
        detail: result.persisted
          ? `IP ${result.ip} bloqueado por ${result.ttlSec}s.`
          : result.ok
            ? `IP ${result.ip} bloqueado apenas localmente; persistência indisponível (${result.code ?? "unknown"}).`
            : (result.code ?? "block_failed"),
        data: result as unknown as Record<string, unknown>,
      };
    }

    if (action === "revoke_session") {
      if (!plan.subject.sessionId) return { action, ok: false, detail: "missing_session" };
      await revokeShieldSession(appId, plan.subject.sessionId);
      return {
        action,
        ok: true,
        detail: `Sessão ${plan.subject.sessionId} bloqueada.`,
      };
    }

    if (action === "revoke_lease") {
      if (!plan.subject.leaseId) return { action, ok: false, detail: "missing_lease" };
      const result = await revokeTrustLease({
        appId,
        leaseId: plan.subject.leaseId,
        reason: `playbook:${plan.trigger}`,
      });
      return {
        action,
        ok: result.ok,
        detail: `Lease ${result.leaseId} revogado.`,
        data: result,
      };
    }

    if (action === "revoke_anchor") {
      if (!plan.subject.anchorId) return { action, ok: false, detail: "missing_anchor" };
      const result = await revokeTrustAnchor({
        appId,
        anchorId: plan.subject.anchorId,
        reason: `playbook:${plan.trigger}`,
      });
      return {
        action,
        ok: result.ok,
        detail: `Anchor ${result.anchorId} revogado; ${result.revokedLeases} lease(s) ativos.`,
        data: result,
      };
    }

    return { action, ok: false, detail: "unsupported_action" };
  } catch (error) {
    return {
      action,
      ok: false,
      detail: (error as Error).message.slice(0, 240),
    };
  }
}

/**
 * Runs a PRNG response plan. Every action is isolated: one failed revocation
 * does not prevent the IP block or the dashboard alert. The function never
 * throws for a detection; it returns a durable execution summary instead.
 */
export async function executePrngResponse(
  appId: number,
  report: PrngReport,
  options?: ResponseOptions | null,
  actor = "system:response-playbook"
): Promise<ResponseExecution> {
  const startedAt = Date.now();
  const plan = buildPrngResponsePlan(appId, report, options);

  if (plan.trigger === "none" || plan.suppressed) {
    return {
      incidentId: null,
      incidentKey: null,
      status: "skipped",
      durationMs: Date.now() - startedAt,
      containmentMs: 0,
      cacheAppliedMs: null,
      actions: [],
      plan,
    };
  }

  // Containment first: blockIp writes the in-memory cache before any I/O.
  // The incident is persisted afterwards so a slow database cannot delay the
  // admission decision.
  // Calling executeAction starts the synchronous cache write before its first
  // await; the incident insert runs concurrently with the block persistence.
  const preBlockPromise =
    plan.mode === "enforce" && plan.actions.includes("block_ip")
      ? executeAction("block_ip", appId, plan, null, actor)
      : Promise.resolve(null);
  const incidentPromise = upsertIncident(appId, plan);
  const [preBlock, incidentId] = await Promise.all([preBlockPromise, incidentPromise]);

  let containmentMs = preBlock ? Date.now() - startedAt : 0;
  const cacheAppliedMs =
    typeof preBlock?.data?.cacheAppliedMs === "number"
      ? preBlock.data.cacheAppliedMs
      : null;
  if (preBlock?.ok && incidentId !== null && plan.subject.ip) {
    // Audit linkage only; do not delay the remaining revocations on it.
    void attachIpBlockIncident(plan.subject.ip, incidentId);
  }

  const remainingActions = plan.actions.filter(
    action => !(action === "block_ip" && preBlock !== null)
  );
  const orderedActions = remainingActions.sort(
    (left, right) => ACTION_PRIORITY[left] - ACTION_PRIORITY[right]
  );

  const actions: ResponseActionExecution[] = preBlock ? [preBlock] : [];
  for (const action of orderedActions) {
    actions.push(await executeAction(action, appId, plan, incidentId, actor));
    if (action !== "alert") containmentMs = Date.now() - startedAt;
  }

  const contained = actions.some(
    execution => execution.action !== "alert" && execution.ok
  );
  const status: "open" | "contained" = contained ? "contained" : "open";
  const durationMs = Date.now() - startedAt;

  const responseAudit = actions.some(execution => execution.action !== "alert")
    ? logActivity({
        appId,
        actor,
        action: "security.response",
        entity: "incident",
        entityId: incidentId ?? plan.sampleSha256.slice(0, 16),
        meta: {
          severity: plan.severity,
          trigger: plan.trigger,
          status,
          durationMs,
          containmentMs,
          incidentId,
          actions,
          subject: plan.subject,
        },
      })
    : Promise.resolve();

  await Promise.all([
    finalizeIncident(incidentId, plan, actions, status, durationMs),
    responseAudit,
  ]);

  return {
    incidentId,
    incidentKey: plan.incidentKey,
    status,
    durationMs,
    containmentMs,
    cacheAppliedMs,
    actions,
    plan,
  };
}
