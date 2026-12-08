import type { PrngReport } from "./prng-analyzer";
import { clampIpBlockTtlSec, normalizeIp } from "./ip-policy";

/**
 * Pure detection-to-action policy.
 *
 * Enforcement is opt-in (`mode: "enforce"`). The default is observe: a report
 * is recorded and an alert is emitted, but no lease or address is touched.
 * Laboratory fixtures are always suppressed, regardless of the caller's mode.
 */

export type ResponseMode = "observe" | "enforce";
export type ResponseSeverity = "info" | "warning" | "critical";
export type ResponseAction =
  | "alert"
  | "revoke_anchor"
  | "revoke_lease"
  | "revoke_session"
  | "block_ip";

export type ResponseSubject = {
  anchorId?: string;
  leaseId?: string;
  sessionId?: string;
  deviceHash?: string;
  subject?: string;
  ip?: string;
};

export type ResponseOptions = {
  mode?: ResponseMode;
  subject?: ResponseSubject;
  ttlSec?: number;
};

export type ResponseSignal = {
  code: string;
  severity: ResponseSeverity;
  message: string;
  evidence: string[];
};

export type ResponsePlan = {
  mode: ResponseMode;
  suppressed: boolean;
  suppressionReason: string | null;
  trigger: "prng.deterministic" | "prng.statistical_anomaly" | "none" | "lab.suppressed";
  severity: ResponseSeverity;
  summary: string;
  signals: ResponseSignal[];
  actions: ResponseAction[];
  subject: ResponseSubject;
  ttlSec: number;
  incidentKey: string | null;
  sampleSha256: string;
  notes: string[];
};

function clean(value: unknown, maxLength = 128): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  return trimmed ? trimmed.slice(0, maxLength) : undefined;
}

export function normalizeResponseOptions(options?: ResponseOptions | null): {
  mode: ResponseMode;
  subject: ResponseSubject;
  ttlSec: number;
} {
  const subject = options?.subject ?? {};
  return {
    mode: options?.mode === "enforce" ? "enforce" : "observe",
    subject: {
      anchorId: clean(subject.anchorId),
      leaseId: clean(subject.leaseId),
      sessionId: clean(subject.sessionId),
      deviceHash: clean(subject.deviceHash),
      subject: clean(subject.subject),
      ip: normalizeIp(subject.ip) ?? undefined,
    },
    ttlSec: clampIpBlockTtlSec(options?.ttlSec),
  };
}

/** Fixtures are a self-test, never an incident. */
export function isLabReport(report: Pick<PrngReport, "label" | "source">): boolean {
  const label = report.label.trim().toLowerCase();
  return (
    report.source === "lab_lcg" ||
    report.source === "lab_mt19937" ||
    label.startsWith("lab.") ||
    label.startsWith("lab_")
  );
}

function severityRank(severity: ResponseSeverity): number {
  return severity === "critical" ? 3 : severity === "warning" ? 2 : 1;
}

/**
 * Classifies a local PRNG report. Statistical failures are warnings; only a
 * successfully reconstructed generator is strong enough to justify enforcement.
 * That distinction prevents a noisy p-value from revoking a healthy client.
 */
export function buildPrngResponsePlan(
  appId: number,
  report: PrngReport,
  options?: ResponseOptions | null
): ResponsePlan {
  const { mode, subject, ttlSec } = normalizeResponseOptions(options);
  const sampleSha256 = report.sha256;

  if (isLabReport(report)) {
    return {
      mode,
      suppressed: true,
      suppressionReason: "lab_fixture",
      trigger: "lab.suppressed",
      severity: "info",
      summary: "Fixture de laboratório: nenhuma ação automática será executada.",
      signals: [
        {
          code: "response.lab_suppressed",
          severity: "info",
          message: "A amostra foi identificada como fixture local.",
          evidence: [report.label],
        },
      ],
      actions: [],
      subject,
      ttlSec,
      incidentKey: null,
      sampleSha256,
      notes: ["Fixtures lab.* são sempre somente leitura."],
    };
  }

  const signals: ResponseSignal[] = [];
  if (report.determinism.detected) {
    const algorithm = report.determinism.algorithm ?? "desconhecido";
    signals.push({
      code: "prng.deterministic",
      severity: "critical",
      message: `PRNG reconstruível (${algorithm}), confiança ${(report.determinism.confidence * 100).toFixed(1)}%.`,
      evidence: report.determinism.evidence.slice(0, 6),
    });
    if (report.source === "csprng") {
      signals.push({
        code: "prng.source_contradiction",
        severity: "critical",
        message: "A amostra declarada como CSPRNG foi reconstruída.",
        evidence: [],
      });
    }
  }

  if (report.statisticalSummary.failed >= 2) {
    const failedNames = report.statistics
      .filter(test => !test.passed)
      .slice(0, 6)
      .map(test => test.name);
    signals.push({
      code: "prng.statistical_anomaly",
      severity: "warning",
      message: `${report.statisticalSummary.failed} de ${report.statisticalSummary.evaluated} testes falharam (alpha ${report.statisticalSummary.alpha}).`,
      evidence: failedNames,
    });
  }

  const severity = signals.reduce<ResponseSeverity>(
    (highest, signal) =>
      severityRank(signal.severity) > severityRank(highest) ? signal.severity : highest,
    "info"
  );

  const trigger = report.determinism.detected
    ? "prng.deterministic"
    : report.statisticalSummary.failed >= 2
      ? "prng.statistical_anomaly"
      : "none";

  const notes: string[] = [];
  const actions: ResponseAction[] = [];
  if (trigger !== "none") {
    actions.push("alert");
    if (mode === "enforce" && trigger === "prng.deterministic") {
      if (subject.sessionId) actions.push("revoke_session");
      if (subject.leaseId) actions.push("revoke_lease");
      if (subject.anchorId) actions.push("revoke_anchor");
      if (subject.ip) actions.push("block_ip");
      if (actions.length === 1) {
        notes.push("Nenhum sujeito acionável foi informado; apenas o alerta foi registrado.");
      }
    } else if (mode === "observe") {
      notes.push("Modo observe: nenhuma revogação ou bloqueio foi executado.");
    }
  }

  const summary =
    trigger === "prng.deterministic"
      ? `PRNG determinístico reconstruído (${report.determinism.algorithm ?? "desconhecido"}).`
      : trigger === "prng.statistical_anomaly"
        ? `Anomalia estatística no PRNG: ${report.statisticalSummary.failed} teste(s) falharam.`
        : "Nenhum sinal crítico de PRNG.";

  return {
    mode,
    suppressed: false,
    suppressionReason: null,
    trigger,
    severity,
    summary,
    signals,
    actions,
    subject,
    ttlSec,
    incidentKey:
      trigger === "none" ? null : `prng:${appId}:${sampleSha256}:${trigger}`.slice(0, 128),
    sampleSha256,
    notes,
  };
}
