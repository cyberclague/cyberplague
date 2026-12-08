import crypto from "node:crypto";
import type { App } from "../../drizzle/schema";
import { signProtectionPayload, type SignedEnvelope } from "./protection";
import { normalizeHwid } from "./security";

export const LICENSE_PROOF_TYPE = "cyberplague.license-proof";
export const LICENSE_PROOF_TTL_SEC = 600;

/**
 * O cliente nativo recalcula exatamente este hash. O prefixo é parte do
 * contrato e não deve mudar sem uma nova versão do núcleo.
 */
export function licenseProofHwidHash(appSlug: string, hwid: string): string {
  const normalized = normalizeHwid(hwid);
  if (!normalized) return "";
  return crypto
    .createHash("sha256")
    .update(`cyberplague:license-proof:${appSlug}:${normalized}`, "utf8")
    .digest("hex");
}

export type LicenseProofSubject = {
  id: number;
  status: string;
  expiresAt: string | null;
};

/**
 * Prova curta, assinada com a mesma chave Ed25519 do shell. Ela não substitui
 * a validação server-side: apenas permite ao núcleo nativo confirmar que a
 * resposta ativa é autêntica, recente e vinculada a este HWID.
 */
export function buildLicenseProof(
  app: Pick<App, "id" | "slug">,
  hwid: string | null | undefined,
  license: LicenseProofSubject,
  now: Date = new Date()
): SignedEnvelope | null {
  const normalized = normalizeHwid(hwid);
  if (!normalized) return null;
  const issuedAt = Math.floor(now.getTime() / 1000);
  const expiresAt = license.expiresAt ? Math.floor(new Date(license.expiresAt).getTime() / 1000) : null;
  return signProtectionPayload({
    type: LICENSE_PROOF_TYPE,
    v: 1,
    app: app.slug,
    appId: app.id,
    hwidHash: licenseProofHwidHash(app.slug, normalized),
    licenseId: license.id,
    status: license.status,
    issuedAt,
    proofExp: issuedAt + LICENSE_PROOF_TTL_SEC,
    licenseExpiresAt: expiresAt,
    nonce: crypto.randomBytes(12).toString("base64url"),
  });
}
