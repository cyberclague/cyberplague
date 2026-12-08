import { createHash, createPublicKey, randomUUID } from "node:crypto";
import { importPKCS8, importSPKI, jwtVerify, SignJWT } from "jose";
import { ENV } from "../_core/env";

export const CREATOR_ISSUER = "cyberplague.creator";
export const CREATOR_AUDIENCE = "cyberplague-creator";
export const CREATOR_MAX_TTL_SEC = 300;

export type CreatorClaims = {
  iss: string;
  aud: string;
  jti: string;
  instanceId: string;
  accountId: string;
  realm: string;
  capabilities: string[];
  iat: number;
  exp: number;
};

export type CreatorTokenInput = {
  instanceId: string;
  accountId: string;
  realm: string;
  capabilities: string[];
  ttlSec?: number;
  jti?: string;
};

function required(value: string, name: string): string {
  const normalized = value.trim();
  if (!normalized) throw new Error(`${name} is required`);
  if (normalized.length > 120) throw new Error(`${name} is too long`);
  return normalized;
}

function normalizeCapabilities(value: string[]): string[] {
  if (!Array.isArray(value) || value.length === 0)
    throw new Error("capabilities are required");
  const capabilities = [
    ...new Set(value.map((item) => String(item).trim()).filter(Boolean)),
  ];
  if (
    capabilities.length === 0 ||
    capabilities.length > 32 ||
    capabilities.some((item) => item.length > 80)
  ) {
    throw new Error("capabilities are invalid");
  }
  return capabilities;
}

async function privateKey() {
  const pem = ENV.creatorSigningPrivateKey;
  if (!pem) throw new Error("Creator signing key is not configured");
  return importPKCS8(pem, "RS256");
}

async function publicKey() {
  const pem = ENV.creatorSigningPrivateKey;
  if (!pem) throw new Error("Creator signing key is not configured");
  const publicPem = createPublicKey(pem)
    .export({ type: "spki", format: "pem" })
    .toString();
  return importSPKI(publicPem, "RS256");
}

export async function issueCapabilityToken(
  input: CreatorTokenInput,
): Promise<{ token: string; claims: CreatorClaims }> {
  const ttlSec = Math.min(
    Math.max(Math.floor(input.ttlSec ?? 120), 1),
    CREATOR_MAX_TTL_SEC,
  );
  const claims = {
    instanceId: required(input.instanceId, "instanceId"),
    accountId: required(input.accountId, "accountId"),
    realm: required(input.realm, "realm"),
    capabilities: normalizeCapabilities(input.capabilities),
  };
  const jti = required(input.jti ?? randomUUID(), "jti");
  const issuedAt = Math.floor(Date.now() / 1000);
  const exp = issuedAt + ttlSec;
  const token = await new SignJWT({
    ...claims,
    capabilities: claims.capabilities,
  })
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(CREATOR_ISSUER)
    .setAudience(CREATOR_AUDIENCE)
    .setJti(jti)
    .setIssuedAt(issuedAt)
    .setExpirationTime(exp)
    .sign(await privateKey());
  return {
    token,
    claims: {
      ...claims,
      iss: CREATOR_ISSUER,
      aud: CREATOR_AUDIENCE,
      jti,
      iat: issuedAt,
      exp,
    },
  };
}

export async function verifyCapabilityToken(
  token: string,
  expected?: Partial<Pick<CreatorClaims, "instanceId" | "accountId" | "realm">>,
): Promise<CreatorClaims> {
  if (!token.trim()) throw new Error("token is required");
  const { payload } = await jwtVerify(token, await publicKey(), {
    issuer: CREATOR_ISSUER,
    audience: CREATOR_AUDIENCE,
    algorithms: ["RS256"],
  });
  const claims = payload as unknown as Partial<CreatorClaims>;
  if (
    !claims.jti ||
    !claims.instanceId ||
    !claims.accountId ||
    !claims.realm ||
    !Array.isArray(claims.capabilities) ||
    claims.capabilities.length === 0
  ) {
    throw new Error("creator token claims are incomplete");
  }
  for (const [key, value] of Object.entries(expected ?? {})) {
    if (value !== undefined && claims[key as keyof CreatorClaims] !== value)
      throw new Error(`creator token ${key} mismatch`);
  }
  return claims as CreatorClaims;
}

export function hashTokenId(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

export function isCreatorControlEnabled(
  control:
    | {
        registrationEnabled?: boolean;
        heartbeatEnabled?: boolean;
        issuanceEnabled?: boolean;
      }
    | null
    | undefined,
  action: "registration" | "heartbeat" | "issuance",
): boolean {
  if (!control) return false;
  return action === "registration"
    ? control.registrationEnabled === true
    : action === "heartbeat"
      ? control.heartbeatEnabled === true
      : control.issuanceEnabled === true;
}

export function isCreatorInstanceActive(
  status: string | null | undefined,
): boolean {
  return status === "active";
}

export function isCreatorSessionUsable(
  input: { status?: string | null; expiresAt?: Date | string | null },
  now = new Date(),
): boolean {
  if (input.status !== "active" || !input.expiresAt) return false;
  return new Date(input.expiresAt).getTime() > now.getTime();
}

export function isCreatorTokenRecordUsable(
  input: { revokedAt?: Date | string | null; expiresAt?: Date | string | null },
  now = new Date(),
): boolean {
  if (input.revokedAt || !input.expiresAt) return false;
  return new Date(input.expiresAt).getTime() > now.getTime();
}
