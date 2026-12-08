import crypto from "node:crypto";

/**
 * Central environment contract for the control plane.
 *
 * Values are read at use time (not cached at import time) so tests and local
 * scripts can change the environment safely. No secret is ever hardcoded here:
 * production requires a master key (CYBER_PLAGUE_MASTER_KEY, or the legacy
 * NEXO_MASTER_KEY during the rename window) and the platform-owned variables below.
 */

const APP_SECRET_MIN_BYTES = 32;
const REQUIRED_PRODUCTION = ["DATABASE_URL", "MANUS_JWT_SECRET"] as const;
const APP_SECRET_KEYS = [
  "CYBER_PLAGUE_MASTER_KEY",
  "CYBER_PLAGUE_VAULT_MASTER_KEY",
  "CYBER_PLAGUE_ORGANIC_SECRET",
  "CYBER_PLAGUE_PAYLOAD_SECRET",
] as const;
const LEGACY_SECRET_NAMES: Record<string, string> = {
  CYBER_PLAGUE_MASTER_KEY: "NEXO_MASTER_KEY",
  CYBER_PLAGUE_VAULT_MASTER_KEY: "NEXO_VAULT_MASTER_KEY",
  CYBER_PLAGUE_ORGANIC_SECRET: "NEXO_ORGANIC_SECRET",
  CYBER_PLAGUE_PAYLOAD_SECRET: "NEXO_PAYLOAD_SECRET",
};

function read(name: string, env: NodeJS.ProcessEnv = process.env): string {
  return (env[name] ?? "").trim();
}

/**
 * Read the Cyber Plague name first, then the legacy deployment name. The
 * fallback keeps existing vault data decryptable during the rename window.
 */
function readSecret(
  name: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const current = read(name, env);
  if (current) return current;
  return read(LEGACY_SECRET_NAMES[name] ?? "", env);
}

function readMasterKey(env: NodeJS.ProcessEnv = process.env): string {
  return readSecret("CYBER_PLAGUE_MASTER_KEY", env);
}

function isProductionEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === "production";
}

/** Derive a purpose-specific key from the app master key. */
function derivePurposeKey(master: string, purpose: string): string {
  return crypto
    .createHmac("sha256", master)
    .update(`cyberplague:${purpose}:v1`)
    .digest("base64url");
}

/**
 * Resolve an application-owned secret. Explicit purpose-specific values win.
 * Otherwise, a purpose key is derived from CYBER_PLAGUE_MASTER_KEY. In development only,
 * MANUS_JWT_SECRET is accepted as a compatibility fallback so existing local
 * data keeps working; production never falls back to a different secret.
 */
function resolveAppSecret(
  overrideName: string,
  purpose: string,
  env: NodeJS.ProcessEnv = process.env,
): string {
  const explicit = readSecret(overrideName, env);
  if (explicit) return explicit;
  const master = readMasterKey(env);
  if (master) return derivePurposeKey(master, purpose);
  if (!isProductionEnv(env)) return read("MANUS_JWT_SECRET", env);
  return "";
}

export type EnvironmentValidation = {
  missing: string[];
  weak: string[];
};

/** Pure validation used by the boot check and by tests. Never returns values. */
export function validateProductionEnv(
  env: NodeJS.ProcessEnv = process.env,
): EnvironmentValidation {
  const missing: string[] = REQUIRED_PRODUCTION.filter(
    (name) => !read(name, env),
  );
  if (!readMasterKey(env)) missing.push("CYBER_PLAGUE_MASTER_KEY");
  const weak = APP_SECRET_KEYS.filter((name) => {
    const value = readSecret(name, env);
    return (
      value.length > 0 &&
      Buffer.byteLength(value, "utf8") < APP_SECRET_MIN_BYTES
    );
  });
  return { missing, weak };
}

/** Fail fast before the server listens when production configuration is unsafe. */
export function assertProductionEnv(
  env: NodeJS.ProcessEnv = process.env,
): void {
  if (!isProductionEnv(env)) return;
  const { missing, weak } = validateProductionEnv(env);
  if (missing.length === 0 && weak.length === 0) return;
  const details: string[] = [];
  if (missing.length > 0) details.push(`missing ${missing.join(", ")}`);
  if (weak.length > 0) {
    details.push(
      `${weak.join(", ")} shorter than ${APP_SECRET_MIN_BYTES} bytes`,
    );
  }
  throw new Error(
    `[env] Invalid production configuration: ${details.join("; ")}. ` +
      "Set these variables in the server environment or a local .env; never commit values.",
  );
}

/** Development-only notice. It never prints a secret value. */
export function warnDevelopmentEnv(env: NodeJS.ProcessEnv = process.env): void {
  if (isProductionEnv(env)) return;
  if (!readMasterKey(env) && read("MANUS_JWT_SECRET", env)) {
    console.warn(
      "[env] CYBER_PLAGUE_MASTER_KEY is not set; using MANUS_JWT_SECRET as a development-only fallback. " +
        "Set CYBER_PLAGUE_MASTER_KEY before storing production secrets.",
    );
  }
}

export const ENV = {
  get appId() {
    return read("MANUS_PROJECT_ID");
  },
  get cookieSecret() {
    return read("MANUS_JWT_SECRET");
  },
  get databaseUrl() {
    return read("DATABASE_URL");
  },
  get oAuthServerUrl() {
    return read("MANUS_OAUTH_API_URL");
  },
  // Preserve the legacy hint when supplied; otherwise roles remain application data.
  get ownerOpenId() {
    return read("OWNER_OPEN_ID");
  },
  get isProduction() {
    return isProductionEnv();
  },
  get forgeApiUrl() {
    return read("MANUS_API_URL");
  },
  get forgeApiKey() {
    return read("MANUS_API_KEY");
  },
  get masterKey() {
    return (
      readMasterKey() || (!isProductionEnv() ? read("MANUS_JWT_SECRET") : "")
    );
  },
  get vaultMasterKey() {
    return resolveAppSecret("CYBER_PLAGUE_VAULT_MASTER_KEY", "vault");
  },
  get organicSecret() {
    return resolveAppSecret("CYBER_PLAGUE_ORGANIC_SECRET", "organic");
  },
  get payloadSecret() {
    return resolveAppSecret("CYBER_PLAGUE_PAYLOAD_SECRET", "payload");
  },
  /** Creator JWT signing key; never falls back to another application secret. */
  get creatorSigningPrivateKey() {
    return read("CYBER_PLAGUE_CREATOR_PRIVATE_KEY");
  },
  get paymentsEnv() {
    return read("PAYMENTS_ENV") || "sandbox";
  },
  get mercadoPagoAccessToken() {
    return read("MERCADOPAGO_ACCESS_TOKEN");
  },
  get mercadoPagoWebhookSecret() {
    return read("MERCADOPAGO_WEBHOOK_SECRET");
  },
  get mercadoPagoApiBaseUrl() {
    return read("MERCADOPAGO_API_BASE_URL") || "https://api.mercadopago.com";
  },
};
