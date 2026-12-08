import { createHash } from "node:crypto";
import { badRequest } from "./http-error";

/** Namespace owned by this project. */
export const OWNED_PACKAGE_PREFIX = "com.cyberplague.";
export const BUILTIN_PACKAGES = ["com.cyberplague.official"] as const;

/**
 * Permanent deny-list. Keep this in a dependency-free module so both the
 * Package Lab and the generic shell normalizer enforce the same policy.
 */
export const BLOCKED_PACKAGE_PREFIXES = [
  "com.dts.",
  "com.garena.game.",
] as const;

/**
 * Um namespace legado é mantido apenas como hash. O valor literal não fica no
 * código, nos logs, no painel ou no bundle; a checagem por prefixo é feita
 * calculando o hash de cada prefixo do pacote candidato.
 */
const BLOCKED_PACKAGE_PREFIX_HASHES = new Set([
  "7342cf0d920c0cbc049aed36b9eaa67bde2147d3921d508118ef2a6b257e613a",
]);

const PACKAGE_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const MAX_PACKAGE_LENGTH = 255;

export function normalizePackageName(value: unknown): string {
  if (typeof value !== "string") {
    throw badRequest("Informe um package name Android válido.");
  }
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    throw badRequest(
      "O package name não pode conter espaços de controle ou quebras de linha."
    );
  }
  const packageName = value.trim();
  if (!packageName) {
    throw badRequest("Informe um package name Android válido.");
  }
  if (packageName.length > MAX_PACKAGE_LENGTH) {
    throw badRequest(
      `O package name deve ter no máximo ${MAX_PACKAGE_LENGTH} caracteres.`
    );
  }
  if (packageName !== packageName.toLowerCase()) {
    throw badRequest("O package name deve estar em letras minúsculas.");
  }
  if (!PACKAGE_RE.test(packageName)) {
    throw badRequest(
      "Package name inválido. Use o formato Android, por exemplo com.cyberplague.official."
    );
  }
  for (const segment of packageName.split(".")) {
    if (segment.length > 63) {
      throw badRequest(
        "Cada segmento do package name deve ter no máximo 63 caracteres."
      );
    }
  }
  return packageName;
}

export function isOwnedPackage(packageName: string): boolean {
  return packageName.startsWith(OWNED_PACKAGE_PREFIX);
}

export function isBuiltinPackage(packageName: string): boolean {
  return (BUILTIN_PACKAGES as readonly string[]).includes(packageName);
}

export function blockedPackageReason(packageName: string): string | null {
  for (const prefix of BLOCKED_PACKAGE_PREFIXES) {
    if (
      packageName === prefix ||
      packageName.startsWith(`${prefix}.`) ||
      packageName.startsWith(prefix)
    ) {
      return `O namespace ${prefix} é bloqueado por política de segurança.`;
    }
  }
  const segments = packageName.split(".");
  for (let index = 1; index <= segments.length; index += 1) {
    const prefix = segments.slice(0, index).join(".");
    const digest = createHash("sha256").update(prefix).digest("hex");
    if (BLOCKED_PACKAGE_PREFIX_HASHES.has(digest)) {
      return "O namespace informado é bloqueado por política de segurança.";
    }
  }
  return null;
}

export function isBlockedPackage(packageName: string): boolean {
  return blockedPackageReason(packageName) !== null;
}
