import crypto from "node:crypto";
import { eq } from "drizzle-orm";
import { workspace, type Workspace } from "../../drizzle/schema";
import { getDb } from "../db";
import { isPrivateHost } from "./endpoints";
import { badRequest } from "./http-error";

const MIN_TTL_SECONDS = 5;
const MAX_TTL_SECONDS = 300;
const DEFAULT_TTL_SECONDS = 30;

export type JumpLinkSnapshot = {
  url: string;
  apiBase: string;
  mirrors?: string[];
  version: number;
  ttl: number;
  updatedAt: string | null;
  source: "configured" | "request-origin";
};

type NormalizedJumpLink = Pick<JumpLinkSnapshot, "url" | "apiBase">;

let cached: { snapshot: JumpLinkSnapshot; expiresAt: number } | null = null;

function configuredMirrors(): string[] {
  const raw = process.env.CYBER_PLAGUE_MIRROR_URLS || process.env.CYBER_PLAGUE_MIRRORS || "";
  return raw
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean)
    .map((value) => {
      try {
        return normalizeJumpLinkUrl(value).apiBase;
      } catch {
        return null;
      }
    })
    .filter((value): value is string => Boolean(value));
}

function isLocalHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host.endsWith(".localhost");
}

/**
 * Normalize an API base URL. Admin-provided values must be HTTPS and public;
 * the request origin fallback may be HTTP only on a local development host.
 */
export function normalizeJumpLinkUrl(
  value: string,
  options: { allowLocalHttp?: boolean } = {}
): NormalizedJumpLink {
  const raw = value.trim();
  if (!raw || raw.length > 512) {
    throw badRequest("A URL base da API deve ter até 512 caracteres");
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw badRequest("URL base da API inválida");
  }

  const local = isLocalHost(parsed.hostname);
  if (
    parsed.protocol !== "https:" &&
    !(options.allowLocalHttp && local && parsed.protocol === "http:")
  ) {
    throw badRequest("Use uma URL HTTPS para a API");
  }
  if (parsed.username || parsed.password) {
    throw badRequest("A URL base da API não pode conter credenciais");
  }
  if (local && !options.allowLocalHttp) {
    throw badRequest("Hosts privados ou locais não são permitidos");
  }
  if (!local && isPrivateHost(parsed.hostname)) {
    throw badRequest("Hosts privados ou locais não são permitidos");
  }

  parsed.hash = "";
  parsed.search = "";
  let pathname = parsed.pathname.replace(/\/+$/, "");
  if (pathname.endsWith("/api/v1")) pathname = pathname.slice(0, -"/api/v1".length);
  parsed.pathname = pathname || "/";

  const url = parsed.toString().replace(/\/+$/, "");
  return { url, apiBase: `${url}/api/v1` };
}

async function readWorkspace(): Promise<Workspace | null> {
  const db = await getDb();
  if (!db) return null;
  const rows = await db.select().from(workspace).where(eq(workspace.id, 1)).limit(1);
  return rows[0] ?? null;
}

function fallbackSnapshot(
  fallbackUrl: string,
  row: Workspace | null,
  ttl: number
): JumpLinkSnapshot {
  const normalized = normalizeJumpLinkUrl(fallbackUrl, { allowLocalHttp: true });
  return {
    ...normalized,
    mirrors: configuredMirrors(),
    version: row?.jumpLinkVersion ?? 1,
    ttl,
    updatedAt: row?.jumpLinkUpdatedAt?.toISOString() ?? null,
    source: "request-origin",
  };
}

/**
 * Resolve the current API base URL. The database value wins; if it is absent,
 * invalid, or temporarily unavailable, the request origin keeps discovery alive.
 * The in-process cache is short and is invalidated immediately on save.
 */
export async function resolveJumpLink(fallbackUrl: string): Promise<JumpLinkSnapshot> {
  const now = Date.now();
  if (cached && cached.expiresAt > now) return cached.snapshot;

  let row: Workspace | null = null;
  try {
    row = await readWorkspace();
  } catch {
    row = null;
  }

  const ttl = Math.min(
    Math.max(row?.jumpLinkTtlSeconds ?? DEFAULT_TTL_SECONDS, MIN_TTL_SECONDS),
    MAX_TTL_SECONDS
  );

  let snapshot: JumpLinkSnapshot;
  const configured = row?.apiBaseUrl?.trim();
  if (configured) {
    try {
      snapshot = {
        ...normalizeJumpLinkUrl(configured),
        mirrors: configuredMirrors(),
        version: row?.jumpLinkVersion ?? 1,
        ttl,
        updatedAt: row?.jumpLinkUpdatedAt?.toISOString() ?? null,
        source: "configured",
      };
    } catch {
      snapshot = fallbackSnapshot(fallbackUrl, row, ttl);
    }
  } else {
    snapshot = fallbackSnapshot(fallbackUrl, row, ttl);
  }

  cached = { snapshot, expiresAt: now + ttl * 1000 };
  return snapshot;
}

export function invalidateJumpLinkCache(): void {
  cached = null;
}

export function jumpLinkEtag(snapshot: JumpLinkSnapshot): string {
  const digest = crypto
    .createHash("sha256")
    .update(`${snapshot.url}|${snapshot.version}|${(snapshot.mirrors || []).join(",")}`)
    .digest("hex")
    .slice(0, 12);
  return `"jump-${snapshot.version}-${digest}"`;
}
