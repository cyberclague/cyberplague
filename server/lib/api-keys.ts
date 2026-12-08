import crypto from "node:crypto";
import { and, eq, isNull } from "drizzle-orm";
import type { Request } from "express";
import { apiKeys, apps, type App } from "../../drizzle/schema";
import { getDb } from "../db";
import { forbidden, tooManyRequests, unauthorized } from "./http-error";

export type ApiScope = "read" | "write" | "preview";

export const API_SCOPES: ApiScope[] = ["read", "write", "preview"];

export function generateApiKey(environment: "live" | "test" = "live") {
  const secret = crypto.randomBytes(24).toString("base64url");
  const token = `nx_${environment}_${secret}`;
  const prefix = token.slice(0, 18);
  return { token, prefix, hash: hashApiKey(token) };
}

export function hashApiKey(token: string): string {
  return crypto.createHash("sha256").update(token).digest("hex");
}

export function extractApiKey(
  req: Request,
  options: { allowQuery?: boolean } = {}
): string | null {
  const header = req.headers["x-api-key"];
  if (typeof header === "string" && header.trim()) return header.trim();

  const authorization = req.headers.authorization;
  if (typeof authorization === "string" && authorization.startsWith("Bearer ")) {
    return authorization.slice(7).trim();
  }

  // `?key=` is also used by non-auth endpoints such as `/runtime-map`, where it
  // names a map instead of an API credential. Callers that own such a route must
  // disable the query fallback explicitly.
  if (options.allowQuery !== false) {
    const queryKey = req.query.key;
    if (typeof queryKey === "string" && queryKey.trim()) return queryKey.trim();
  }

  return null;
}

type AuthenticatedKey = {
  id: number;
  appId: number;
  name: string;
  scopes: ApiScope[];
  app: App;
};

/** Resolve a key to its app. Returns null when no key was supplied. */
export async function authenticateApiKey(req: Request): Promise<AuthenticatedKey | null> {
  const token = extractApiKey(req);
  if (!token) return null;

  const db = await getDb();
  if (!db) throw unauthorized("Database unavailable");

  const hash = hashApiKey(token);
  const rows = await db
    .select({ key: apiKeys, app: apps })
    .from(apiKeys)
    .innerJoin(apps, eq(apiKeys.appId, apps.id))
    .where(and(eq(apiKeys.hash, hash), isNull(apiKeys.revokedAt)))
    .limit(1);

  if (rows.length === 0) throw unauthorized();

  const { key, app } = rows[0];
  const scopes = (key.scopesJson ?? []) as ApiScope[];

  // Update lastUsedAt at most once a minute to keep reads cheap.
  const stale = !key.lastUsedAt || Date.now() - key.lastUsedAt.getTime() > 60_000;
  if (stale) {
    await db
      .update(apiKeys)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiKeys.id, key.id))
      .catch(() => undefined);
  }

  return { id: key.id, appId: key.appId, name: key.name, scopes, app };
}

export function requireScope(key: AuthenticatedKey, scope: ApiScope) {
  if (!key.scopes.includes(scope)) {
    throw forbidden(`This key does not grant the "${scope}" scope`);
  }
}

const WINDOW_MS = 60_000;
const buckets = new Map<string, { count: number; resetAt: number }>();

/** Fixed-window rate limit. Process-local; good enough for a single instance. */
export function checkRateLimit(identity: string, limit = 120) {
  const now = Date.now();
  const bucket = buckets.get(identity);

  if (!bucket || bucket.resetAt <= now) {
    buckets.set(identity, { count: 1, resetAt: now + WINDOW_MS });
    return;
  }

  bucket.count += 1;
  if (bucket.count > limit) {
    throw tooManyRequests(Math.ceil((bucket.resetAt - now) / 1000));
  }

  // Opportunistic cleanup so the map does not grow without bound.
  if (buckets.size > 5_000) {
    for (const [key, value] of buckets) {
      if (value.resetAt <= now) buckets.delete(key);
    }
  }
}
