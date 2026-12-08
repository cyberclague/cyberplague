import { randomUUID } from "node:crypto";
import { and, asc, desc, eq, gt, lte, sql } from "drizzle-orm";
import { securityIpBlocks, securityOutbox } from "../../drizzle/schema";
import { getDb } from "../db";
import {
  blockableIp,
  clampIpBlockTtlSec,
  IP_BLOCK_DEFAULT_TTL_SEC,
  normalizeIp,
} from "./ip-policy";

/**
 * Distributed deny-list with a durable ledger.
 *
 * The local Map is a positive-only fast path: a hit is always safe, a miss is
 * not a permission. The TiDB/MySQL row is the authority. In strict mode a cache
 * miss performs an indexed point lookup, so a block created on replica A is
 * visible on replica Z without a restart and without a propagation window.
 *
 * Redis is intentionally absent from the authority path. If it is introduced
 * later, it is a derived accelerator fed by `securityOutbox`; losing it can
 * never lose an acknowledged block.
 */
const cache = new Map<string, number>();

/** Last outbox row applied to this process. Purely an optimization cursor. */
let outboxCursor = 0;

/**
 * A local positive hit is safe for admission, but it must not outlive an
 * operator's unblock for the full remote TTL. Capping the local entry bounds a
 * stale deny to a few seconds even if an outbox event is missed.
 */
const LOCAL_CACHE_MAX_MS = 5_000;

function localExpiry(expiresAtMs: number, nowMs = Date.now()): number {
  // Non-strict mode has no ledger recheck on a local miss, so the local entry
  // must carry the full TTL. Strict mode can safely cap it and revalidate.
  if (process.env.IP_BLOCK_STRICT === "0") return expiresAtMs;
  return Math.min(expiresAtMs, nowMs + LOCAL_CACHE_MAX_MS);
}

function withTimeout<T>(thenable: PromiseLike<T>, timeoutMs: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`ledger read timed out after ${timeoutMs}ms`)),
      timeoutMs
    );
    Promise.resolve(thenable).then(
      value => {
        clearTimeout(timer);
        resolve(value);
      },
      error => {
        clearTimeout(timer);
        reject(error);
      }
    );
  });
}

export type BlockIpResult = {
  ok: boolean;
  ip: string | null;
  code?: "invalid_ip" | "ip_not_blockable" | "persistence_failed";
  persisted: boolean;
  ttlSec: number;
  expiresAt: string | null;
  cacheAppliedMs: number;
  version?: number | null;
  warning?: string;
};

export type UnblockIpResult = {
  ok: boolean;
  ip: string | null;
  removed: boolean;
  persisted: boolean;
  code?: "invalid_ip" | "persistence_failed";
  warning?: string;
};

export type IpBlockDecision = {
  blocked: boolean;
  ip: string | null;
  source: "cache" | "database" | "unavailable" | "error";
  expiresAt?: string | null;
};

export type IpBlockFailMode = "closed" | "open";

/**
 * Strict mode is the safe default: a cache miss is confirmed against the
 * ledger. Set IP_BLOCK_STRICT=0 only for a deployment that explicitly accepts
 * a bounded propagation window in exchange for avoiding a point lookup.
 */
export function isIpBlockStrictEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.IP_BLOCK_STRICT !== "0";
}

/** When both the cache and the ledger are unavailable, sensitive routes close. */
export function ipBlockFailMode(env: NodeJS.ProcessEnv = process.env): IpBlockFailMode {
  return env.IP_BLOCK_FAIL_MODE === "open" ? "open" : "closed";
}

/** Synchronous positive-only admission check used by the HTTP fast path. */
export function isIpBlocked(raw: string | null | undefined, nowMs = Date.now()): boolean {
  // Re-check the allowlist on every read, not only on writes. A manual SQL row
  // must never be able to deny loopback or a private address.
  const ip = blockableIp(raw);
  if (!ip) return false;
  const expiresAt = cache.get(ip);
  if (expiresAt === undefined) return false;
  if (expiresAt <= nowMs) {
    cache.delete(ip);
    return false;
  }
  return true;
}

/**
 * Authoritative read for a cache miss. This is the function that removes the
 * propagation window: the ledger, not a pub/sub message, decides.
 */
export async function isIpBlockedAuthoritative(
  raw: string | null | undefined,
  nowMs = Date.now()
): Promise<IpBlockDecision> {
  const ip = blockableIp(raw);
  if (!ip) {
    // Invalid or allowlisted input is never a reason to fail closed.
    return { blocked: false, ip: null, source: "database" };
  }

  if (isIpBlocked(ip, nowMs)) {
    return { blocked: true, ip, source: "cache" };
  }

  const db = await getDb();
  if (!db) {
    return { blocked: false, ip, source: "unavailable" };
  }

  try {
    const timeoutMs = Number.parseInt(process.env.IP_BLOCK_DB_TIMEOUT_MS ?? "1500", 10);
    const rows = await withTimeout(
      db
        .select({ expiresAt: securityIpBlocks.expiresAt })
        .from(securityIpBlocks)
        .where(
          and(
            eq(securityIpBlocks.ip, ip),
            eq(securityIpBlocks.status, "active"),
            gt(securityIpBlocks.expiresAt, new Date(nowMs))
          )
        )
        .limit(1),
      Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : 1500
    );

    if (rows.length === 0) {
      return { blocked: false, ip, source: "database" };
    }

    const expiresAtMs = rows[0].expiresAt.getTime();
    if (expiresAtMs > nowMs) cache.set(ip, localExpiry(expiresAtMs, nowMs));
    return {
      blocked: expiresAtMs > nowMs,
      ip,
      source: "database",
      expiresAt: new Date(expiresAtMs).toISOString(),
    };
  } catch (error) {
    console.warn("[IPBlocklist] Authoritative read failed:", (error as Error).message);
    return { blocked: false, ip, source: "error" };
  }
}

/**
 * Writes the durable ledger row and its outbox event in one transaction, then
 * updates the local positive cache. The cache is written first for immediate
 * local containment; `persisted` tells the caller whether the decision is
 * durable across replicas.
 */
export async function blockIp(input: {
  ip: string;
  reason: string;
  ttlSec?: number;
  incidentId?: number | null;
  createdBy?: string | null;
}): Promise<BlockIpResult> {
  const ttlSec = clampIpBlockTtlSec(input.ttlSec ?? IP_BLOCK_DEFAULT_TTL_SEC);
  const ip = blockableIp(input.ip);
  if (!ip) {
    return {
      ok: false,
      ip: normalizeIp(input.ip),
      code: normalizeIp(input.ip) ? "ip_not_blockable" : "invalid_ip",
      persisted: false,
      ttlSec,
      expiresAt: null,
      cacheAppliedMs: 0,
    };
  }

  const expiresAt = new Date(Date.now() + ttlSec * 1000);
  const reason = input.reason.slice(0, 255);
  const createdBy = input.createdBy?.slice(0, 120) ?? null;

  // The cache write happens before any I/O. This is the millisecond path.
  const cacheStartedAt = performance.now();
  cache.set(ip, localExpiry(expiresAt.getTime()));
  const cacheAppliedMs = Number((performance.now() - cacheStartedAt).toFixed(3));

  const db = await getDb();
  if (!db) {
    return {
      ok: true,
      ip,
      code: "persistence_failed",
      persisted: false,
      ttlSec,
      expiresAt: expiresAt.toISOString(),
      cacheAppliedMs,
      warning: "Bloqueio ativo em memória; banco indisponível para persistência.",
    };
  }

  try {
    let version: number | null = null;

    await db.transaction(async tx => {
      await tx
        .insert(securityIpBlocks)
        .values({
          ip,
          reason,
          incidentId: input.incidentId ?? null,
          status: "active",
          createdBy,
          version: 1,
          expiresAt,
          removedAt: null,
        })
        .onDuplicateKeyUpdate({
          set: {
            reason,
            incidentId: input.incidentId ?? null,
            status: "active",
            createdBy,
            expiresAt,
            removedAt: null,
            version: sql`${securityIpBlocks.version} + 1`,
          },
        });

      const [current] = await tx
        .select({ version: securityIpBlocks.version })
        .from(securityIpBlocks)
        .where(eq(securityIpBlocks.ip, ip))
        .limit(1);
      version = current?.version ?? 1;

      await tx.insert(securityOutbox).values({
        eventKey: `block:${ip}:${randomUUID()}`,
        eventType: "block",
        ip,
        payloadJson: {
          ip,
          reason,
          incidentId: input.incidentId ?? null,
          createdBy,
          expiresAt: expiresAt.toISOString(),
          version,
        },
        status: "pending",
        availableAt: new Date(),
      });
    });

    return {
      ok: true,
      ip,
      persisted: true,
      ttlSec,
      expiresAt: expiresAt.toISOString(),
      cacheAppliedMs,
      version,
    };
  } catch (error) {
    console.warn("[IPBlocklist] Failed to persist block:", (error as Error).message);
    return {
      ok: true,
      ip,
      code: "persistence_failed",
      persisted: false,
      ttlSec,
      expiresAt: expiresAt.toISOString(),
      cacheAppliedMs,
      warning: "Bloqueio ativo em memória; falha ao persistir no banco.",
    };
  }
}

/**
 * Removes the durable authority first, then the local cache. If the ledger is
 * unavailable the local block is preserved; a stale unblock would be worse
 * than a temporary denial.
 */
export async function unblockIp(raw: string): Promise<UnblockIpResult> {
  const ip = normalizeIp(raw);
  if (!ip) {
    return { ok: false, ip: null, removed: false, persisted: false, code: "invalid_ip" };
  }

  const db = await getDb();
  if (!db) {
    const removed = cache.delete(ip);
    return {
      ok: true,
      ip,
      removed,
      persisted: false,
      code: "persistence_failed",
      warning: "Bloqueio removido apenas da memória; banco indisponível.",
    };
  }

  try {
    const removedAt = new Date();
    await db.transaction(async tx => {
      await tx
        .update(securityIpBlocks)
        .set({
          status: "removed",
          removedAt,
          version: sql`${securityIpBlocks.version} + 1`,
        })
        .where(
          and(eq(securityIpBlocks.ip, ip), eq(securityIpBlocks.status, "active"))
        );

      await tx.insert(securityOutbox).values({
        eventKey: `unblock:${ip}:${randomUUID()}`,
        eventType: "unblock",
        ip,
        payloadJson: { ip, removedAt: removedAt.toISOString() },
        status: "pending",
        availableAt: new Date(),
      });
    });

    const removed = cache.delete(ip);
    return { ok: true, ip, removed, persisted: true };
  } catch (error) {
    console.warn("[IPBlocklist] Failed to persist unblock:", (error as Error).message);
    return {
      ok: false,
      ip,
      removed: false,
      persisted: false,
      code: "persistence_failed",
      warning: "Falha ao persistir o desbloqueio; o bloqueio local foi preservado.",
    };
  }
}

/**
 * Links an already-applied block to the incident that justified it. The cache
 * write happened before this call; this is audit metadata only.
 */
export async function attachIpBlockIncident(
  raw: string,
  incidentId: number
): Promise<void> {
  const ip = blockableIp(raw);
  if (!ip) return;
  const db = await getDb();
  if (!db) return;
  try {
    await db
      .update(securityIpBlocks)
      .set({ incidentId })
      .where(and(eq(securityIpBlocks.ip, ip), eq(securityIpBlocks.status, "active")));
  } catch (error) {
    console.warn("[IPBlocklist] Failed to attach incident:", (error as Error).message);
  }
}

export async function listIpBlocks(limit = 100) {
  const db = await getDb();
  if (!db) return [];
  return db
    .select()
    .from(securityIpBlocks)
    .orderBy(desc(securityIpBlocks.createdAt))
    .limit(Math.min(Math.max(limit, 1), 500));
}

/**
 * Rebuilds the local positive cache from durable active blocks after boot and
 * sets the outbox cursor to the current head. A missed event is harmless: the
 * strict read path still consults the ledger.
 */
export async function hydrateIpBlocklist(): Promise<{
  loaded: number;
  outboxCursor: number;
}> {
  const db = await getDb();
  if (!db) return { loaded: 0, outboxCursor: 0 };

  const now = new Date();
  try {
    await db
      .update(securityIpBlocks)
      .set({ status: "expired" })
      .where(and(eq(securityIpBlocks.status, "active"), lte(securityIpBlocks.expiresAt, now)));

    const rows = await db
      .select({ ip: securityIpBlocks.ip, expiresAt: securityIpBlocks.expiresAt })
      .from(securityIpBlocks)
      .where(and(eq(securityIpBlocks.status, "active"), gt(securityIpBlocks.expiresAt, now)));

    let loaded = 0;
    for (const row of rows) {
      const ip = blockableIp(row.ip);
      if (!ip) continue;
      cache.set(ip, localExpiry(row.expiresAt.getTime()));
      loaded += 1;
    }

    try {
      const [head] = await db
        .select({ maxId: sql<number>`coalesce(max(${securityOutbox.id}), 0)` })
        .from(securityOutbox);
      outboxCursor = Number(head?.maxId ?? 0);
    } catch {
      // Rolling deploy against an older schema: the block table still works.
      outboxCursor = 0;
    }

    return { loaded, outboxCursor };
  } catch (error) {
    console.warn("[IPBlocklist] Hydration failed:", (error as Error).message);
    return { loaded: 0, outboxCursor };
  }
}

/**
 * Applies new outbox events to this process's local cache. This is a latency
 * optimization, never the authority: every event is re-read against the
 * current block row, so an out-of-order block/unblock cannot resurrect an IP.
 */
export async function pollIpBlockOutbox(
  limit = 200
): Promise<{ applied: number; cursor: number }> {
  const db = await getDb();
  if (!db) return { applied: 0, cursor: outboxCursor };

  try {
    const events = await db
      .select({
        id: securityOutbox.id,
        ip: securityOutbox.ip,
      })
      .from(securityOutbox)
      .where(gt(securityOutbox.id, outboxCursor))
      .orderBy(asc(securityOutbox.id))
      .limit(Math.min(Math.max(limit, 1), 1000));

    let applied = 0;
    for (const event of events) {
      const ip = blockableIp(event.ip);
      if (ip) {
        const [current] = await db
          .select({
            status: securityIpBlocks.status,
            expiresAt: securityIpBlocks.expiresAt,
          })
          .from(securityIpBlocks)
          .where(eq(securityIpBlocks.ip, ip))
          .limit(1);

        if (
          current &&
          current.status === "active" &&
          current.expiresAt.getTime() > Date.now()
        ) {
          cache.set(ip, localExpiry(current.expiresAt.getTime()));
        } else {
          cache.delete(ip);
        }
        applied += 1;
      }
      outboxCursor = Math.max(outboxCursor, event.id);
    }

    return { applied, cursor: outboxCursor };
  } catch (error) {
    console.warn("[IPBlocklist] Outbox poll failed:", (error as Error).message);
    return { applied: 0, cursor: outboxCursor };
  }
}

/** Periodic cleanup of the local cache and durable expired rows. */
export async function cleanupExpiredIpBlocks(): Promise<void> {
  const now = Date.now();
  for (const [ip, expiresAt] of cache) {
    if (expiresAt <= now) cache.delete(ip);
  }

  const db = await getDb();
  if (!db) return;
  try {
    await db
      .update(securityIpBlocks)
      .set({ status: "expired" })
      .where(
        and(
          eq(securityIpBlocks.status, "active"),
          lte(securityIpBlocks.expiresAt, new Date(now))
        )
      );
  } catch (error) {
    console.warn("[IPBlocklist] Cleanup failed:", (error as Error).message);
  }
}

/**
 * Keeps the append-only change feed bounded. A replica that has been down for
 * longer than the retention window still rebuilds correctly from the block
 * table during hydration; the outbox is only a cache warmer.
 */
export async function cleanupSecurityOutbox(
  maxAgeMs = 7 * 24 * 60 * 60 * 1000
): Promise<void> {
  const db = await getDb();
  if (!db) return;
  try {
    await db
      .delete(securityOutbox)
      .where(lte(securityOutbox.createdAt, new Date(Date.now() - maxAgeMs)));
  } catch (error) {
    console.warn("[IPBlocklist] Outbox cleanup failed:", (error as Error).message);
  }
}

/**
 * Starts a non-blocking janitor. The default 250 ms outbox poll is only a
 * cache warmer; correctness comes from the strict ledger read on a miss.
 */
export function startIpBlocklistMaintenance(
  intervalMs = Number.parseInt(process.env.IP_BLOCK_OUTBOX_POLL_MS ?? "250", 10)
): NodeJS.Timeout {
  const interval =
    Number.isFinite(intervalMs) && intervalMs >= 250 ? intervalMs : 250;
  let lastCleanupAt = 0;
  const timer = setInterval(() => {
    void pollIpBlockOutbox();
    if (Date.now() - lastCleanupAt >= 60_000) {
      lastCleanupAt = Date.now();
      void cleanupExpiredIpBlocks();
      void cleanupSecurityOutbox();
    }
  }, interval);
  timer.unref();
  return timer;
}
