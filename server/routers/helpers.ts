import { TRPCError } from "@trpc/server";
import { eq } from "drizzle-orm";
import { apps, type App } from "../../drizzle/schema";
import type { TrpcContext } from "../_core/context";
import { getDb } from "../db";
import { ApiError } from "../lib/http-error";

export function actorName(ctx: TrpcContext): string {
  return ctx.user?.name?.trim() || ctx.user?.email || `user:${ctx.user?.id ?? "unknown"}`;
}

export async function getAppById(id: number): Promise<App> {
  const db = await getDb();
  if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

  const rows = await db.select().from(apps).where(eq(apps.id, id)).limit(1);
  if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "App not found" });
  return rows[0];
}

export async function getAppBySlug(slug: string): Promise<App> {
  const db = await getDb();
  if (!db) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });

  const rows = await db.select().from(apps).where(eq(apps.slug, slug)).limit(1);
  if (rows.length === 0) throw new TRPCError({ code: "NOT_FOUND", message: "App not found" });
  return rows[0];
}

export function requireDatabase<T>(value: T | null | undefined): T {
  if (!value) throw new TRPCError({ code: "INTERNAL_SERVER_ERROR", message: "Database unavailable" });
  return value;
}

/** Convert public REST errors into the matching tRPC code for the panel. */
export function toTrpcError(error: unknown): never {
  if (error instanceof ApiError) {
    const code =
      error.status === 400
        ? "BAD_REQUEST"
        : error.status === 401
          ? "UNAUTHORIZED"
          : error.status === 403
            ? "FORBIDDEN"
            : error.status === 404
              ? "NOT_FOUND"
              : error.status === 409
                ? "CONFLICT"
                : "INTERNAL_SERVER_ERROR";
    throw new TRPCError({ code, message: error.message, cause: error });
  }
  throw error;
}
