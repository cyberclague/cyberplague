import type { NextFunction, Request, Response } from "express";
import {
  ipBlockFailMode,
  isIpBlocked,
  isIpBlockedAuthoritative,
  isIpBlockStrictEnabled,
} from "../lib/ip-blocklist";
import { normalizeIp } from "../lib/ip-policy";

function denyBlocked(res: Response): void {
  res.locals.errorCode = "ip_blocked";
  res.locals.errorMessage = "Acesso bloqueado pela política de segurança.";
  res.status(403).json({
    error: {
      code: "ip_blocked",
      message: "Acesso bloqueado pela política de segurança.",
      correlationId: res.locals.correlationId ?? null,
    },
  });
}

function denyUnavailable(res: Response): void {
  res.locals.errorCode = "security_store_unavailable";
  res.locals.errorMessage = "Não foi possível validar a política de segurança.";
  res.status(503).json({
    error: {
      code: "security_store_unavailable",
      message: "Não foi possível validar a política de segurança.",
      correlationId: res.locals.correlationId ?? null,
    },
  });
}

/**
 * Deny-list gate.
 *
 * A local positive hit is decided synchronously. On a miss, strict mode asks
 * the durable ledger; this is what makes a block on replica A visible on
 * replica Z without a restart or a propagation window. If the ledger is
 * unavailable, sensitive routes fail closed by default.
 *
 * Mount it after health, branding and static assets so a bad rule cannot hide
 * the liveness probe.
 */
export async function ipBlockMiddleware(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  // The SPA shell and its assets are public; only API and storage traffic
  // carries authority. This keeps the dashboard loadable during a ledger
  // outage while every data-bearing route remains fail-closed.
  const isApiPath = req.path === "/api" || req.path.startsWith("/api/");
  const isStoragePath =
    req.path === "/manus-storage" || req.path.startsWith("/manus-storage/");
  if (!isApiPath && !isStoragePath) {
    next();
    return;
  }

  const ip = normalizeIp(req.ip ?? req.socket.remoteAddress ?? null);
  if (!ip) {
    next();
    return;
  }

  if (isIpBlocked(ip)) {
    denyBlocked(res);
    return;
  }

  if (!isIpBlockStrictEnabled()) {
    next();
    return;
  }

  try {
    const decision = await isIpBlockedAuthoritative(ip);
    if (decision.blocked) {
      denyBlocked(res);
      return;
    }

    if (
      (decision.source === "error" || decision.source === "unavailable") &&
      ipBlockFailMode() === "closed"
    ) {
      denyUnavailable(res);
      return;
    }

    next();
  } catch (error) {
    console.warn("[IPBlocklist] Middleware read failed:", (error as Error).message);
    if (ipBlockFailMode() === "closed") {
      denyUnavailable(res);
      return;
    }
    next();
  }
}
