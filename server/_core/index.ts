import "dotenv/config";
import express from "express";
import { createServer } from "http";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { createExpressMiddleware } from "@trpc/server/adapters/express";
import { registerOAuthRoutes } from "./oauth";
import { publicPlatformScript } from "./publicConfig";
import { registerStorageProxy } from "./storageProxy";
import { appRouter } from "../routers";
import { registerRestRoutes } from "../rest";
import {
  hydrateIpBlocklist,
  startIpBlocklistMaintenance,
} from "../lib/ip-blocklist";
import { startScheduler } from "../lib/schedules";
import { localizeApiMessage } from "../lib/pt-br";
import { createContext } from "./context";
import { assertProductionEnv, warnDevelopmentEnv } from "./env";
import { ipBlockMiddleware } from "./ip-block";
import { serveStatic, setupVite } from "./vite";

async function startServer() {
  assertProductionEnv();
  warnDevelopmentEnv();
  const app = express();
  app.disable("x-powered-by");
  const server = createServer(app);
  // Mantém conexões keep-alive vivas por mais tempo que o proxy e evita que
  // o Node feche sockets no meio de uma resposta sob carga.
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
  server.requestTimeout = 120_000;

  // Atrás de um único Nginx, confie em exatamente um hop. Nunca use `true`
  // com a API exposta diretamente: X-Forwarded-For passa a ser controlável
  // pelo cliente e o rate limit por IP deixa de ser confiável.
  const proxyHops = Number.parseInt(process.env.TRUST_PROXY ?? "0", 10);
  app.set("trust proxy", Number.isFinite(proxyHops) && proxyHops > 0 ? proxyHops : 0);
  // O Mercado Pago assina os bytes originais. Este middleware é deliberadamente
  // restrito ao endpoint financeiro e ocorre antes do parser JSON global.
  app.use(
    "/api/v1/payments/webhooks/mercadopago",
    express.raw({ type: "application/json", limit: "256kb" })
  );
  // Configure body parser with larger size limit for file uploads
  app.use(express.json({ limit: "50mb" }));
  app.use(express.urlencoded({ limit: "50mb", extended: true }));

  // Correlation trail for physical-device diagnostics. The client may send its
  // own id; otherwise we mint one and always return it in the response.
  app.use((req, res, next) => {
    const incoming = req.header("x-correlation-id");
    const correlationId =
      incoming && /^[A-Za-z0-9._:-]{8,128}$/.test(incoming)
        ? incoming
        : randomUUID();
    res.locals.correlationId = correlationId;
    res.setHeader("X-Correlation-Id", correlationId);
    const startedAt = process.hrtime.bigint();
    res.on("finish", () => {
      const traceEnabled = process.env.CYBER_HTTP_TRACE === "1";
      if (!traceEnabled && res.statusCode < 400) return;
      const durationMs = Number(process.hrtime.bigint() - startedAt) / 1_000_000;
      const appSlug =
        typeof req.params?.appSlug === "string" ? req.params.appSlug : undefined;
      const bodyAnchorId =
        req.body && typeof req.body === "object" && typeof req.body.anchorId === "string"
          ? req.body.anchorId
          : undefined;
      console.log(
        JSON.stringify({
          type: "http_request",
          correlationId,
          method: req.method,
          path: req.originalUrl,
          status: res.statusCode,
          durationMs: Number(durationMs.toFixed(1)),
          appSlug,
          anchorId: bodyAnchorId,
          errorCode: res.locals.errorCode,
          errorMessage: res.locals.errorMessage,
          remoteAddress: req.ip,
          userAgent: req.header("user-agent"),
        })
      );
    });
    next();
  });

  app.get("/api/health", (_req, res) => res.json({ status: "ok" }));
  app.get("/api/platform/config.js", (_req, res) => {
    res.set("Cache-Control", "no-store").type("application/javascript").send(publicPlatformScript());
  });
  app.use(
    "/branding",
    express.static(path.join(process.cwd(), "server/public/branding"), {
      maxAge: "1h",
    })
  );

  // Deny list runs after liveness/branding so a bad rule cannot hide /api/health.
  app.use(ipBlockMiddleware);

  registerOAuthRoutes(app);
  registerRestRoutes(app);
  registerStorageProxy(app);

  // tRPC API
  app.use(
    "/api/trpc",
    createExpressMiddleware({
      router: appRouter,
      createContext,
    })
  );

  // development mode uses Vite, production mode uses static files
  if (process.env.NODE_ENV === "development") {
    await setupVite(app, server);
  } else {
    serveStatic(app);
  }

  // Never leak stack traces to API clients; malformed JSON becomes a 400.
  app.use(
    (
      error: unknown,
      _req: express.Request,
      res: express.Response,
      next: express.NextFunction
    ) => {
      if (res.headersSent) {
        next(error);
        return;
      }
      const status = (error as { status?: number }).status;
      if (status === 400 && (error as { type?: string }).type === "entity.parse.failed") {
        res.status(400).json({
          error: {
            code: "invalid_json",
            message: localizeApiMessage("Request body is not valid JSON"),
          },
        });
        return;
      }
      console.error("[Server] Unhandled error:", error);
      res.status(500).json({
        error: {
          code: "internal_error",
          message: localizeApiMessage("Unexpected server error"),
        },
      });
    }
  );

  // Rebuild the in-memory deny list before accepting traffic. A database
  // failure here is non-fatal: the process still starts with an empty cache.
  const hydrated = await hydrateIpBlocklist();
  if (hydrated.loaded > 0) {
    console.log(`[IPBlocklist] ${hydrated.loaded} active block(s) restored`);
  }
  startIpBlocklistMaintenance();

  const port = Number(process.env.PORT || "3000");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid PORT");
  const bindHost = (process.env.BIND_HOST || "0.0.0.0").trim();
  if (!bindHost || bindHost.length > 255) throw new Error("Invalid BIND_HOST");
  server.on("error", error => {
    console.error("Server failed:", error.message);
    process.exit(1);
  });
  server.listen(port, bindHost, () =>
    console.log(`Server listening on ${bindHost}:${port}`),
  );
  startScheduler();

  // Desligamento gracioso: para de aceitar conexões, deixa as requisições em
  // andamento terminarem e força a saída apenas se o container não responder.
  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[shutdown] ${signal} recebido; encerrando com segurança`);
    const forceExit = setTimeout(() => process.exit(1), 15_000);
    forceExit.unref();
    server.close(error => {
      if (error) {
        console.error("[shutdown] falha ao fechar o servidor:", error.message);
        process.exit(1);
      }
      process.exit(0);
    });
    server.closeIdleConnections?.();
  };
  process.once("SIGTERM", () => shutdown("SIGTERM"));
  process.once("SIGINT", () => shutdown("SIGINT"));
}

startServer().catch(error => {
  console.error(error);
  process.exit(1);
});
