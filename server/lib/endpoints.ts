import { and, asc, eq, isNull, or } from "drizzle-orm";
import { assetEndpoints, type AssetEndpoint } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

export function isPrivateHost(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[/, "").replace(/\]$/, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) return true;
  if (host === "::1" || host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80")) return true;

  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return false;
  const [a, b] = [Number(match[1]), Number(match[2])];
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 192 && b === 168) ||
    (a === 172 && b >= 16 && b <= 31)
  );
}

export function validateAssetEndpointUrl(value: string): string {
  const raw = value.trim();
  if (!raw || raw.length > 512) throw badRequest("A URL do endpoint deve ter até 512 caracteres");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw badRequest("URL inválida");
  }
  if (url.protocol !== "https:") throw badRequest("Use uma URL HTTPS");
  if (url.username || url.password) throw badRequest("A URL não pode conter credenciais");
  if (isPrivateHost(url.hostname)) throw badRequest("Endpoints privados ou locais não são permitidos");
  url.hash = "";
  url.search = "";
  return url.toString().replace(/\/+$/, "");
}

export async function listAssetEndpoints(appId: number, includeDisabled = false): Promise<AssetEndpoint[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(assetEndpoints)
    .where(
      and(
        or(isNull(assetEndpoints.appId), eq(assetEndpoints.appId, appId)),
        includeDisabled ? undefined : eq(assetEndpoints.enabled, true)
      )
    )
    .orderBy(asc(assetEndpoints.priority), asc(assetEndpoints.name));
  return rows;
}

export async function testAssetEndpoint(endpoint: AssetEndpoint) {
  const started = Date.now();
  try {
    const response = await fetch(endpoint.baseUrl, {
      method: "HEAD",
      redirect: "follow",
      signal: AbortSignal.timeout(6000),
      headers: { "User-Agent": "CyberPlague-Endpoint-Check/1.0" },
    });
    return {
      ok: response.ok,
      status: response.status,
      latencyMs: Date.now() - started,
      error: response.ok ? null : `HTTP ${response.status}`,
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - started,
      error: error instanceof Error ? error.message : "Falha de rede",
    };
  }
}
