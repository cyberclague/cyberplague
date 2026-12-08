import type { IncomingHttpHeaders } from "node:http";

function firstHeaderValue(value: string | string[] | undefined): string | null {
  const raw = Array.isArray(value) ? value[0] : value;
  if (!raw) return null;
  const first = raw.split(",")[0]?.trim();
  return first || null;
}

/**
 * Resolve the public origin used by discovery and generated links.
 *
 * A managed container sees its internal Cloud Run host in the Host header.
 * The public reverse proxy supplies the browser-facing host and protocol in
 * X-Forwarded-*; prefer those so the Jump Link never advertises an internal
 * address. PUBLIC_BASE_URL remains the explicit override for custom domains.
 */
export function resolvePublicOrigin(input: {
  configured?: string | null;
  headers: IncomingHttpHeaders;
  protocol: string;
  host?: string | null;
}): string {
  const configured = input.configured?.trim().replace(/\/+$/, "");
  if (configured) return configured;

  const forwardedHost = firstHeaderValue(input.headers["x-forwarded-host"]);
  const host = forwardedHost || input.host?.trim() || "localhost";
  const forwardedProto = firstHeaderValue(input.headers["x-forwarded-proto"]);
  const protocol =
    forwardedProto === "https" || forwardedProto === "http"
      ? forwardedProto
      : input.protocol || "http";

  return `${protocol}://${host}`;
}
