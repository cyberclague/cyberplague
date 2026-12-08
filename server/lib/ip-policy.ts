import { isIP } from "node:net";

/**
 * Pure IP policy used by the response playbooks and by the Express middleware.
 *
 * The deny list is intentionally unable to block loopback, private, link-local,
 * CGNAT, multicast or documentation ranges. An operator can still block a
 * public address explicitly, but a malformed or local address can never take
 * the control plane offline.
 */

export const IP_BLOCK_DEFAULT_TTL_SEC = 900;
export const IP_BLOCK_MIN_TTL_SEC = 30;
export const IP_BLOCK_MAX_TTL_SEC = 86_400;

type Ipv4Range = { base: string; bits: number; label: string };

const IPV4_ALLOWLIST: Ipv4Range[] = [
  { base: "0.0.0.0", bits: 8, label: "this-network" },
  { base: "10.0.0.0", bits: 8, label: "private" },
  { base: "100.64.0.0", bits: 10, label: "cgnat" },
  { base: "127.0.0.0", bits: 8, label: "loopback" },
  { base: "169.254.0.0", bits: 16, label: "link-local" },
  { base: "172.16.0.0", bits: 12, label: "private" },
  { base: "192.0.0.0", bits: 24, label: "protocol-assignment" },
  { base: "192.0.2.0", bits: 24, label: "documentation" },
  { base: "192.168.0.0", bits: 16, label: "private" },
  { base: "198.18.0.0", bits: 15, label: "benchmark" },
  { base: "198.51.100.0", bits: 24, label: "documentation" },
  { base: "203.0.113.0", bits: 24, label: "documentation" },
  { base: "224.0.0.0", bits: 4, label: "multicast" },
  { base: "240.0.0.0", bits: 4, label: "reserved" },
];

/**
 * Normalizes an address reported by Express or by an operator. IPv4-mapped
 * IPv6 (`::ffff:203.0.113.7`) becomes plain IPv4 so the allowlist cannot be
 * bypassed by changing the textual representation.
 */
export function normalizeIp(raw: string | null | undefined): string | null {
  if (typeof raw !== "string") return null;
  let value = raw.trim();
  if (!value) return null;

  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    if (end > 0) value = value.slice(1, end);
  }

  const zone = value.indexOf("%");
  if (zone >= 0) value = value.slice(0, zone);
  value = value.toLowerCase();

  if (value.startsWith("::ffff:")) {
    const tail = value.slice("::ffff:".length);
    if (isIP(tail) === 4) return tail;
    const hexPair = tail.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexPair) {
      const high = Number.parseInt(hexPair[1], 16);
      const low = Number.parseInt(hexPair[2], 16);
      return [high >> 8, high & 0xff, low >> 8, low & 0xff].join(".");
    }
  }

  const version = isIP(value);
  if (version === 0) return null;
  if (version === 6) {
    // Collapse equivalent textual forms (2001:0db8::1 vs 2001:db8::1) so a
    // deny-list entry cannot be bypassed by changing the IPv6 spelling.
    try {
      const host = new URL(`http://[${value}]/`).hostname;
      return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
    } catch {
      return value;
    }
  }
  return value;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(part => Number(part));
  if (octets.some(octet => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return null;
  }
  return (
    (((octets[0] * 256 + octets[1]) * 256 + octets[2]) * 256 + octets[3]) >>> 0
  );
}

function ipv4InRange(ip: string, base: string, bits: number): boolean {
  const value = ipv4ToInt(ip);
  const network = ipv4ToInt(base);
  if (value === null || network === null) return false;
  const mask = bits === 0 ? 0 : (0xffff_ffff << (32 - bits)) >>> 0;
  return (value & mask) === (network & mask);
}

function isIpv4Allowlisted(ip: string): boolean {
  return IPV4_ALLOWLIST.some(range => ipv4InRange(ip, range.base, range.bits));
}

function isIpv6Allowlisted(ip: string): boolean {
  // Unspecified, loopback and all IPv4-compatible forms. IPv4-mapped forms
  // were already converted to IPv4 by normalizeIp.
  if (ip === "::" || ip === "::1" || ip.startsWith("::")) return true;

  const first = Number.parseInt(ip.split(":")[0], 16);
  if (!Number.isFinite(first)) return true;

  if ((first & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((first & 0xfe00) === 0xfc00) return true; // unique-local fc00::/7
  if ((first & 0xff00) === 0xff00) return true; // multicast ff00::/8
  if (first === 0x2001 && ip.startsWith("2001:db8:")) return true; // documentation
  return false;
}

/** True when the address must never enter the deny list. Invalid input is safe. */
export function isAllowlistedIp(raw: string | null | undefined): boolean {
  const ip = normalizeIp(raw);
  if (!ip) return true;
  const version = isIP(ip);
  if (version === 4) return isIpv4Allowlisted(ip);
  if (version === 6) return isIpv6Allowlisted(ip);
  return true;
}

/**
 * Returns the normalized address when it is eligible for blocking, otherwise
 * null. Callers should surface `ip_not_blockable` instead of silently writing
 * an ineffective rule.
 */
export function blockableIp(raw: string | null | undefined): string | null {
  const ip = normalizeIp(raw);
  if (!ip || isAllowlistedIp(ip)) return null;
  return ip;
}

/** Clamps an operator-supplied TTL. Invalid values fall back to 15 minutes. */
export function clampIpBlockTtlSec(value: unknown): number {
  const parsed =
    typeof value === "number" ? Math.trunc(value) : Number.parseInt(String(value ?? ""), 10);
  if (!Number.isFinite(parsed)) return IP_BLOCK_DEFAULT_TTL_SEC;
  return Math.min(IP_BLOCK_MAX_TTL_SEC, Math.max(IP_BLOCK_MIN_TTL_SEC, parsed));
}
