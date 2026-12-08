import crypto from "node:crypto";
import { ENV } from "../_core/env";
import { normalizeHwid } from "./security";

/**
 * Resilience policy layer.
 *
 * The Control Plane never touches the device's process memory or input queue.
 * It normalizes hardware information and issues a deterministic, short-lived
 * policy that the app's native runtime executes through its own bridge:
 *
 * - hardware: opaque HWID/profile identifiers + capability class
 * - input: exponential interpolation parameters for precision input
 * - memory: periodic compaction plan for the app's own buffers
 * - delivery: per-request mutation metadata for asset downloads
 *
 * Everything here is pure or uses cryptographic randomness, so it can be tested
 * without a database. No raw HWID is ever returned.
 */

export type HardwareClass = "low" | "mid" | "high";
export type HardwareTier = 1 | 2 | 3;

export type HardwareInput = {
  hwid?: unknown;
  deviceModel?: unknown;
  manufacturer?: unknown;
  osName?: unknown;
  osVersion?: unknown;
  platform?: unknown;
  screen?: unknown;
  metadata?: Record<string, unknown> | null;
  inputRate?: number;
  frameTimeMs?: number;
  jitterMs?: number;
};

export type NormalizedHardware = {
  model: string;
  manufacturer: string | null;
  osName: string;
  osVersion: string;
  platform: string;
  screen: string | null;
};

export type HardwareCapabilities = {
  ramMb: number | null;
  cpuCores: number | null;
  refreshRate: number | null;
};

export type HardwareProfile = {
  /** Opaque, keyed identifier derived from the HWID. Never the raw value. */
  hardwareId: string | null;
  /** Stable identifier for the model/OS combination, shared by equal devices. */
  deviceProfileId: string;
  class: HardwareClass;
  tier: HardwareTier;
  source: "declared" | "default";
  normalized: NormalizedHardware;
  capabilities: HardwareCapabilities;
};

export type InputProfile = {
  algorithm: "exponential-interpolation";
  contract: "native-input-bridge-v1";
  smoothing: number;
  inputSmoothing: number;
  pollingMs: number;
  burstLimit: number;
  deadzonePx: number;
  maxDeltaPx: number;
  confidence: number;
  samples: number;
  source: "default" | "observed";
};

export type MemoryPlan = {
  strategy: "double-buffer-arena";
  contract: "native-memory-bridge-v1";
  executor: "native-runtime";
  intervalSec: number;
  maxBlockBytes: number;
  maxPauseMs: number;
  fragmentationTargetPct: number;
  cooldownMs: number;
  trimAfterCompact: boolean;
  steps: string[];
  generation: string;
  expiresAt: string;
};

export type DeliveryMetadata = {
  strategy: "per-request-nonce";
  id: string;
  nonce: string;
  cacheKey: string;
  expiresAt: string;
};

export type ResilienceProfile = {
  hardware: HardwareProfile;
  input: InputProfile;
  memory: MemoryPlan;
  delivery: {
    strategy: "per-request-nonce";
    cacheControl: string;
    header: "X-Cyber-Plague-Delivery-Id";
    note: string;
  };
  generatedAt: string;
  expiresAt: string;
};

const CLASS_TIER: Record<HardwareClass, HardwareTier> = { low: 1, mid: 2, high: 3 };

const INPUT_DEFAULTS: Record<
  HardwareClass,
  Pick<InputProfile, "smoothing" | "inputSmoothing" | "pollingMs" | "burstLimit" | "deadzonePx" | "maxDeltaPx">
> = {
  low: {
    smoothing: 0.55,
    inputSmoothing: 0.5,
    pollingMs: 33,
    burstLimit: 4,
    deadzonePx: 1.5,
    maxDeltaPx: 36,
  },
  mid: {
    smoothing: 0.38,
    inputSmoothing: 0.34,
    pollingMs: 24,
    burstLimit: 6,
    deadzonePx: 1,
    maxDeltaPx: 56,
  },
  high: {
    smoothing: 0.24,
    inputSmoothing: 0.22,
    pollingMs: 16,
    burstLimit: 8,
    deadzonePx: 0.5,
    maxDeltaPx: 80,
  },
};

const MEMORY_DEFAULTS: Record<
  HardwareClass,
  Pick<
    MemoryPlan,
    "intervalSec" | "maxBlockBytes" | "maxPauseMs" | "fragmentationTargetPct" | "cooldownMs"
  >
> = {
  low: {
    intervalSec: 180,
    maxBlockBytes: 256 * 1024,
    maxPauseMs: 6,
    fragmentationTargetPct: 22,
    cooldownMs: 1500,
  },
  mid: {
    intervalSec: 120,
    maxBlockBytes: 1024 * 1024,
    maxPauseMs: 4,
    fragmentationTargetPct: 18,
    cooldownMs: 1000,
  },
  high: {
    intervalSec: 90,
    maxBlockBytes: 4 * 1024 * 1024,
    maxPauseMs: 3,
    fragmentationTargetPct: 14,
    cooldownMs: 750,
  },
};

function cleanText(value: unknown, max: number): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().replace(/\s+/g, " ");
  return trimmed ? trimmed.slice(0, max) : null;
}

function integerInRange(value: unknown, min: number, max: number): number | null {
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed)) return null;
  return Math.round(Math.min(Math.max(parsed, min), max));
}

function numericInRange(value: unknown, min: number, max: number): number | null {
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed)) return null;
  return Math.min(Math.max(parsed, min), max);
}

function hmac(secret: string, value: string): string {
  return crypto.createHmac("sha256", secret).update(value).digest("hex");
}

function resilienceSecret(): string {
  // Production uses CYBER_PLAGUE_MASTER_KEY. The fallback is deterministic and public
  // on purpose: it keeps tests and local demos working without inventing a
  // secret, and it is never used to encrypt payloads.
  return ENV.masterKey || "cyberplague-resilience-local";
}

function normalizeModel(model: string | null, manufacturer: string | null): string {
  if (!model) return "unknown";
  if (!manufacturer) return model;
  const prefix = `${manufacturer} `;
  return model.toLowerCase().startsWith(prefix.toLowerCase())
    ? model.slice(prefix.length).trim() || model
    : model;
}

function majorVersion(value: string): string {
  const parts = value.split(".").slice(0, 2);
  return parts[1] === "0" ? parts[0] : parts.join(".");
}

export function resolveHardwareProfile(input: HardwareInput): HardwareProfile {
  const rawModel = cleanText(input.deviceModel, 120);
  const manufacturer = cleanText(input.manufacturer, 80);
  const model = normalizeModel(rawModel, manufacturer);
  const osName = cleanText(input.osName, 32) ?? "Android";
  const osVersion = cleanText(input.osVersion, 40) ?? "unknown";
  const platform = cleanText(input.platform, 32) ?? "android";
  const screen = cleanText(input.screen, 40);

  const metadata =
    input.metadata && typeof input.metadata === "object" && !Array.isArray(input.metadata)
      ? input.metadata
      : {};

  const ramMb = integerInRange(metadata.ramMb, 128, 65_536);
  const cpuCores = integerInRange(metadata.cpuCores, 1, 32);
  const refreshRate = integerInRange(metadata.refreshRate, 30, 240);

  let hardwareClass: HardwareClass = "mid";
  if (ramMb !== null) {
    hardwareClass = ramMb >= 8_192 ? "high" : ramMb < 4_096 ? "low" : "mid";
  } else if (cpuCores !== null) {
    hardwareClass = cpuCores >= 8 ? "high" : cpuCores <= 4 ? "low" : "mid";
  }

  const declared = ramMb !== null || cpuCores !== null;
  const hwid = normalizeHwid(input.hwid);
  const secret = resilienceSecret();

  const hardwareId = hwid
    ? hmac(secret, `hwid:${hwid}`).slice(0, 32)
    : null;
  const deviceProfileId = hmac(
    secret,
    `device:${(manufacturer ?? "").toLowerCase()}:${model.toLowerCase()}:${osName.toLowerCase()}:${majorVersion(
      osVersion
    )}:${platform.toLowerCase()}`
  ).slice(0, 16);

  return {
    hardwareId,
    deviceProfileId,
    class: hardwareClass,
    tier: CLASS_TIER[hardwareClass],
    source: declared ? "declared" : "default",
    normalized: {
      model,
      manufacturer,
      osName,
      osVersion,
      platform,
      screen,
    },
    capabilities: { ramMb, cpuCores, refreshRate },
  };
}

export function buildInputProfile(hardware: HardwareProfile, input: HardwareInput = {}): InputProfile {
  const base = INPUT_DEFAULTS[hardware.class];
  const frameTimeMs = numericInRange(input.frameTimeMs, 0, 1_000) ?? 0;
  const jitterMs = numericInRange(input.jitterMs, 0, 1_000) ?? 0;
  const inputRate = numericInRange(input.inputRate, 0, 240) ?? 0;
  const observed = frameTimeMs > 0 || jitterMs > 0 || inputRate > 0;

  if (!observed) {
    return {
      algorithm: "exponential-interpolation",
      contract: "native-input-bridge-v1",
      ...base,
      confidence: 0,
      samples: 0,
      source: "default",
    };
  }

  // Mirrors the Shield behavior profile math, then clamps it to the hardware
  // envelope so a noisy sample cannot turn smoothing into visible input lag.
  const smoothing = Math.min(
    0.82,
    Math.max(0.12, base.smoothing + jitterMs / 120 + frameTimeMs / 240)
  );
  const inputSmoothing = Math.min(0.8, Math.max(0.1, base.inputSmoothing + inputRate / 400));
  const pollingMs = Math.round(
    Math.min(50, Math.max(12, frameTimeMs > 0 ? frameTimeMs : base.pollingMs))
  );
  const burstLimit = Math.round(Math.min(10, Math.max(2, base.burstLimit - jitterMs / 12)));
  const samples = frameTimeMs > 0 || jitterMs > 0 || inputRate > 0 ? 1 : 0;

  return {
    algorithm: "exponential-interpolation",
    contract: "native-input-bridge-v1",
    smoothing: Number(smoothing.toFixed(3)),
    inputSmoothing: Number(inputSmoothing.toFixed(3)),
    pollingMs,
    burstLimit,
    deadzonePx: base.deadzonePx,
    maxDeltaPx: base.maxDeltaPx,
    confidence: 0.25,
    samples,
    source: "observed",
  };
}

export function buildMemoryPlan(hardware: HardwareProfile, now = Date.now()): MemoryPlan {
  const base = MEMORY_DEFAULTS[hardware.class];
  const bucketMs = 15 * 60 * 1000;
  const bucket = Math.floor(now / bucketMs);
  const expiresAt = new Date((bucket + 1) * bucketMs).toISOString();
  const generation = hmac(
    resilienceSecret(),
    `memory:${hardware.hardwareId ?? hardware.deviceProfileId}:${bucket}`
  ).slice(0, 12);

  return {
    strategy: "double-buffer-arena",
    contract: "native-memory-bridge-v1",
    executor: "native-runtime",
    ...base,
    trimAfterCompact: true,
    steps: [
      "pause-writes",
      "snapshot-crc",
      "compact-arena",
      "verify-crc",
      "resume-writes",
      "trim-if-idle",
    ],
    generation,
    expiresAt,
  };
}

export function buildResilienceProfile(
  input: HardwareInput,
  now = Date.now()
): ResilienceProfile {
  const hardware = resolveHardwareProfile(input);
  const inputProfile = buildInputProfile(hardware, input);
  const memory = buildMemoryPlan(hardware, now);
  const generatedAt = new Date(now).toISOString();

  return {
    hardware,
    input: inputProfile,
    memory,
    delivery: {
      strategy: "per-request-nonce",
      cacheControl: "private, no-store, max-age=0, must-revalidate",
      header: "X-Cyber-Plague-Delivery-Id",
      note: "Cada download recebe um id, nonce e cache key próprios; o cliente deve usar a cache key como namespace local.",
    },
    generatedAt,
    expiresAt: memory.expiresAt,
  };
}

/**
 * One exponential-interpolation step. The native bridge can use the same
 * contract to validate its own implementation; the API never injects input.
 */
export function smoothInputStep(
  previous: { x: number; y: number },
  target: { x: number; y: number },
  profile: Pick<InputProfile, "smoothing" | "deadzonePx" | "maxDeltaPx">
): { x: number; y: number; moved: boolean } {
  const smoothing = Math.min(0.95, Math.max(0, profile.smoothing));
  const alpha = 1 - smoothing;
  const dx = target.x - previous.x;
  const dy = target.y - previous.y;
  const distance = Math.hypot(dx, dy);

  if (distance <= profile.deadzonePx) {
    return { x: previous.x, y: previous.y, moved: false };
  }

  let nextX = previous.x + dx * alpha;
  let nextY = previous.y + dy * alpha;
  const stepX = nextX - previous.x;
  const stepY = nextY - previous.y;
  const step = Math.hypot(stepX, stepY);
  const maxDelta = Math.max(0.01, profile.maxDeltaPx);

  if (step > maxDelta) {
    const scale = maxDelta / step;
    nextX = previous.x + stepX * scale;
    nextY = previous.y + stepY * scale;
  }

  return {
    x: Number(nextX.toFixed(3)),
    y: Number(nextY.toFixed(3)),
    moved: Math.hypot(nextX - previous.x, nextY - previous.y) > 0.001,
  };
}

export function createDeliveryMetadata(input: {
  assetId: number;
  version: number;
  scope?: string;
  id?: string | null;
  ttlSec?: number;
  now?: number;
}): DeliveryMetadata {
  const now = input.now ?? Date.now();
  const ttlSec = Math.min(Math.max(input.ttlSec ?? 120, 30), 600);
  const provided = typeof input.id === "string" ? input.id.trim() : "";
  const id = /^[a-f0-9]{16,64}$/i.test(provided)
    ? provided.toLowerCase()
    : crypto.randomBytes(16).toString("hex");
  const scope = (input.scope ?? "asset").replace(/[^a-z0-9:_-]/gi, "").slice(0, 32) || "asset";

  return {
    strategy: "per-request-nonce",
    id,
    nonce: crypto.randomBytes(12).toString("base64url"),
    cacheKey: `cyberplague:${input.assetId}:${input.version}:${scope}:${id}`,
    expiresAt: new Date(now + ttlSec * 1000).toISOString(),
  };
}

export function deliveryHeaders(delivery: DeliveryMetadata): Record<string, string> {
  return {
    "X-Cyber-Plague-Delivery-Id": delivery.id,
    "X-Cyber-Plague-Delivery-Nonce": delivery.nonce,
    "X-Cyber-Plague-Cache-Key": delivery.cacheKey,
    "X-Cyber-Plague-Delivery-Expires": delivery.expiresAt,
    "X-Cyber-Plague-Delivery-Mutation": delivery.strategy,
    "Cache-Control": "private, no-store, max-age=0, must-revalidate",
    Pragma: "no-cache",
    Vary: "x-cyber-plague-session, x-cyber-plague-hwid",
  };
}
