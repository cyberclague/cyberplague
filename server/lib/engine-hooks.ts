import crypto from "node:crypto";
import { badRequest } from "./http-error";

/**
 * Engine hooks are symbolic dispatch names, never addresses or offsets.
 *
 * The app registers a small set of alternative implementations at build time
 * (for example `renderer.compat` or `physics.fixed-step`). The Control Plane
 * only chooses which registered implementation a hook should call. It cannot
 * create code, overwrite a function prologue, or write to another process.
 */
export const ENGINE_HOOKS_VERSION = 1;
export const ENGINE_HOOK_CHANNELS = [
  "engine-safe",
  "engine-balanced",
  "engine-high",
] as const;

export type EngineTier = "low" | "mid" | "high";
export type EngineHookChannel = (typeof ENGINE_HOOK_CHANNELS)[number];

type HookDefinition = {
  values: readonly string[];
  description: string;
};

export const ENGINE_HOOKS: Record<string, HookDefinition> = {
  "engine.renderer": {
    values: ["main", "compat", "gles2-safe"],
    description: "Caminho de renderização registrado pela engine.",
  },
  "engine.physics": {
    values: ["main", "legacy", "fixed-step"],
    description: "Backend de física; `fixed-step` reduz picos de alocação.",
  },
  "engine.textureStreaming": {
    values: ["main", "safe", "off"],
    description: "Política de streaming de texturas.",
  },
  "engine.audio": {
    values: ["main", "minimal", "off"],
    description: "Mixer de áudio; `minimal` reduz vozes simultâneas.",
  },
  "engine.particles": {
    values: ["main", "reduced", "off"],
    description: "Sistema de partículas.",
  },
  "engine.shadows": {
    values: ["main", "reduced", "off"],
    description: "Pipeline de sombras.",
  },
  "engine.animation": {
    values: ["main", "simple"],
    description: "Avaliação de animação; `simple` evita blend trees pesadas.",
  },
  "engine.input": {
    values: ["main", "filtered"],
    description: "Filtro de input; `filtered` suaviza picos de eventos.",
  },
  "engine.allocator": {
    values: ["main", "pooled", "arena"],
    description: "Estratégia de alocação; `arena` reduz fragmentação.",
  },
  "engine.threading": {
    values: ["main", "single", "worker"],
    description: "Modelo de execução; `single` reduz concorrência em low-end.",
  },
  "engine.network": {
    values: ["main", "conservative"],
    description: "Perfil de rede; `conservative` reduz buffers concorrentes.",
  },
  "engine.features": {
    values: ["all", "essential", "minimal"],
    description: "Conjunto de features não críticas habilitadas.",
  },
};

export type EngineHookValues = Record<string, string>;

export type EnginePreset = {
  tier: EngineTier;
  channel: EngineHookChannel;
  values: EngineHookValues;
  notes: string;
};

const PRESETS: Record<EngineTier, EnginePreset> = {
  low: {
    tier: "low",
    channel: "engine-safe",
    notes:
      "Preset conservador para aparelhos com pouca RAM: caminhos alternativos já compilados, sem partículas/sombras e com alocador arena.",
    values: {
      "engine.renderer": "compat",
      "engine.physics": "fixed-step",
      "engine.textureStreaming": "safe",
      "engine.audio": "minimal",
      "engine.particles": "off",
      "engine.shadows": "off",
      "engine.animation": "simple",
      "engine.input": "filtered",
      "engine.allocator": "arena",
      "engine.threading": "single",
      "engine.network": "conservative",
      "engine.features": "essential",
    },
  },
  mid: {
    tier: "mid",
    channel: "engine-balanced",
    notes:
      "Preset equilibrado: mantém o caminho principal e reduz apenas os sistemas com maior pressão de memória.",
    values: {
      "engine.renderer": "main",
      "engine.physics": "fixed-step",
      "engine.textureStreaming": "safe",
      "engine.audio": "main",
      "engine.particles": "reduced",
      "engine.shadows": "reduced",
      "engine.animation": "main",
      "engine.input": "filtered",
      "engine.allocator": "pooled",
      "engine.threading": "main",
      "engine.network": "main",
      "engine.features": "all",
    },
  },
  high: {
    tier: "high",
    channel: "engine-high",
    notes:
      "Preset de referência: mantém todos os caminhos principais e serve como controle de regressão.",
    values: {
      "engine.renderer": "main",
      "engine.physics": "main",
      "engine.textureStreaming": "main",
      "engine.audio": "main",
      "engine.particles": "main",
      "engine.shadows": "main",
      "engine.animation": "main",
      "engine.input": "main",
      "engine.allocator": "main",
      "engine.threading": "main",
      "engine.network": "main",
      "engine.features": "all",
    },
  },
};

export function enginePreset(tier: EngineTier): EnginePreset {
  return { ...PRESETS[tier], values: { ...PRESETS[tier].values } };
}

export function detectEngineTier(input: {
  ramMb?: number | null;
  tier?: string | null;
}): EngineTier {
  const explicit = input.tier?.trim().toLowerCase();
  if (explicit === "low" || explicit === "mid" || explicit === "high")
    return explicit;
  const ram = Number(input.ramMb);
  if (!Number.isFinite(ram) || ram <= 0) return "mid";
  if (ram <= 4096) return "low";
  if (ram <= 6144) return "mid";
  return "high";
}

export function engineChannelForTier(tier: EngineTier): EngineHookChannel {
  return tier === "low"
    ? "engine-safe"
    : tier === "mid"
      ? "engine-balanced"
      : "engine-high";
}

function assertPlainObject(
  input: unknown
): asserts input is Record<string, unknown> {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw badRequest("engine hooks must be a JSON object");
  }
}

/**
 * Strict validation for admin input. Rejects unknown hooks, values outside the
 * registered implementation list, addresses, offsets and free-form strings.
 */
export function normalizeEngineHooks(input: unknown): EngineHookValues {
  assertPlainObject(input);
  const entries = Object.entries(input);
  if (entries.length === 0) throw badRequest("engine hooks cannot be empty");
  if (entries.length > 24)
    throw badRequest("engine hooks accepts at most 24 keys");
  const normalized: EngineHookValues = {};
  for (const [key, rawValue] of entries) {
    const definition = ENGINE_HOOKS[key];
    if (!definition) throw badRequest(`unsupported engine hook: ${key}`);
    if (typeof rawValue !== "string")
      throw badRequest(`engine hook ${key} must be a string`);
    const value = rawValue.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{0,31}$/.test(value)) {
      throw badRequest(`engine hook ${key} has an invalid implementation name`);
    }
    if (!definition.values.includes(value)) {
      throw badRequest(
        `engine hook ${key} must be one of: ${definition.values.join(", ")}`
      );
    }
    normalized[key] = value;
  }
  return Object.fromEntries(
    Object.entries(normalized).sort(([a], [b]) => a.localeCompare(b))
  );
}

/**
 * Safe projection for delivery. Bundles may also contain ordinary hotfix
 * values; only registered engine hooks survive this filter. Invalid hook values
 * are dropped instead of breaking the whole delivery.
 */
export function pickEngineHooks(input: unknown): EngineHookValues {
  if (!input || typeof input !== "object" || Array.isArray(input)) return {};
  const picked: EngineHookValues = {};
  for (const [key, rawValue] of Object.entries(
    input as Record<string, unknown>
  )) {
    const definition = ENGINE_HOOKS[key];
    if (!definition || typeof rawValue !== "string") continue;
    const value = rawValue.trim().toLowerCase();
    if (definition.values.includes(value)) picked[key] = value;
  }
  return Object.fromEntries(
    Object.entries(picked).sort(([a], [b]) => a.localeCompare(b))
  );
}

export function engineHookKeys(values: EngineHookValues): string[] {
  return Object.keys(values);
}

export function engineHooksDigest(values: EngineHookValues): string {
  const canonical = Object.fromEntries(
    Object.entries(values).sort(([a], [b]) => a.localeCompare(b))
  );
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(canonical))
    .digest("hex");
}

export function engineHooksEtag(input: {
  bundleEtag: string;
  tier: EngineTier;
  channel: string;
}): string {
  return crypto
    .createHash("sha256")
    .update(`${input.bundleEtag}:${input.tier}:${input.channel}`)
    .digest("hex");
}

export function engineHooksPresetPayload(tier: EngineTier): {
  version: number;
  values: EngineHookValues;
} {
  const preset = enginePreset(tier);
  return { version: ENGINE_HOOKS_VERSION, values: preset.values };
}
