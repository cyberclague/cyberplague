import crypto from "node:crypto";
import { and, desc, eq, like, or, sql } from "drizzle-orm";
import {
  appShells,
  shellEvents,
  type App,
  type AppShell,
  type ShellEvent,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { ApiError, badRequest, conflict, notFound } from "./http-error";
import { compareAppVersions } from "./capabilities";
import { hotfixSubject } from "./hotfix";
import { blockedPackageReason } from "./package-policy";
import {
  canonicalJson,
  endpointSigningPublicKey,
  signProtectionPayload,
  verifyProtectionEnvelope,
  type SignedEnvelope,
} from "./protection";

export const APP_SHELL_SCHEMA = "cyberplague.app.shell.v1";
export const APP_SHELL_MAX_BYTES = 192 * 1024;
export const APP_SHELL_MAX_NODES = 600;
export const APP_SHELL_MAX_DEPTH = 12;
export const APP_SHELL_MAX_SCREENS = 24;
export const APP_SHELL_MAX_ACTIONS = 64;
export const APP_SHELL_MAX_NAVIGATION = 12;

export const SHELL_COMPONENT_TYPES = [
  "stack",
  "row",
  "grid",
  "card",
  "heading",
  "text",
  "button",
  "image",
  "spacer",
  "divider",
  "list",
  "stat",
  "badge",
  "progress",
  "banner",
  "input",
  "toggle",
  "tabs",
] as const;
export type ShellComponentType = (typeof SHELL_COMPONENT_TYPES)[number];

export const SHELL_ACTION_TYPES = [
  "navigate",
  "open_url",
  "api",
  "set_flag",
  "refresh",
  "logout",
  "copy",
] as const;
export type ShellActionType = (typeof SHELL_ACTION_TYPES)[number];

export const SHELL_EVENT_TYPES = [
  "screen_view",
  "action",
  "render_error",
  "module_state",
  "fallback",
  "heartbeat",
] as const;
export type ShellEventType = (typeof SHELL_EVENT_TYPES)[number];

export const SHELL_EVENT_STATUSES = ["ok", "error", "blocked", "fallback"] as const;
export type ShellEventStatus = (typeof SHELL_EVENT_STATUSES)[number];

const KEY_RE = /^[a-z0-9][a-z0-9._:-]{0,79}$/;
const ACTION_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const COLOR_RE = /^#(?:[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8})$/i;
const ANDROID_PACKAGE_RE = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$/;
const MAX_TEXT = 2_000;
const MAX_SHORT_TEXT = 240;

export type ShellAction =
  | { type: "navigate"; screen: string }
  | { type: "open_url"; url: string }
  | { type: "api"; path: string; method: "GET" | "POST"; body?: unknown }
  | { type: "set_flag"; key: string; value: string | number | boolean | null }
  | { type: "refresh" }
  | { type: "logout" }
  | { type: "copy"; text: string };

export type ShellNode = {
  id?: string;
  type: ShellComponentType;
  [key: string]: unknown;
};

export type ShellScreen = {
  id: string;
  title: string;
  icon: string | null;
  hidden: boolean;
  layout: ShellNode;
};

export type ShellNavigationItem = {
  id: string;
  label: string;
  screen: string;
  icon: string | null;
  badge: string | null;
};

export type ShellTheme = {
  mode: "dark" | "light" | "system";
  font: "sans" | "mono" | "rounded" | "display";
  radius: number;
  colors: Record<string, string>;
};

export type ShellTargeting = {
  platforms: string[];
  channels: string[];
  minAppVersion: string | null;
  maxAppVersion: string | null;
};

export type ShellModule = {
  id: string;
  name: string;
  enabled: boolean;
  version: string | null;
  minAppVersion: string | null;
  config: unknown;
};

export type ShellDataSource = {
  path: string;
  method: "GET";
  ttlSeconds: number;
  auth: "none" | "session" | "apiKey";
};

export type ShellPolicy = {
  allowOffline: boolean;
  refreshSeconds: number;
  telemetry: boolean;
  fallbackOnError: boolean;
};

export type AppShellDocument = {
  schema: typeof APP_SHELL_SCHEMA;
  app: string;
  revision: number;
  title: string;
  locale: string;
  issuedAt: string | null;
  expiresAt: string | null;
  targetPackage: string | null;
  targeting: ShellTargeting;
  theme: ShellTheme;
  navigation: ShellNavigationItem[];
  screens: ShellScreen[];
  modules: ShellModule[];
  flags: Record<string, string | number | boolean | null>;
  dataSources: Record<string, ShellDataSource>;
  actions: Record<string, ShellAction>;
  fallback: ShellNode;
  policy: ShellPolicy;
};

export type ShellBuildContext = {
  platform?: string | null;
  appVersion?: string | null;
  channel?: string | null;
  shellVersion?: string | null;
};

export type PublicShellEnvelope = {
  shell: AppShellDocument;
  signature: SignedEnvelope;
  etag: string;
  version: number;
  source: "published" | "default" | "target_miss" | "invalid" | "expired";
  publishedAt: string | null;
};

export type ShellVersionMeta = {
  id: number;
  version: number;
  status: "draft" | "published" | "archived";
  sha256: string;
  keyId: string | null;
  note: string | null;
  publishedAt: string | null;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
};

export type ShellEventInput = {
  eventType: ShellEventType;
  shellVersion: number;
  screenId: string | null;
  moduleId: string | null;
  actionId: string | null;
  status: ShellEventStatus;
  detail: string | null;
};

export type ShellEventListInput = {
  appId: number;
  limit?: number;
  offset?: number;
  eventType?: ShellEventType;
  status?: ShellEventStatus;
  q?: string;
};

type NodeContext = {
  appSlug: string;
  actionIds: Set<string>;
  screenIds: Set<string>;
  dataSourceIds: Set<string>;
  count: { value: number };
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function objectValue(value: unknown, label: string): Record<string, unknown> {
  if (!isPlainObject(value)) throw badRequest(`${label} must be an object`);
  return value;
}

function arrayValue(value: unknown, label: string, max: number): unknown[] {
  if (!Array.isArray(value)) throw badRequest(`${label} must be an array`);
  if (value.length > max) throw badRequest(`${label} exceeds ${max} items`);
  return value;
}

function cleanText(value: unknown, label: string, max = MAX_SHORT_TEXT): string {
  if (typeof value !== "string") throw badRequest(`${label} must be a string`);
  const clean = value
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .replace(/\s+/g, " ")
    .trim();
  if (!clean) throw badRequest(`${label} cannot be empty`);
  if (clean.length > max) throw badRequest(`${label} exceeds ${max} characters`);
  return clean;
}

function optionalText(
  value: unknown,
  label: string,
  max = MAX_SHORT_TEXT
): string | null {
  if (value === undefined || value === null || value === "") return null;
  return cleanText(value, label, max);
}

function optionalPackageName(value: unknown): string | null {
  if (value === undefined || value === null || value === "") return null;
  const name = optionalText(value, "shell.targetPackage", 255);
  if (!name || !ANDROID_PACKAGE_RE.test(name)) {
    throw badRequest("shell.targetPackage has an invalid Android package format");
  }
  const blocked = blockedPackageReason(name);
  if (blocked) {
    throw badRequest(`shell.targetPackage: ${blocked}`);
  }
  return name;
}

function normalizeKey(value: unknown, label: string, re = KEY_RE): string {
  const key = cleanText(value, label, 80).toLowerCase();
  if (!re.test(key)) throw badRequest(`${label} has an invalid format`);
  return key;
}

function optionalKey(value: unknown, label: string): string | null {
  if (value === undefined || value === null || value === "") return null;
  return normalizeKey(value, label);
}

function integerValue(
  value: unknown,
  label: string,
  min: number,
  max: number
): number {
  const number = typeof value === "string" && value.trim() ? Number(value) : value;
  if (
    typeof number !== "number" ||
    !Number.isInteger(number) ||
    number < min ||
    number > max
  ) {
    throw badRequest(`${label} must be an integer between ${min} and ${max}`);
  }
  return number;
}

function booleanValue(value: unknown, label: string, fallback: boolean): boolean {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== "boolean") throw badRequest(`${label} must be a boolean`);
  return value;
}

function numberValue(
  value: unknown,
  label: string,
  min: number,
  max: number
): number {
  const number = typeof value === "string" && value.trim() ? Number(value) : value;
  if (typeof number !== "number" || !Number.isFinite(number) || number < min || number > max) {
    throw badRequest(`${label} must be a number between ${min} and ${max}`);
  }
  return number;
}

function isoValue(value: unknown, label: string): string | null {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string") throw badRequest(`${label} must be an ISO date`);
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) throw badRequest(`${label} must be an ISO date`);
  return date.toISOString();
}

function cloneJson(value: unknown, label: string, depth = 0, budget = { count: 0 }): unknown {
  budget.count += 1;
  if (budget.count > 300) throw badRequest(`${label} is too large`);
  if (depth > 6) throw badRequest(`${label} exceeds the maximum nesting depth`);
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw badRequest(`${label} contains an invalid number`);
    return value;
  }
  if (typeof value === "string") {
    if (value.length > MAX_TEXT) throw badRequest(`${label} contains an oversized string`);
    return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "");
  }
  if (Array.isArray(value)) {
    if (value.length > 100) throw badRequest(`${label} contains too many items`);
    return value.map(item => cloneJson(item, label, depth + 1, budget));
  }
  if (!isPlainObject(value)) throw badRequest(`${label} contains an unsupported value`);
  const keys = Object.keys(value);
  if (keys.length > 100) throw badRequest(`${label} contains too many keys`);
  const result: Record<string, unknown> = {};
  for (const key of keys) {
    if (key === "__proto__" || key === "prototype" || key === "constructor") {
      throw badRequest(`${label} contains a forbidden key`);
    }
    if (key.length > 80) throw badRequest(`${label} contains an oversized key`);
    result[key] = cloneJson(value[key], label, depth + 1, budget);
  }
  return result;
}

function primitiveFlag(value: unknown, label: string): string | number | boolean | null {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    if (typeof value === "string" && value.length > MAX_SHORT_TEXT) {
      throw badRequest(`${label} exceeds ${MAX_SHORT_TEXT} characters`);
    }
    return value;
  }
  if (typeof value === "number" && Number.isFinite(value)) return value;
  throw badRequest(`${label} must be a string, number, boolean or null`);
}

function safeAppPath(value: unknown, label: string, appSlug: string): string {
  const path = cleanText(value, label, 320);
  const prefix = `/api/v1/apps/${appSlug}/`;
  if (!path.startsWith(prefix)) {
    throw badRequest(`${label} must be a relative path under ${prefix}`);
  }
  if (
    path.includes("..") ||
    path.includes("\\") ||
    path.includes("#") ||
    /[\s<>"']/.test(path)
  ) {
    throw badRequest(`${label} contains an unsafe path`);
  }
  return path;
}

function safeHttpsUrl(value: unknown, label: string): string {
  const raw = cleanText(value, label, 500);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw badRequest(`${label} must be a valid URL`);
  }
  if (url.protocol !== "https:") throw badRequest(`${label} must use https`);
  if (url.username || url.password) throw badRequest(`${label} cannot contain credentials`);
  return raw;
}

function safeImageSource(value: unknown, label: string): string {
  const raw = cleanText(value, label, 500);
  if (raw.startsWith("/")) {
    if (raw.startsWith("//") || raw.includes("..") || /[\s<>"']/.test(raw)) {
      throw badRequest(`${label} contains an unsafe path`);
    }
    return raw;
  }
  return safeHttpsUrl(raw, label);
}

function actionReference(value: unknown, label: string, ctx: NodeContext): string {
  const key = normalizeKey(value, label, ACTION_ID_RE);
  if (!ctx.actionIds.has(key)) throw badRequest(`${label} references an unknown action`);
  return key;
}

function optionalActionReference(
  value: unknown,
  label: string,
  ctx: NodeContext
): string | null {
  if (value === undefined || value === null || value === "") return null;
  return actionReference(value, label, ctx);
}

function normalizeAction(value: unknown, ctx: {
  appSlug: string;
  screenIds: Set<string>;
}): ShellAction {
  const input = objectValue(value, "action");
  const type = cleanText(input.type, "action.type", 24) as ShellActionType;
  if (!SHELL_ACTION_TYPES.includes(type)) throw badRequest(`action.type "${type}" is not allowed`);
  switch (type) {
    case "navigate": {
      const screen = normalizeKey(input.screen, "action.screen");
      if (!ctx.screenIds.has(screen)) throw badRequest("action.screen references an unknown screen");
      return { type, screen };
    }
    case "open_url":
      return { type, url: safeHttpsUrl(input.url, "action.url") };
    case "api": {
      const method = String(input.method ?? "GET").toUpperCase();
      if (method !== "GET" && method !== "POST") {
        throw badRequest("action.method must be GET or POST");
      }
      return {
        type,
        path: safeAppPath(input.path, "action.path", ctx.appSlug),
        method,
        ...(input.body === undefined
          ? {}
          : { body: cloneJson(input.body, "action.body") }),
      };
    }
    case "set_flag":
      return {
        type,
        key: normalizeKey(input.key, "action.key"),
        value: primitiveFlag(input.value, "action.value"),
      };
    case "refresh":
      return { type };
    case "logout":
      return { type };
    case "copy":
      return { type, text: cleanText(input.text, "action.text", 1_000) };
  }
}

function normalizeActions(
  value: unknown,
  ctx: { appSlug: string; screenIds: Set<string> }
): Record<string, ShellAction> {
  if (value === undefined || value === null) return {};
  const raw = objectValue(value, "actions");
  const keys = Object.keys(raw);
  if (keys.length > APP_SHELL_MAX_ACTIONS) {
    throw badRequest(`actions exceeds ${APP_SHELL_MAX_ACTIONS} items`);
  }
  const actions: Record<string, ShellAction> = {};
  for (const key of keys) {
    const id = normalizeKey(key, "action id", ACTION_ID_RE);
    if (actions[id]) throw badRequest(`duplicate action id "${id}"`);
    actions[id] = normalizeAction(raw[key], ctx);
  }
  return actions;
}

function normalizeTheme(value: unknown): ShellTheme {
  const raw = value === undefined || value === null ? {} : objectValue(value, "theme");
  const colorsRaw = raw.colors === undefined ? {} : objectValue(raw.colors, "theme.colors");
  const allowedColors = [
    "background",
    "surface",
    "surfaceAlt",
    "border",
    "text",
    "muted",
    "primary",
    "accent",
    "success",
    "warning",
    "danger",
    "info",
  ];
  const colors: Record<string, string> = {};
  for (const [key, color] of Object.entries(colorsRaw)) {
    if (!allowedColors.includes(key)) throw badRequest(`theme.colors.${key} is not allowed`);
    if (typeof color !== "string" || (!COLOR_RE.test(color) && color !== "transparent")) {
      throw badRequest(`theme.colors.${key} must be a hex color`);
    }
    colors[key] = color;
  }
  const mode = String(raw.mode ?? "dark");
  if (!["dark", "light", "system"].includes(mode)) throw badRequest("theme.mode is invalid");
  const font = String(raw.font ?? "sans");
  if (!["sans", "mono", "rounded", "display"].includes(font)) {
    throw badRequest("theme.font is invalid");
  }
  return {
    mode: mode as ShellTheme["mode"],
    font: font as ShellTheme["font"],
    radius: integerValue(raw.radius ?? 14, "theme.radius", 0, 40),
    colors,
  };
}

function normalizeTargeting(value: unknown): ShellTargeting {
  const raw = value === undefined || value === null ? {} : objectValue(value, "targeting");
  const platforms = raw.platforms === undefined
    ? []
    : arrayValue(raw.platforms, "targeting.platforms", 8).map(item =>
        cleanText(item, "targeting.platform", 24).toLowerCase()
      );
  const channels = raw.channels === undefined
    ? []
    : arrayValue(raw.channels, "targeting.channels", 8).map(item =>
        cleanText(item, "targeting.channel", 24).toLowerCase()
      );
  return {
    platforms: [...new Set(platforms)],
    channels: [...new Set(channels)],
    minAppVersion: optionalText(raw.minAppVersion, "targeting.minAppVersion", 40),
    maxAppVersion: optionalText(raw.maxAppVersion, "targeting.maxAppVersion", 40),
  };
}

function normalizeNavigation(
  value: unknown,
  screenIds: Set<string>
): ShellNavigationItem[] {
  const raw = arrayValue(value, "navigation", APP_SHELL_MAX_NAVIGATION);
  if (raw.length === 0) throw badRequest("navigation must contain at least one item");
  const seen = new Set<string>();
  return raw.map((item, index) => {
    const input = objectValue(item, `navigation[${index}]`);
    const id = normalizeKey(input.id, `navigation[${index}].id`);
    if (seen.has(id)) throw badRequest(`duplicate navigation id "${id}"`);
    seen.add(id);
    const screen = normalizeKey(input.screen, `navigation[${index}].screen`);
    if (!screenIds.has(screen)) throw badRequest(`navigation[${index}] references an unknown screen`);
    return {
      id,
      label: cleanText(input.label, `navigation[${index}].label`, 48),
      screen,
      icon: optionalText(input.icon, `navigation[${index}].icon`, 32),
      badge: optionalText(input.badge, `navigation[${index}].badge`, 16),
    };
  });
}

function normalizeModules(value: unknown): ShellModule[] {
  if (value === undefined || value === null) return [];
  const raw = arrayValue(value, "modules", 64);
  const seen = new Set<string>();
  return raw.map((item, index) => {
    const input = objectValue(item, `modules[${index}]`);
    const id = normalizeKey(input.id, `modules[${index}].id`);
    if (seen.has(id)) throw badRequest(`duplicate module id "${id}"`);
    seen.add(id);
    return {
      id,
      name: input.name === undefined ? id : cleanText(input.name, `modules[${index}].name`, 80),
      enabled: booleanValue(input.enabled, `modules[${index}].enabled`, true),
      version: optionalText(input.version, `modules[${index}].version`, 40),
      minAppVersion: optionalText(input.minAppVersion, `modules[${index}].minAppVersion`, 40),
      config: input.config === undefined ? null : cloneJson(input.config, `modules[${index}].config`),
    };
  });
}

function normalizeFlags(value: unknown): Record<string, string | number | boolean | null> {
  if (value === undefined || value === null) return {};
  const raw = objectValue(value, "flags");
  const keys = Object.keys(raw);
  if (keys.length > 128) throw badRequest("flags exceeds 128 items");
  const flags: Record<string, string | number | boolean | null> = {};
  for (const key of keys) {
    const id = normalizeKey(key, "flag id");
    flags[id] = primitiveFlag(raw[key], `flag "${id}"`);
  }
  return flags;
}

function normalizeDataSources(
  value: unknown,
  appSlug: string
): Record<string, ShellDataSource> {
  if (value === undefined || value === null) return {};
  const raw = objectValue(value, "dataSources");
  const keys = Object.keys(raw);
  if (keys.length > 32) throw badRequest("dataSources exceeds 32 items");
  const sources: Record<string, ShellDataSource> = {};
  for (const key of keys) {
    const id = normalizeKey(key, "dataSource id");
    const input = objectValue(raw[key], `dataSources.${id}`);
    if (String(input.method ?? "GET").toUpperCase() !== "GET") {
      throw badRequest(`dataSources.${id}.method must be GET`);
    }
    const auth = String(input.auth ?? "session");
    if (!["none", "session", "apiKey"].includes(auth)) {
      throw badRequest(`dataSources.${id}.auth is invalid`);
    }
    sources[id] = {
      path: safeAppPath(input.path, `dataSources.${id}.path`, appSlug),
      method: "GET",
      ttlSeconds: integerValue(input.ttlSeconds ?? 60, `dataSources.${id}.ttlSeconds`, 0, 86_400),
      auth: auth as ShellDataSource["auth"],
    };
  }
  return sources;
}

function normalizeNode(value: unknown, ctx: NodeContext, depth: number): ShellNode {
  ctx.count.value += 1;
  if (ctx.count.value > APP_SHELL_MAX_NODES) {
    throw badRequest(`shell exceeds ${APP_SHELL_MAX_NODES} layout nodes`);
  }
  if (depth > APP_SHELL_MAX_DEPTH) {
    throw badRequest(`shell layout exceeds ${APP_SHELL_MAX_DEPTH} levels`);
  }
  const input = objectValue(value, "layout node");
  const type = cleanText(input.type, "node.type", 24) as ShellComponentType;
  if (!SHELL_COMPONENT_TYPES.includes(type)) throw badRequest(`node.type "${type}" is not allowed`);
  const node: ShellNode = { type };
  if (input.id !== undefined) node.id = normalizeKey(input.id, "node.id");
  if (input.visible !== undefined) node.visible = booleanValue(input.visible, "node.visible", true);
  if (input.tone !== undefined) {
    const tone = cleanText(input.tone, "node.tone", 24);
    if (!["neutral", "primary", "success", "warning", "danger", "info"].includes(tone)) {
      throw badRequest("node.tone is invalid");
    }
    node.tone = tone;
  }
  if (input.align !== undefined) {
    const align = cleanText(input.align, "node.align", 12);
    if (!["start", "center", "end", "stretch"].includes(align)) throw badRequest("node.align is invalid");
    node.align = align;
  }

  const children = () => {
    if (input.children === undefined) return [];
    return arrayValue(input.children, "node.children", 64).map(child =>
      normalizeNode(child, ctx, depth + 1)
    );
  };
  const action = () => optionalActionReference(input.action, "node.action", ctx);

  switch (type) {
    case "stack":
    case "row":
    case "grid":
    case "card": {
      node.children = children();
      if (type === "row" || type === "grid" || type === "stack") {
        node.gap = integerValue(input.gap ?? 12, "node.gap", 0, 48);
      }
      if (type === "grid") node.columns = integerValue(input.columns ?? 2, "node.columns", 1, 4);
      if (type === "row") {
        const justify = String(input.justify ?? "start");
        if (!["start", "center", "end", "between"].includes(justify)) {
          throw badRequest("node.justify is invalid");
        }
        node.justify = justify;
      }
      if (type === "card") {
        node.title = optionalText(input.title, "node.title", 80);
        node.subtitle = optionalText(input.subtitle, "node.subtitle", 160);
        node.action = action();
      }
      break;
    }
    case "heading": {
      node.text = cleanText(input.text, "node.text", 120);
      node.level = integerValue(input.level ?? 2, "node.level", 1, 4);
      break;
    }
    case "text":
      node.text = cleanText(input.text, "node.text", MAX_TEXT);
      break;
    case "button": {
      node.label = cleanText(input.label, "node.label", 64);
      node.action = actionReference(input.action, "node.action", ctx);
      const variant = String(input.variant ?? "default");
      if (!["default", "outline", "ghost", "danger"].includes(variant)) {
        throw badRequest("node.variant is invalid");
      }
      node.variant = variant;
      node.disabled = booleanValue(input.disabled, "node.disabled", false);
      break;
    }
    case "image": {
      node.src = safeImageSource(input.src, "node.src");
      node.alt = optionalText(input.alt, "node.alt", 160);
      const aspect = String(input.aspect ?? "auto");
      if (!["auto", "square", "wide", "banner"].includes(aspect)) {
        throw badRequest("node.aspect is invalid");
      }
      node.aspect = aspect;
      break;
    }
    case "spacer":
      node.size = integerValue(input.size ?? 12, "node.size", 0, 96);
      break;
    case "divider":
      break;
    case "list": {
      const dataSource = input.dataSource === undefined || input.dataSource === null
        ? null
        : normalizeKey(input.dataSource, "node.dataSource");
      node.dataSource = dataSource;
      if (dataSource && !ctx.dataSourceIds.has(dataSource)) {
        throw badRequest("node.dataSource references an unknown data source");
      }
      node.items = input.items === undefined
        ? []
        : arrayValue(input.items, "node.items", 50).map((item, index) => {
            const row = objectValue(item, `node.items[${index}]`);
            return {
              id: normalizeKey(row.id ?? `item-${index + 1}`, `node.items[${index}].id`),
              title: cleanText(row.title, `node.items[${index}].title`, 80),
              subtitle: optionalText(row.subtitle, `node.items[${index}].subtitle`, 160),
              value: optionalText(row.value, `node.items[${index}].value`, 40),
              badge: optionalText(row.badge, `node.items[${index}].badge`, 16),
              tone: optionalText(row.tone, `node.items[${index}].tone`, 24),
              action: optionalActionReference(row.action, `node.items[${index}].action`, ctx),
            };
          });
      break;
    }
    case "stat": {
      node.label = cleanText(input.label, "node.label", 80);
      node.value = input.value === undefined ? "" : String(input.value).slice(0, 40);
      node.unit = optionalText(input.unit, "node.unit", 16);
      node.delta = optionalText(input.delta, "node.delta", 24);
      break;
    }
    case "badge":
      node.text = cleanText(input.text, "node.text", 40);
      break;
    case "progress": {
      const max = numberValue(input.max ?? 100, "node.max", 1, 1_000_000);
      node.max = max;
      node.value = numberValue(input.value ?? 0, "node.value", 0, max);
      node.label = optionalText(input.label, "node.label", 80);
      break;
    }
    case "banner":
      node.title = optionalText(input.title, "node.title", 80);
      node.text = cleanText(input.text, "node.text", 300);
      node.action = action();
      break;
    case "input": {
      node.id = normalizeKey(input.id ?? "input", "node.id");
      node.label = optionalText(input.label, "node.label", 80);
      node.placeholder = optionalText(input.placeholder, "node.placeholder", 80);
      node.value = optionalText(input.value, "node.value", 200);
      const inputType = String(input.inputType ?? "text");
      if (!["text", "number", "email", "tel", "url", "search"].includes(inputType)) {
        throw badRequest("node.inputType is invalid");
      }
      node.inputType = inputType;
      node.maxLength = integerValue(input.maxLength ?? 200, "node.maxLength", 1, 2_000);
      node.action = action();
      break;
    }
    case "toggle": {
      node.id = normalizeKey(input.id ?? "toggle", "node.id");
      node.label = cleanText(input.label, "node.label", 80);
      node.value = booleanValue(input.value, "node.value", false);
      node.action = actionReference(input.action, "node.action", ctx);
      break;
    }
    case "tabs": {
      node.items = arrayValue(input.items, "node.items", 12).map((item, index) => {
        const tab = objectValue(item, `node.items[${index}]`);
        return {
          id: normalizeKey(tab.id ?? `tab-${index + 1}`, `node.items[${index}].id`),
          label: cleanText(tab.label, `node.items[${index}].label`, 48),
          badge: optionalText(tab.badge, `node.items[${index}].badge`, 16),
          action: optionalActionReference(tab.action, `node.items[${index}].action`, ctx),
        };
      });
      node.value = optionalKey(input.value, "node.value");
      break;
    }
  }
  return node;
}

export function shellSha256(document: unknown): string {
  return crypto.createHash("sha256").update(canonicalJson(document), "utf8").digest("hex");
}

export function normalizeShellDocument(
  value: unknown,
  options: {
    appSlug: string;
    appName?: string;
    revision?: number;
    now?: Date;
  }
): AppShellDocument {
  const appSlug = normalizeKey(options.appSlug, "app");
  const input = objectValue(value, "shell document");
  let serialized: string;
  try {
    serialized = JSON.stringify(input);
  } catch {
    throw badRequest("shell document must be valid JSON");
  }
  if (Buffer.byteLength(serialized, "utf8") > APP_SHELL_MAX_BYTES) {
    throw badRequest(`shell document exceeds ${APP_SHELL_MAX_BYTES} bytes`);
  }
  const schema = input.schema === undefined ? APP_SHELL_SCHEMA : String(input.schema);
  if (schema !== APP_SHELL_SCHEMA) {
    throw badRequest(`shell.schema must be ${APP_SHELL_SCHEMA}`);
  }
  if (input.app !== undefined && String(input.app).toLowerCase() !== appSlug) {
    throw badRequest("shell.app does not match this application");
  }
  const revision = options.revision ?? integerValue(input.revision ?? 0, "shell.revision", 0, 1_000_000_000);
  const now = options.now ?? new Date();
  const issuedAt = input.issuedAt === null
    ? null
    : isoValue(input.issuedAt ?? now.toISOString(), "shell.issuedAt");
  const expiresAt = isoValue(input.expiresAt, "shell.expiresAt");
  if (issuedAt && expiresAt && new Date(expiresAt).getTime() <= new Date(issuedAt).getTime()) {
    throw badRequest("shell.expiresAt must be after shell.issuedAt");
  }

  const rawScreens = arrayValue(input.screens, "screens", APP_SHELL_MAX_SCREENS);
  if (rawScreens.length === 0) throw badRequest("screens must contain at least one screen");
  const screenIds = new Set<string>();
  for (const [index, item] of rawScreens.entries()) {
    const screen = objectValue(item, `screens[${index}]`);
    const id = normalizeKey(screen.id, `screens[${index}].id`);
    if (screenIds.has(id)) throw badRequest(`duplicate screen id "${id}"`);
    screenIds.add(id);
  }
  const navigation = normalizeNavigation(input.navigation, screenIds);
  const actions = normalizeActions(input.actions, { appSlug, screenIds });
  const actionIds = new Set(Object.keys(actions));
  const dataSources = normalizeDataSources(input.dataSources, appSlug);
  const dataSourceIds = new Set(Object.keys(dataSources));
  const nodeContext: NodeContext = {
    appSlug,
    actionIds,
    screenIds,
    dataSourceIds,
    count: { value: 0 },
  };
  const screens: ShellScreen[] = rawScreens.map((item, index) => {
    const screen = objectValue(item, `screens[${index}]`);
    return {
      id: normalizeKey(screen.id, `screens[${index}].id`),
      title: cleanText(screen.title, `screens[${index}].title`, 80),
      icon: optionalText(screen.icon, `screens[${index}].icon`, 32),
      hidden: booleanValue(screen.hidden, `screens[${index}].hidden`, false),
      layout: normalizeNode(screen.layout, nodeContext, 1),
    };
  });

  const fallbackRaw = input.fallback ?? {
    type: "banner",
    tone: "warning",
    title: "Modo de segurança",
    text: "A interface remota não pôde ser carregada. Usando o modo local seguro.",
  };
  const fallback = normalizeNode(fallbackRaw, nodeContext, 1);

  const title = cleanText(
    input.title ?? options.appName ?? appSlug,
    "shell.title",
    80
  );
  const locale = optionalText(input.locale, "shell.locale", 20) ?? "pt-BR";
  const policyRaw = input.policy === undefined || input.policy === null
    ? {}
    : objectValue(input.policy, "policy");

  const document: AppShellDocument = {
    schema: APP_SHELL_SCHEMA,
    app: appSlug,
    revision,
    title,
    locale,
    issuedAt,
    expiresAt,
    targetPackage: optionalPackageName(input.targetPackage),
    targeting: normalizeTargeting(input.targeting),
    theme: normalizeTheme(input.theme),
    navigation,
    screens,
    modules: normalizeModules(input.modules),
    flags: normalizeFlags(input.flags),
    dataSources,
    actions,
    fallback,
    policy: {
      allowOffline: booleanValue(policyRaw.allowOffline, "policy.allowOffline", true),
      refreshSeconds: integerValue(policyRaw.refreshSeconds ?? 300, "policy.refreshSeconds", 30, 86_400),
      telemetry: booleanValue(policyRaw.telemetry, "policy.telemetry", true),
      fallbackOnError: booleanValue(policyRaw.fallbackOnError, "policy.fallbackOnError", true),
    },
  };
  const bytes = Buffer.byteLength(canonicalJson(document), "utf8");
  if (bytes > APP_SHELL_MAX_BYTES) {
    throw badRequest(`normalized shell exceeds ${APP_SHELL_MAX_BYTES} bytes`);
  }
  return document;
}

export function defaultShellDocument(
  app: Pick<App, "slug" | "name"> & Partial<Pick<App, "systemStatus" | "statusMessage">>
): AppShellDocument {
  const systemStatus = app.systemStatus ?? "operational";
  const statusText =
    systemStatus === "operational"
      ? "Todos os sistemas operacionais."
      : app.statusMessage ?? "O serviço está em manutenção.";
  return normalizeShellDocument(
    {
      schema: APP_SHELL_SCHEMA,
      app: app.slug,
      revision: 0,
      title: app.name,
      locale: "pt-BR",
      issuedAt: null,
      expiresAt: null,
      targetPackage: null,
      targeting: {},
      theme: {
        mode: "dark",
        font: "sans",
        radius: 16,
        colors: {
          background: "#080A0C",
          surface: "#101316",
          border: "#252B31",
          text: "#F2F0EA",
          muted: "#8B9199",
          primary: "#B6F36B",
          danger: "#FF6B57",
        },
      },
      navigation: [
        { id: "home", label: "Início", screen: "home", icon: "home" },
        { id: "status", label: "Status", screen: "status", icon: "activity" },
      ],
      screens: [
        {
          id: "home",
          title: app.name,
          icon: "home",
          layout: {
            type: "stack",
            gap: 16,
            children: [
              {
                type: "banner",
                tone: systemStatus === "operational" ? "success" : "warning",
                title: systemStatus === "operational" ? "Sistema seguro" : "Atenção",
                text: statusText,
              },
              {
                type: "stat",
                label: "Status do sistema",
                value: systemStatus,
              },
              {
                type: "button",
                label: "Ver detalhes",
                action: "open-status",
                variant: "outline",
              },
            ],
          },
        },
        {
          id: "status",
          title: "Status do sistema",
          icon: "activity",
          layout: {
            type: "stack",
            gap: 12,
            children: [
              { type: "heading", text: "Status do sistema", level: 1 },
              { type: "text", text: statusText },
              {
                type: "button",
                label: "Atualizar",
                action: "refresh",
                variant: "outline",
              },
            ],
          },
        },
      ],
      modules: [],
      flags: {
        "app.status": systemStatus,
        "shell.offline": true,
      },
      dataSources: {},
      actions: {
        "open-status": { type: "navigate", screen: "status" },
        refresh: { type: "refresh" },
      },
      fallback: {
        type: "banner",
        tone: "warning",
        title: "Modo de segurança",
        text: "A interface remota não está disponível. O app continua no modo local seguro.",
      },
      policy: {
        allowOffline: true,
        refreshSeconds: 300,
        telemetry: true,
        fallbackOnError: true,
      },
    },
    { appSlug: app.slug, appName: app.name, revision: 0 }
  );
}

export function matchesShellTargeting(
  targeting: ShellTargeting,
  context: ShellBuildContext
): boolean {
  const platform = context.platform?.trim().toLowerCase();
  if (targeting.platforms.length > 0) {
    if (!platform || !targeting.platforms.includes(platform)) return false;
  }
  const channel = context.channel?.trim().toLowerCase();
  if (targeting.channels.length > 0) {
    if (!channel || !targeting.channels.includes(channel)) return false;
  }
  const appVersion = context.appVersion?.trim();
  if (targeting.minAppVersion) {
    if (!appVersion || compareAppVersions(appVersion, targeting.minAppVersion) < 0) return false;
  }
  if (targeting.maxAppVersion) {
    if (!appVersion || compareAppVersions(appVersion, targeting.maxAppVersion) > 0) return false;
  }
  return true;
}

export function isShellExpired(
  document: Pick<AppShellDocument, "expiresAt">,
  now: Date = new Date()
): boolean {
  return Boolean(document.expiresAt && new Date(document.expiresAt).getTime() <= now.getTime());
}

export function buildShellEnvelope(
  document: AppShellDocument,
  env: NodeJS.ProcessEnv = process.env
): { shell: AppShellDocument; signature: SignedEnvelope; etag: string } {
  const signature = signProtectionPayload(document, env);
  if (!signature) {
    throw new ApiError(503, "signing_unavailable", "Endpoint signing key is not configured");
  }
  return { shell: document, signature, etag: shellSha256(document) };
}

export function verifyShellEnvelope(
  envelope: SignedEnvelope,
  publicKeyBase64: string,
  appSlug: string
): AppShellDocument | null {
  const payload = verifyProtectionEnvelope(envelope, publicKeyBase64);
  if (!payload || !isPlainObject(payload)) return null;
  if (payload.schema !== APP_SHELL_SCHEMA) return null;
  try {
    return normalizeShellDocument(payload, {
      appSlug,
      revision: Number(payload.revision ?? 0),
    });
  } catch {
    return null;
  }
}

export function shellKeyInfo() {
  const info = endpointSigningPublicKey();
  if (!info) return null;
  return {
    algorithm: "Ed25519" as const,
    schema: APP_SHELL_SCHEMA,
    keyId: info.keyId,
    publicKey: info.publicKey,
  };
}

export function shellRowMeta(row: AppShell): ShellVersionMeta {
  return {
    id: row.id,
    version: row.version,
    status: row.status,
    sha256: row.sha256,
    keyId: row.keyId,
    note: row.note,
    publishedAt: row.publishedAt ? row.publishedAt.toISOString() : null,
    createdBy: row.createdBy,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export async function listShellVersions(appId: number): Promise<ShellVersionMeta[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const rows = await db
    .select()
    .from(appShells)
    .where(eq(appShells.appId, appId))
    .orderBy(desc(appShells.version))
    .limit(100);
  return rows.map(shellRowMeta);
}

export async function getShellVersion(appId: number, version: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const [row] = await db
    .select()
    .from(appShells)
    .where(and(eq(appShells.appId, appId), eq(appShells.version, version)))
    .limit(1);
  if (!row) throw notFound("Shell version not found");
  return row;
}

export async function getPublishedShellRow(appId: number): Promise<AppShell | null> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const [row] = await db
    .select()
    .from(appShells)
    .where(and(eq(appShells.appId, appId), eq(appShells.status, "published")))
    .orderBy(desc(appShells.version))
    .limit(1);
  return row ?? null;
}

export async function saveShellDraft(input: {
  app: Pick<App, "id" | "slug" | "name">;
  document: unknown;
  actor?: string | null;
  note?: string | null;
}): Promise<AppShell> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const [latest] = await db
    .select()
    .from(appShells)
    .where(eq(appShells.appId, input.app.id))
    .orderBy(desc(appShells.version))
    .limit(1);
  const version = latest ? latest.version + 1 : 1;
  const draftVersion = latest?.status === "draft" ? latest.version : version;
  const document = normalizeShellDocument(input.document, {
    appSlug: input.app.slug,
    appName: input.app.name,
    revision: draftVersion,
  });
  const sha256 = shellSha256(document);
  const note = input.note ? cleanText(input.note, "note", 255) : null;
  if (latest?.status === "draft") {
    await db
      .update(appShells)
      .set({
        schemaJson: document as unknown as Record<string, unknown>,
        sha256,
        note,
        createdBy: input.actor ?? latest.createdBy,
      })
      .where(eq(appShells.id, latest.id));
    return (await getShellVersion(input.app.id, latest.version)) as AppShell;
  }
  await db.insert(appShells).values({
    appId: input.app.id,
    version: draftVersion,
    status: "draft",
    schemaJson: document as unknown as Record<string, unknown>,
    sha256,
    note,
    createdBy: input.actor ?? null,
  });
  return (await getShellVersion(input.app.id, draftVersion)) as AppShell;
}

export async function publishShellVersion(input: {
  app: Pick<App, "id" | "slug" | "name">;
  version: number;
  actor?: string | null;
  note?: string | null;
}): Promise<AppShell> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const row = await getShellVersion(input.app.id, input.version);
  if (row.status === "published") return row;
  if (row.status === "archived") {
    throw conflict("Archived shells must be restored with rollback");
  }
  const document = normalizeShellDocument(row.schemaJson, {
    appSlug: input.app.slug,
    appName: input.app.name,
    revision: row.version,
  });
  const envelope = buildShellEnvelope(document);
  await db.transaction(async tx => {
    await tx
      .update(appShells)
      .set({ status: "archived" })
      .where(and(eq(appShells.appId, input.app.id), eq(appShells.status, "published")));
    await tx
      .update(appShells)
      .set({
        status: "published",
        schemaJson: document as unknown as Record<string, unknown>,
        sha256: envelope.etag,
        signature: envelope.signature.signature,
        keyId: envelope.signature.keyId,
        note: input.note ? cleanText(input.note, "note", 255) : row.note,
        publishedAt: new Date(),
        createdBy: input.actor ?? row.createdBy,
      })
      .where(eq(appShells.id, row.id));
  });
  return (await getShellVersion(input.app.id, row.version)) as AppShell;
}

export async function rollbackShellVersion(input: {
  app: Pick<App, "id" | "slug" | "name">;
  version: number;
  actor?: string | null;
}): Promise<AppShell> {
  const source = await getShellVersion(input.app.id, input.version);
  const draft = await saveShellDraft({
    app: input.app,
    document: source.schemaJson,
    actor: input.actor ?? null,
    note: `Rollback para v${input.version}`,
  });
  return publishShellVersion({
    app: input.app,
    version: draft.version,
    actor: input.actor ?? null,
    note: `Rollback para v${input.version}`,
  });
}

export async function buildPublicShell(
  app: Pick<App, "id" | "slug" | "name"> &
    Partial<Pick<App, "systemStatus" | "statusMessage">>,
  context: ShellBuildContext = {}
): Promise<PublicShellEnvelope> {
  const row = await getPublishedShellRow(app.id);
  if (!row) {
    const envelope = buildShellEnvelope(defaultShellDocument(app));
    return { ...envelope, version: 0, source: "default", publishedAt: null };
  }
  try {
    const document = normalizeShellDocument(row.schemaJson, {
      appSlug: app.slug,
      appName: app.name,
      revision: row.version,
    });
    if (isShellExpired(document)) {
      const envelope = buildShellEnvelope(defaultShellDocument(app));
      return { ...envelope, version: 0, source: "expired", publishedAt: null };
    }
    if (!matchesShellTargeting(document.targeting, context)) {
      const envelope = buildShellEnvelope(defaultShellDocument(app));
      return { ...envelope, version: 0, source: "target_miss", publishedAt: null };
    }
    const envelope = buildShellEnvelope(document);
    return {
      ...envelope,
      version: row.version,
      source: "published",
      publishedAt: row.publishedAt ? row.publishedAt.toISOString() : null,
    };
  } catch (error) {
    if (error instanceof ApiError && error.status === 503) throw error;
    const envelope = buildShellEnvelope(defaultShellDocument(app));
    return { ...envelope, version: 0, source: "invalid", publishedAt: null };
  }
}

export async function buildShellPreview(input: {
  app: Pick<App, "id" | "slug" | "name"> &
    Partial<Pick<App, "systemStatus" | "statusMessage">>;
  document: unknown;
  revision?: number;
}): Promise<PublicShellEnvelope> {
  const document = normalizeShellDocument(input.document, {
    appSlug: input.app.slug,
    appName: input.app.name,
    revision: input.revision ?? 0,
  });
  const envelope = buildShellEnvelope(document);
  return { ...envelope, version: document.revision, source: "default", publishedAt: null };
}

export function normalizeShellEventInput(body: Record<string, unknown>): ShellEventInput {
  const eventType = String(body.eventType ?? body.type ?? "").trim() as ShellEventType;
  if (!SHELL_EVENT_TYPES.includes(eventType)) {
    throw badRequest("Shell event type is invalid");
  }
  const rawStatus = String(body.status ?? (eventType === "render_error" ? "error" : "ok"));
  if (!SHELL_EVENT_STATUSES.includes(rawStatus as ShellEventStatus)) {
    throw badRequest("Shell event status is invalid");
  }
  return {
    eventType,
    shellVersion: integerValue(body.shellVersion ?? body.version ?? 0, "shellVersion", 0, 1_000_000_000),
    screenId: optionalText(body.screenId ?? body.screen, "screenId", 80),
    moduleId: optionalText(body.moduleId ?? body.module, "moduleId", 80),
    actionId: optionalText(body.actionId ?? body.action, "actionId", 80),
    status: rawStatus as ShellEventStatus,
    detail: optionalText(body.detail ?? body.message, "detail", 255),
  };
}

export async function recordShellEvent(input: {
  appId: number;
  subject: string;
  event: ShellEventInput;
}): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.insert(shellEvents).values({
    appId: input.appId,
    subject: input.subject.slice(0, 64),
    shellVersion: input.event.shellVersion,
    eventType: input.event.eventType,
    screenId: input.event.screenId,
    moduleId: input.event.moduleId,
    actionId: input.event.actionId,
    status: input.event.status,
    detail: input.event.detail,
  });
}

export function shellEventSubject(hwid: unknown, sessionId?: string | null): string {
  const value =
    typeof hwid === "string" ? hwid.trim().slice(0, 200) : null;
  return hotfixSubject(value, sessionId);
}

export async function listShellEvents(input: ShellEventListInput) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const limit = Math.min(Math.max(input.limit ?? 50, 1), 200);
  const offset = Math.max(input.offset ?? 0, 0);
  const conditions = [eq(shellEvents.appId, input.appId)];
  if (input.eventType) conditions.push(eq(shellEvents.eventType, input.eventType));
  if (input.status) conditions.push(eq(shellEvents.status, input.status));
  const q = input.q?.trim();
  if (q) {
    const pattern = `%${q.replace(/[%_]/g, "")}%`;
    conditions.push(
      or(
        like(shellEvents.screenId, pattern),
        like(shellEvents.moduleId, pattern),
        like(shellEvents.actionId, pattern),
        like(shellEvents.detail, pattern)
      )!
    );
  }
  const rows = await db
    .select()
    .from(shellEvents)
    .where(and(...conditions))
    .orderBy(desc(shellEvents.createdAt))
    .limit(limit)
    .offset(offset);
  return rows.map(shellEventMeta);
}

export function shellEventMeta(row: ShellEvent) {
  return {
    id: row.id,
    subject: row.subject,
    shellVersion: row.shellVersion,
    eventType: row.eventType,
    screenId: row.screenId,
    moduleId: row.moduleId,
    actionId: row.actionId,
    status: row.status,
    detail: row.detail,
    createdAt: row.createdAt.toISOString(),
  };
}

export async function shellStats(appId: number) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const [totals] = await db
    .select({
      total: sql<number>`count(*)`,
      errors: sql<number>`sum(case when ${shellEvents.status} = 'error' then 1 else 0 end)`,
      blocked: sql<number>`sum(case when ${shellEvents.status} = 'blocked' then 1 else 0 end)`,
      fallbacks: sql<number>`sum(case when ${shellEvents.eventType} = 'fallback' then 1 else 0 end)`,
      subjects: sql<number>`count(distinct ${shellEvents.subject})`,
    })
    .from(shellEvents)
    .where(eq(shellEvents.appId, appId));
  const byType = await db
    .select({ eventType: shellEvents.eventType, count: sql<number>`count(*)` })
    .from(shellEvents)
    .where(eq(shellEvents.appId, appId))
    .groupBy(shellEvents.eventType);
  return {
    total: Number(totals?.total ?? 0),
    errors: Number(totals?.errors ?? 0),
    blocked: Number(totals?.blocked ?? 0),
    fallbacks: Number(totals?.fallbacks ?? 0),
    subjects: Number(totals?.subjects ?? 0),
    byType: Object.fromEntries(byType.map(item => [item.eventType, Number(item.count)])),
  };
}

export async function clearShellEvents(appId: number): Promise<void> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  await db.delete(shellEvents).where(eq(shellEvents.appId, appId));
}
