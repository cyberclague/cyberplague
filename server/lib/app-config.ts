import { and, eq } from "drizzle-orm";
import { configs, configVersions } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import type { Environment } from "./runtime";

/**
 * Configuração administrativa do botão de ação do app.
 *
 * O valor fica em `configs` com a chave `ui.button`, no ambiente escolhido.
 * A rota pública do app lê exatamente esse registro; a rota administrativa
 * grava e versiona. O APK usa os campos `button_text` e `button_action`.
 */
export const APP_BUTTON_CONFIG_KEY = "ui.button";
export const APP_BUTTON_ACTIONS = ["launch_game", "open_modules", "none"] as const;
export type AppButtonAction = (typeof APP_BUTTON_ACTIONS)[number];

export type AppButtonConfig = {
  button_text: string;
  button_action: AppButtonAction;
};

export type AppButtonConfigView = AppButtonConfig & {
  version: number;
  updated_at: string | null;
};

export const DEFAULT_APP_BUTTON_CONFIG: AppButtonConfig = {
  button_text: "Abrir painel",
  button_action: "launch_game",
};

const MAX_BUTTON_TEXT = 32;

function normalizeButtonText(value: unknown, fallback: string): string {
  if (value === undefined) return fallback;
  if (typeof value !== "string") {
    throw badRequest("button_text must be a string");
  }
  const text = value.replace(/\s+/g, " ").trim();
  if (!text) throw badRequest("button_text must not be empty");
  if (text.length > MAX_BUTTON_TEXT) {
    throw badRequest(`button_text must have at most ${MAX_BUTTON_TEXT} characters`);
  }
  if (/[\u0000-\u001f\u007f]/.test(text)) {
    throw badRequest("button_text contains control characters");
  }
  return text;
}

function normalizeButtonAction(value: unknown, fallback: AppButtonAction): AppButtonAction {
  if (value === undefined) return fallback;
  if (typeof value !== "string" || !APP_BUTTON_ACTIONS.includes(value as AppButtonAction)) {
    throw badRequest(
      `button_action must be one of: ${APP_BUTTON_ACTIONS.join(", ")}`
    );
  }
  return value as AppButtonAction;
}

/** Valida e normaliza um patch parcial, preservando os campos omitidos. */
export function normalizeAppButtonConfig(
  input: Record<string, unknown>,
  base: AppButtonConfig = DEFAULT_APP_BUTTON_CONFIG
): AppButtonConfig {
  return {
    button_text: normalizeButtonText(input.button_text, base.button_text),
    button_action: normalizeButtonAction(input.button_action, base.button_action),
  };
}

/** Lê a configuração efetiva; ausência ou valor inválido cai no default. */
export async function getAppButtonConfig(
  appId: number,
  environment: Environment = "production"
): Promise<AppButtonConfigView> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const rows = await db
    .select()
    .from(configs)
    .where(
      and(
        eq(configs.appId, appId),
        eq(configs.environment, environment),
        eq(configs.key, APP_BUTTON_CONFIG_KEY)
      )
    )
    .limit(1);

  const row = rows[0];
  if (!row || row.valueJson === null || row.valueJson === undefined) {
    return {
      ...DEFAULT_APP_BUTTON_CONFIG,
      version: 0,
      updated_at: null,
    };
  }

  try {
    const config = normalizeAppButtonConfig(
      row.valueJson as Record<string, unknown>,
      DEFAULT_APP_BUTTON_CONFIG
    );
    return {
      ...config,
      version: row.version,
      updated_at: row.updatedAt.toISOString(),
    };
  } catch {
    return {
      ...DEFAULT_APP_BUTTON_CONFIG,
      version: 0,
      updated_at: null,
    };
  }
}

/**
 * Grava a configuração e registra uma versão em `configVersions`.
 * O `SELECT ... FOR UPDATE` evita duas versões iguais em PATCH concorrente.
 */
export async function upsertAppButtonConfig(input: {
  appId: number;
  environment: Environment;
  config: AppButtonConfig;
  actor: string;
}): Promise<AppButtonConfigView> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const actor = input.actor.slice(0, 120);

  return db.transaction(async tx => {
    const rows = await tx
      .select()
      .from(configs)
      .where(
        and(
          eq(configs.appId, input.appId),
          eq(configs.environment, input.environment),
          eq(configs.key, APP_BUTTON_CONFIG_KEY)
        )
      )
      .for("update")
      .limit(1);

    if (rows.length === 0) {
      const inserted = await tx.insert(configs).values({
        appId: input.appId,
        environment: input.environment,
        key: APP_BUTTON_CONFIG_KEY,
        draftJson: input.config,
        valueJson: input.config,
        version: 1,
        updatedBy: actor,
      });
      const configId = Number(inserted[0].insertId);
      await tx.insert(configVersions).values({
        configId,
        version: 1,
        valueJson: input.config,
        note: "app-config: button",
        createdBy: actor,
      });
      return {
        ...input.config,
        version: 1,
        updated_at: new Date().toISOString(),
      };
    }

    const nextVersion = rows[0].version + 1;
    await tx.insert(configVersions).values({
      configId: rows[0].id,
      version: nextVersion,
      valueJson: input.config,
      note: "app-config: button",
      createdBy: actor,
    });
    await tx
      .update(configs)
      .set({
        draftJson: input.config,
        valueJson: input.config,
        version: nextVersion,
        updatedBy: actor,
      })
      .where(eq(configs.id, rows[0].id));

    return {
      ...input.config,
      version: nextVersion,
      updated_at: new Date().toISOString(),
    };
  });
}
