import { randomUUID } from "node:crypto";
import { and, eq } from "drizzle-orm";
import {
  DEFAULT_STORE_DOCUMENT,
  STORE_CHECKOUT_MODES,
  STORE_CURRENCIES,
  STORE_PRODUCT_LIMIT,
  type PublicStore,
  type StoreCheckoutMode,
  type StoreCurrency,
  type StoreDocument,
  type StoreProduct,
} from "@shared/store";
import { configs, configVersions, type App } from "../../drizzle/schema";
import { getDb } from "../db";

export const STORE_CONFIG_KEY = "store";
export const STORE_ENVIRONMENT = "production" as const;

function text(value: unknown, maxLength: number, fallback = ""): string {
  if (typeof value !== "string") return fallback;
  return value.trim().slice(0, maxLength);
}

function nullableText(value: unknown, maxLength: number): string | null {
  const normalized = text(value, maxLength);
  return normalized.length > 0 ? normalized : null;
}

function integer(value: unknown, fallback: number, min: number, max: number): number {
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(parsed)));
}

function nullableInteger(value: unknown, min: number, max: number): number | null {
  if (value === null || value === undefined || value === "") return null;
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed)) return null;
  return Math.min(max, Math.max(min, Math.trunc(parsed)));
}

function safeCheckoutUrl(value: unknown): string | null {
  const raw = nullableText(value, 2048);
  if (!raw) return null;
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
    return url.toString();
  } catch {
    return null;
  }
}

function normalizeWhatsapp(value: unknown): string | null {
  const raw = nullableText(value, 40);
  if (!raw) return null;
  const digits = raw.replace(/\D/g, "");
  return digits.length >= 10 && digits.length <= 20 ? digits : null;
}

function normalizeProduct(value: unknown, index: number): StoreProduct | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const raw = value as Record<string, unknown>;
  const name = text(raw.name, 120);
  if (name.length < 2) return null;
  return {
    id: text(raw.id, 64) || randomUUID(),
    name,
    description: text(raw.description, 2000),
    priceCents: integer(raw.priceCents, 0, 0, 100_000_000),
    compareAtCents: nullableInteger(raw.compareAtCents, 0, 100_000_000),
    durationDays: nullableInteger(raw.durationDays, 0, 36_500),
    maxDevices: nullableInteger(raw.maxDevices, 0, 10_000),
    badge: nullableText(raw.badge, 40),
    active: raw.active !== false,
    sortOrder: integer(raw.sortOrder, index, 0, 100_000),
    deliveryNote: nullableText(raw.deliveryNote, 500),
  };
}

/**
 * Normaliza qualquer entrada (banco antigo, payload REST ou formulário) para um
 * documento de loja previsível. Campos desconhecidos são descartados.
 */
export function normalizeStoreDocument(input: unknown): StoreDocument {
  const raw = input && typeof input === "object" && !Array.isArray(input)
    ? (input as Record<string, unknown>)
    : {};
  const productsRaw = Array.isArray(raw.products) ? raw.products : [];
  const products = productsRaw
    .slice(0, STORE_PRODUCT_LIMIT)
    .map((product, index) => normalizeProduct(product, index))
    .filter((product): product is StoreProduct => product !== null)
    .sort((left, right) => left.sortOrder - right.sortOrder || left.name.localeCompare(right.name));

  const currency = STORE_CURRENCIES.includes(raw.currency as StoreCurrency)
    ? (raw.currency as StoreCurrency)
    : DEFAULT_STORE_DOCUMENT.currency;
  const checkoutMode = STORE_CHECKOUT_MODES.includes(raw.checkoutMode as StoreCheckoutMode)
    ? (raw.checkoutMode as StoreCheckoutMode)
    : DEFAULT_STORE_DOCUMENT.checkoutMode;

  return {
    enabled: raw.enabled === true,
    title: text(raw.title, 120, DEFAULT_STORE_DOCUMENT.title) || DEFAULT_STORE_DOCUMENT.title,
    description: text(raw.description, 2000, DEFAULT_STORE_DOCUMENT.description),
    currency,
    checkoutMode,
    checkoutUrl: safeCheckoutUrl(raw.checkoutUrl),
    whatsappNumber: normalizeWhatsapp(raw.whatsappNumber),
    deliveryInstructions:
      text(raw.deliveryInstructions, 2000, DEFAULT_STORE_DOCUMENT.deliveryInstructions) ||
      DEFAULT_STORE_DOCUMENT.deliveryInstructions,
    supportContact: text(raw.supportContact, 200),
    products,
  };
}

async function getStoreRow(appId: number) {
  const db = await getDb();
  if (!db) return null;
  const [row] = await db
    .select()
    .from(configs)
    .where(
      and(
        eq(configs.appId, appId),
        eq(configs.environment, STORE_ENVIRONMENT),
        eq(configs.key, STORE_CONFIG_KEY)
      )
    )
    .limit(1);
  return row ?? null;
}

export async function getStoreDocument(appId: number): Promise<{
  document: StoreDocument;
  version: number;
  updatedAt: Date | null;
}> {
  const row = await getStoreRow(appId);
  return {
    document: normalizeStoreDocument(row?.valueJson ?? row?.draftJson ?? DEFAULT_STORE_DOCUMENT),
    version: row?.version ?? 0,
    updatedAt: row?.updatedAt ?? null,
  };
}

export async function saveStoreDocument(input: {
  appId: number;
  document: unknown;
  actor?: string | null;
  note?: string | null;
}): Promise<{ document: StoreDocument; version: number; updatedAt: Date }> {
  const db = await getDb();
  if (!db) throw new Error("Banco de dados indisponível.");
  const document = normalizeStoreDocument(input.document);
  const now = new Date();
  const actor = input.actor ?? null;

  return db.transaction(async tx => {
    const [existing] = await tx
      .select()
      .from(configs)
      .where(
        and(
          eq(configs.appId, input.appId),
          eq(configs.environment, STORE_ENVIRONMENT),
          eq(configs.key, STORE_CONFIG_KEY)
        )
      )
      .limit(1);

    let configId: number;
    let version: number;

    if (existing) {
      configId = existing.id;
      version = existing.version + 1;
      await tx
        .update(configs)
        .set({
          draftJson: document,
          valueJson: document,
          version,
          updatedBy: actor,
          updatedAt: now,
        })
        .where(eq(configs.id, existing.id));
    } else {
      const [inserted] = await tx.insert(configs).values({
        appId: input.appId,
        environment: STORE_ENVIRONMENT,
        key: STORE_CONFIG_KEY,
        draftJson: document,
        valueJson: document,
        version: 1,
        updatedBy: actor,
      });
      configId = Number(inserted.insertId);
      version = 1;
    }

    await tx.insert(configVersions).values({
      configId,
      version,
      valueJson: document,
      note: input.note?.slice(0, 255) ?? "Publicação da loja",
      createdBy: actor,
    });

    return { document, version, updatedAt: now };
  });
}

/** Payload público: só produtos ativos, sem dados internos de auditoria. */
export async function getPublicStore(app: Pick<App, "id" | "slug" | "name">): Promise<PublicStore> {
  const { document, version, updatedAt } = await getStoreDocument(app.id);
  return {
    app: { slug: app.slug, name: app.name },
    environment: STORE_ENVIRONMENT,
    version,
    updatedAt: updatedAt ? updatedAt.toISOString() : null,
    ...document,
    products: document.products.filter(product => product.active),
  };
}
