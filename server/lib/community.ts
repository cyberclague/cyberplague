import crypto from "node:crypto";
import { and, desc, eq } from "drizzle-orm";
import { collections, items, type Collection, type Item } from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";

/**
 * Chat da comunidade.
 *
 * O armazenamento usa a coleção genérica de conteúdo (`collections`/`items`)
 * para não exigir uma migração nova no meio de uma janela de deploy. Cada
 * mensagem é um item publicado; o corpo, o autor pseudônimo e as denúncias
 * ficam em `dataJson`. Nenhum HWID bruto é persistido.
 */
export const COMMUNITY_COLLECTION_SLUG = "community-chat";
const COMMUNITY_COLLECTION_NAME = "Chat da comunidade";
export const COMMUNITY_AUDIO_COLLECTION_SLUG = "community-audio";
const COMMUNITY_AUDIO_COLLECTION_NAME = "Áudios do chat";
const MAX_MESSAGE_LENGTH = 2000;
const MAX_REPORT_REASON_LENGTH = 500;
const MAX_REPORTS_PER_MESSAGE = 50;
const MAX_LIST_LIMIT = 200;
const MAX_AUDIO_BYTES = 1_500_000;
const MAX_AUDIO_DURATION_MS = 60_000;
const MIN_AUDIO_DURATION_MS = 500;
const ALLOWED_AUDIO_MIME = new Set([
  "audio/webm",
  "audio/ogg",
  "audio/mp4",
  "audio/mpeg",
  "audio/wav",
  "audio/x-wav",
  "audio/aac",
  "audio/x-m4a",
]);

/**
 * Lista conservadora de termos bloqueados. A normalização remove acentos,
 * caixa e pontuação; a comparação é por palavra/frase inteira para não
 * bloquear palavras comuns que contenham a sequência por acidente.
 */
const BLOCKED_TERMS = [
  "arrombado",
  "babaca",
  "bosta",
  "buceta",
  "caralho",
  "cuzao",
  "desgracado",
  "foder",
  "foda se",
  "fodase",
  "imbecil",
  "idiota",
  "merda",
  "otario",
  "porra",
  "puta",
  "puto",
  "retardado",
  "vagabunda",
  "vagabundo",
  "viado",
  "asshole",
  "bastard",
  "bitch",
  "fuck",
  "motherfucker",
  "shit",
  "slut",
];

export type CommunityMessage = {
  id: string;
  body: string;
  author: { id: string; name: string };
  createdAt: string;
  audio?: { id: string; mime: string; durationMs: number; size: number };
  status?: "visible" | "hidden";
  reportCount?: number;
};

export type CommunityReport = {
  reporterId: string;
  reason: string;
  createdAt: string;
};

export type CommunityMessageWithReports = CommunityMessage & {
  reports: CommunityReport[];
};

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

/** Identidade pública pseudônima do autor; nunca expõe o HWID bruto. */
export function communityAuthorId(hwid: string | null | undefined): string {
  const normalized = String(hwid ?? "").trim();
  return sha256Hex(`cyberplague:community:${normalized || "anonymous"}`).slice(0, 12);
}

export function communityAuthorName(authorId: string): string {
  return `Operador ${authorId.slice(0, 6).toUpperCase()}`;
}

export function normalizeCommunityText(value: unknown): string {
  return String(value ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "")
    .trim()
    .replace(/\n{3,}/g, "\n\n")
    .slice(0, MAX_MESSAGE_LENGTH);
}

export function containsBlockedLanguage(value: string): boolean {
  let normalized = String(value ?? "").toLowerCase();
  if (typeof normalized.normalize === "function") normalized = normalized.normalize("NFD");
  normalized = normalized
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
  if (!normalized) return false;
  const padded = ` ${normalized} `;
  return BLOCKED_TERMS.some(term => padded.includes(` ${term} `));
}

function containsPersonalData(value: string): boolean {
  return [
    /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i,
    /(?:\+?\d[\s().-]?){8,}\d/,
    /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/,
    /\b\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}\b/,
    /\b(?:https?:\/\/|www\.)[^\s<>]+/i,
    /\b(?:pix|chave pix)\s*[:=]?\s*[^\s,;]+/i,
  ].some(pattern => pattern.test(value));
}

async function ensureNamedCollection(
  appId: number,
  slug: string,
  name: string,
  description: string
): Promise<Collection> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const existing = await db
    .select()
    .from(collections)
    .where(and(eq(collections.appId, appId), eq(collections.slug, slug)))
    .limit(1);
  if (existing[0]) return existing[0];

  try {
    await db.insert(collections).values({
      appId,
      slug,
      name,
      description,
      schemaJson: null,
    });
  } catch (error) {
    // Outra instância pode ter criado a coleção entre o SELECT e o INSERT.
    const raced = await db
      .select()
      .from(collections)
      .where(and(eq(collections.appId, appId), eq(collections.slug, slug)))
      .limit(1);
    if (raced[0]) return raced[0];
    throw error;
  }

  const created = await db
    .select()
    .from(collections)
    .where(and(eq(collections.appId, appId), eq(collections.slug, slug)))
    .limit(1);
  if (!created[0]) throw notFound("Community collection unavailable");
  return created[0];
}

async function ensureCommunityCollection(appId: number): Promise<Collection> {
  return ensureNamedCollection(
    appId,
    COMMUNITY_COLLECTION_SLUG,
    COMMUNITY_COLLECTION_NAME,
    "Mensagens do chat da comunidade. Itens são criados pelo runtime; não editar à mão."
  );
}

async function ensureAudioCollection(appId: number): Promise<Collection> {
  return ensureNamedCollection(
    appId,
    COMMUNITY_AUDIO_COLLECTION_SLUG,
    COMMUNITY_AUDIO_COLLECTION_NAME,
    "Áudios enviados no chat. Itens são criados pelo runtime; não editar à mão."
  );
}

type ParsedCommunityAudio = {
  buffer: Buffer;
  mime: string;
  durationMs: number;
};

/** Valida e decodifica um data URL de áudio curto enviado pelo chat. */
export function parseCommunityAudio(value: unknown): ParsedCommunityAudio {
  const record = asRecord(value);
  const raw = String(record.dataUrl ?? record.data ?? "").trim();
  const match = /^data:(audio\/[a-z0-9.+-]+)(?:;[^,]*)?;base64,([a-z0-9+/=\s]+)$/i.exec(raw);
  if (!match) throw badRequest("Áudio inválido. Envie um data URL de áudio em base64.");
  const mime = match[1].toLowerCase();
  if (!ALLOWED_AUDIO_MIME.has(mime)) throw badRequest("Formato de áudio não permitido.");
  const buffer = Buffer.from(match[2].replace(/\s+/g, ""), "base64");
  if (buffer.length === 0) throw badRequest("Áudio vazio.");
  if (buffer.length > MAX_AUDIO_BYTES) {
    throw badRequest(`Áudio excede o limite de ${MAX_AUDIO_BYTES / 1024 / 1024} MB.`);
  }
  const durationMs = Math.round(Number(record.durationMs));
  if (
    !Number.isFinite(durationMs) ||
    durationMs < MIN_AUDIO_DURATION_MS ||
    durationMs > MAX_AUDIO_DURATION_MS
  ) {
    throw badRequest("Duração do áudio deve ficar entre 0,5 e 60 segundos.");
  }
  return { buffer, mime, durationMs };
}

async function storeCommunityAudio(
  appId: number,
  hwid: string | null | undefined,
  audio: ParsedCommunityAudio
): Promise<{ id: string; mime: string; durationMs: number; size: number }> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureAudioCollection(appId);
  const authorId = communityAuthorId(hwid);
  const itemKey = `aud_${crypto.randomBytes(12).toString("hex")}`;
  await db.insert(items).values({
    collectionId: collection.id,
    itemKey,
    dataJson: {
      base64: audio.buffer.toString("base64"),
      mime: audio.mime,
      durationMs: audio.durationMs,
      size: audio.buffer.length,
      authorId,
      createdAt: new Date().toISOString(),
    },
    status: "published",
  });
  return { id: itemKey, mime: audio.mime, durationMs: audio.durationMs, size: audio.buffer.length };
}

export async function getCommunityAudio(
  appId: number,
  audioId: string
): Promise<{ buffer: Buffer; mime: string; durationMs: number }> {
  if (!/^aud_[a-f0-9]{24}$/.test(audioId)) throw badRequest("Identificador de áudio inválido.");
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureAudioCollection(appId);
  const rows = await db
    .select()
    .from(items)
    .where(
      and(
        eq(items.collectionId, collection.id),
        eq(items.itemKey, audioId),
        eq(items.status, "published")
      )
    )
    .limit(1);
  const data = asRecord(rows[0]?.dataJson);
  const base64 = typeof data.base64 === "string" ? data.base64 : "";
  const mime = typeof data.mime === "string" ? data.mime : "";
  if (!base64 || !ALLOWED_AUDIO_MIME.has(mime)) throw notFound("Áudio não encontrado.");
  const buffer = Buffer.from(base64, "base64");
  if (buffer.length === 0 || buffer.length > MAX_AUDIO_BYTES) throw notFound("Áudio indisponível.");
  return { buffer, mime, durationMs: Number(data.durationMs) || 0 };
}

function messageFromItem(item: Item, includeHidden = false): CommunityMessage | null {
  const data = asRecord(item.dataJson);
  const body = typeof data.body === "string" ? data.body : "";
  const audioId = typeof data.audioId === "string" && data.audioId.trim() ? data.audioId : "";
  if (!body && !audioId) return null;
  const status = data.status === "hidden" ? "hidden" : "visible";
  if (status === "hidden" && !includeHidden) return null;
  const authorId =
    typeof data.authorId === "string" && data.authorId.trim()
      ? data.authorId
      : communityAuthorId(null);
  const authorName =
    typeof data.authorName === "string" && data.authorName.trim()
      ? data.authorName
      : communityAuthorName(authorId);
  const reports = Array.isArray(data.reports) ? data.reports : [];
  return {
    id: item.itemKey,
    body,
    author: { id: authorId, name: authorName },
    createdAt: item.createdAt.toISOString(),
    ...(audioId
      ? {
          audio: {
            id: audioId,
            mime: typeof data.audioMime === "string" ? data.audioMime : "audio/webm",
            durationMs: Number(data.audioDurationMs) || 0,
            size: Number(data.audioSize) || 0,
          },
        }
      : {}),
    ...(includeHidden ? { status } : {}),
    reportCount: reports.length,
  };
}

function reportsFromItem(item: Item): CommunityReport[] {
  const data = asRecord(item.dataJson);
  if (!Array.isArray(data.reports)) return [];
  return data.reports
    .map(entry => {
      const report = asRecord(entry);
      return {
        reporterId: typeof report.reporterId === "string" ? report.reporterId : "",
        reason: typeof report.reason === "string" ? report.reason : "",
        createdAt: typeof report.createdAt === "string" ? report.createdAt : "",
      };
    })
    .filter(report => report.reporterId && report.reason);
}

export async function listCommunityMessages(
  appId: number,
  limit = 100,
  includeHidden = false
): Promise<CommunityMessage[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureCommunityCollection(appId);
  const safeLimit = Math.min(Math.max(Math.trunc(limit) || 100, 1), MAX_LIST_LIMIT);
  const rows = await db
    .select()
    .from(items)
    .where(and(eq(items.collectionId, collection.id), eq(items.status, "published")))
    .orderBy(desc(items.createdAt))
    .limit(safeLimit);
  return rows
    .map(item => messageFromItem(item, includeHidden))
    .filter((message): message is CommunityMessage => Boolean(message))
    .filter(message => includeHidden || !containsBlockedLanguage(message.body))
    .reverse();
}

export async function createCommunityMessage(input: {
  appId: number;
  hwid?: string | null;
  body: unknown;
  audio?: unknown;
}): Promise<CommunityMessage> {
  const body = normalizeCommunityText(input.body);
  const hasAudio = Boolean(input.audio && typeof input.audio === "object");
  if (!body && !hasAudio) throw badRequest("Mensagem vazia.");
  if (containsBlockedLanguage(body)) {
    throw badRequest("Mensagem contém termos não permitidos.");
  }
  if (containsPersonalData(body)) {
    throw badRequest("Mensagem contém dado pessoal. Remova-o antes de enviar.");
  }
  const audio = hasAudio ? parseCommunityAudio(input.audio) : null;
  const audioMeta = audio ? await storeCommunityAudio(input.appId, input.hwid, audio) : null;
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureCommunityCollection(input.appId);
  const authorId = communityAuthorId(input.hwid);
  const itemKey = `msg_${crypto.randomBytes(12).toString("hex")}`;
  const result = await db.insert(items).values({
    collectionId: collection.id,
    itemKey,
    dataJson: {
      body,
      authorId,
      authorName: communityAuthorName(authorId),
      status: "visible",
      reports: [],
      ...(audioMeta
        ? {
            audioId: audioMeta.id,
            audioMime: audioMeta.mime,
            audioDurationMs: audioMeta.durationMs,
            audioSize: audioMeta.size,
          }
        : {}),
    },
    status: "published",
  });
  const inserted = await db
    .select()
    .from(items)
    .where(eq(items.id, Number(result[0].insertId)))
    .limit(1);
  const message = inserted[0] ? messageFromItem(inserted[0], true) : null;
  if (!message) throw notFound("Mensagem não encontrada após a criação.");
  return message;
}

export async function reportCommunityMessage(input: {
  appId: number;
  messageId: string;
  hwid?: string | null;
  reason: unknown;
}): Promise<{ ok: true; duplicate: boolean }> {
  const reason = normalizeCommunityText(input.reason).slice(0, MAX_REPORT_REASON_LENGTH);
  if (!reason) throw badRequest("Motivo da denúncia é obrigatório.");
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureCommunityCollection(input.appId);
  const rows = await db
    .select()
    .from(items)
    .where(and(eq(items.collectionId, collection.id), eq(items.itemKey, input.messageId)))
    .limit(1);
  const row = rows[0];
  if (!row) throw notFound("Mensagem não encontrada.");
  const data = asRecord(row.dataJson);
  if (data.status === "hidden") throw notFound("Mensagem não encontrada.");
  const reporterId = communityAuthorId(input.hwid);
  const reports = reportsFromItem(row);
  if (reports.some(report => report.reporterId === reporterId)) {
    return { ok: true, duplicate: true };
  }
  reports.push({ reporterId, reason, createdAt: new Date().toISOString() });
  const trimmed = reports.slice(-MAX_REPORTS_PER_MESSAGE);
  await db
    .update(items)
    .set({ dataJson: { ...data, reports: trimmed } })
    .where(eq(items.id, row.id));
  return { ok: true, duplicate: false };
}

export async function listCommunityReports(appId: number): Promise<CommunityMessageWithReports[]> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureCommunityCollection(appId);
  const rows = await db
    .select()
    .from(items)
    .where(and(eq(items.collectionId, collection.id), eq(items.status, "published")))
    .orderBy(desc(items.createdAt))
    .limit(MAX_LIST_LIMIT);
  return rows
    .map(item => {
      const message = messageFromItem(item, true);
      if (!message) return null;
      const reports = reportsFromItem(item);
      if (reports.length === 0) return null;
      return { ...message, reports };
    })
    .filter((message): message is CommunityMessageWithReports => Boolean(message));
}

export async function setCommunityMessageStatus(
  appId: number,
  messageId: string,
  status: "visible" | "hidden"
): Promise<{ ok: true; id: string; status: "visible" | "hidden" }> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const collection = await ensureCommunityCollection(appId);
  const rows = await db
    .select()
    .from(items)
    .where(and(eq(items.collectionId, collection.id), eq(items.itemKey, messageId)))
    .limit(1);
  const row = rows[0];
  if (!row) throw notFound("Mensagem não encontrada.");
  const data = asRecord(row.dataJson);
  await db
    .update(items)
    .set({ dataJson: { ...data, status } })
    .where(eq(items.id, row.id));
  return { ok: true, id: messageId, status };
}
