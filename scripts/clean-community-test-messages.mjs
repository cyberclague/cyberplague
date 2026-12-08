#!/usr/bin/env node

/**
 * Remove mensagens de teste do community-chat sem usar regex ampla ou apagar
 * mensagens reais por heurística. O modo padrão é somente leitura.
 *
 * Requisitos:
 *   DATABASE_URL=mysql://...
 *
 * Exemplos:
 *   node scripts/clean-community-test-messages.mjs --app-slug cyber-plague \
 *     --body "Mensagem de teste"
 *
 * Aplicação (exige confirmação explícita):
 *   node scripts/clean-community-test-messages.mjs --app-slug cyber-plague \
 *     --body "Mensagem de teste" --apply \
 *     --confirm CYBER-CHAT-TEST-CLEANUP
 *
 * Para máxima precisão, prefira --item-key msg_<24 hex>.
 */

import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import mysql from "mysql2/promise";

const CONFIRMATION = "CYBER-CHAT-TEST-CLEANUP";
const COLLECTION_SLUG = "community-chat";
const AUDIO_COLLECTION_SLUG = "community-audio";

function usage(exitCode = 0) {
  console.log(`Uso:
  node scripts/clean-community-test-messages.mjs [opções]

Opções:
  --app-slug <slug>       App alvo (padrão: cyber-plague)
  --item-key <key>        Chave exata msg_<24 hex>; pode repetir
  --body <texto>          Corpo exato; pode repetir (não usa regex)
  --backup-dir <diretório> Diretório do backup (padrão: ./backups)
  --apply                 Aplica a remoção; sem isso é apenas prévia
  --confirm <marcador>    Obrigatório com --apply: ${CONFIRMATION}
  --help                  Mostra esta ajuda

Sem --item-key ou --body, o script não seleciona nem remove nada.
Nunca use este script com curingas, LIKE, regex ou DELETE manual amplo.`);
  process.exit(exitCode);
}

function parseArgs(argv) {
  const result = { appSlug: "cyber-plague", itemKeys: [], bodies: [], apply: false, backupDir: "./backups" };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help") usage(0);
    if (arg === "--apply") {
      result.apply = true;
      continue;
    }
    const next = argv[i + 1];
    if (!next || next.startsWith("--")) throw new Error(`Valor ausente para ${arg}`);
    if (arg === "--app-slug") result.appSlug = next;
    else if (arg === "--item-key") result.itemKeys.push(next);
    else if (arg === "--body") result.bodies.push(next);
    else if (arg === "--backup-dir") result.backupDir = next;
    else if (arg === "--confirm") result.confirm = next;
    else throw new Error(`Opção desconhecida: ${arg}`);
    i += 1;
  }
  return result;
}

function quoteId(identifier) {
  if (!/^[A-Za-z0-9_]+$/.test(identifier)) throw new Error(`Identificador inválido: ${identifier}`);
  return `\`${identifier}\``;
}

function sha256(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function safeBodySummary(dataJson) {
  const body = typeof dataJson?.body === "string" ? dataJson.body : "";
  return { bodySha256: sha256(body), bodyLength: body.length };
}

function normalizeRows(rows) {
  return rows.map(row => ({
    id: Number(row.id),
    collectionId: Number(row.collectionId),
    itemKey: String(row.itemKey),
    dataJson: row.dataJson,
    status: row.status,
    createdAt: row.createdAt instanceof Date ? row.createdAt.toISOString() : row.createdAt,
    updatedAt: row.updatedAt instanceof Date ? row.updatedAt.toISOString() : row.updatedAt,
  }));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.itemKeys.length && !args.bodies.length) {
    throw new Error("Nenhum seletor fornecido. Use --item-key e/ou --body exato.");
  }
  if (args.itemKeys.some(key => !/^msg_[a-f0-9]{24}$/.test(key))) {
    throw new Error("Cada --item-key deve obedecer exatamente ao formato msg_<24 hex>.");
  }
  if (args.apply && args.confirm !== CONFIRMATION) {
    throw new Error(`--apply exige --confirm ${CONFIRMATION}.`);
  }
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL não está configurada.");

  const db = await mysql.createConnection(process.env.DATABASE_URL);
  try {
    const [collectionRows] = await db.execute(
      `SELECT c.id, c.appId, a.slug AS appSlug
       FROM ${quoteId("collections")} c
       JOIN ${quoteId("apps")} a ON a.id = c.appId
       WHERE a.slug = ? AND c.slug = ? LIMIT 1`,
      [args.appSlug, COLLECTION_SLUG]
    );
    if (!collectionRows.length) throw new Error(`Coleção ${COLLECTION_SLUG} não encontrada para app ${args.appSlug}.`);
    const collection = collectionRows[0];

    const [allRows] = await db.execute(
      `SELECT id, collectionId, itemKey, dataJson, status, createdAt, updatedAt
       FROM ${quoteId("items")} WHERE collectionId = ? ORDER BY id`,
      [collection.id]
    );
    const rows = normalizeRows(allRows);
    const selected = rows.filter(row => {
      const body = typeof row.dataJson?.body === "string" ? row.dataJson.body : "";
      return args.itemKeys.includes(row.itemKey) || args.bodies.includes(body);
    });

    console.log(JSON.stringify({
      mode: args.apply ? "apply" : "preview",
      appSlug: args.appSlug,
      collectionId: Number(collection.id),
      selectors: { itemKeys: args.itemKeys, exactBodyCount: args.bodies.length },
      candidates: selected.map(row => ({
        id: row.id,
        itemKey: row.itemKey,
        status: row.status,
        createdAt: row.createdAt,
        ...safeBodySummary(row.dataJson),
        audioId: typeof row.dataJson?.audioId === "string" ? row.dataJson.audioId : null,
      })),
      candidateCount: selected.length,
    }, null, 2));

    if (!selected.length) {
      console.log("Nenhum registro correspondeu aos seletores exatos. Nada foi alterado.");
      return;
    }
    if (!args.apply) {
      console.log("Prévia concluída. Nenhum registro foi alterado. Para aplicar, repita com --apply e o marcador exigido.");
      return;
    }

    const selectedIds = selected.map(row => row.id);
    const audioIds = [...new Set(selected
      .map(row => row.dataJson?.audioId)
      .filter(value => typeof value === "string" && /^aud_[a-f0-9]{24}$/.test(value)))];
    const [audioCollectionRows] = await db.execute(
      `SELECT id FROM ${quoteId("collections")} WHERE appId = ? AND slug = ? LIMIT 1`,
      [collection.appId, AUDIO_COLLECTION_SLUG]
    );
    const audioCollectionId = audioCollectionRows[0]?.id ?? null;
    let audioRows = [];
    if (audioCollectionId && audioIds.length) {
      const placeholders = audioIds.map(() => "?").join(",");
      const [foundAudio] = await db.query(
        `SELECT id, collectionId, itemKey, dataJson, status, createdAt, updatedAt
         FROM ${quoteId("items")} WHERE collectionId = ? AND itemKey IN (${placeholders})`,
        [audioCollectionId, ...audioIds]
      );
      audioRows = normalizeRows(foundAudio);
    }

    const backup = {
      format: "cyber-plague-community-cleanup/v1",
      createdAt: new Date().toISOString(),
      appSlug: args.appSlug,
      collection,
      selectors: { itemKeys: args.itemKeys, bodiesSha256: args.bodies.map(sha256) },
      messages: selected,
      audio: audioRows,
    };
    await fs.mkdir(args.backupDir, { recursive: true });
    const backupPath = path.resolve(args.backupDir, `community-chat-${args.appSlug}-${Date.now()}.json`);
    await fs.writeFile(backupPath, JSON.stringify(backup, null, 2) + "\n", { mode: 0o600 });

    await db.beginTransaction();
    try {
      const itemPlaceholders = selectedIds.map(() => "?").join(",");
      await db.query(
        `DELETE FROM ${quoteId("items")} WHERE collectionId = ? AND id IN (${itemPlaceholders})`,
        [collection.id, ...selectedIds]
      );
      if (audioCollectionId && audioRows.length) {
        const audioPlaceholders = audioRows.map(() => "?").join(",");
        await db.query(
          `DELETE FROM ${quoteId("items")} WHERE collectionId = ? AND id IN (${audioRows.map(() => "?").join(",")})`,
          [audioCollectionId, ...audioRows.map(row => row.id)]
        );
      }
      await db.commit();
    } catch (error) {
      await db.rollback();
      throw error;
    }

    console.log(JSON.stringify({
      removedMessages: selected.length,
      removedAudioItems: audioRows.length,
      backupPath,
      note: "Somente os registros que coincidiram exatamente com os seletores foram removidos.",
    }, null, 2));
  } finally {
    await db.end();
  }
}

main().catch(error => {
  console.error(`ERRO: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
