import crypto from "node:crypto";
import zlib from "node:zlib";

/**
 * Plano de fragmentação por entrega.
 *
 * O tamanho de cada chunk é derivado do `delivery.id` (nonce opaco por
 * requisição) + asset + versão. Assim, duas sessões não compartilham o mesmo
 * padrão de tamanhos, mas o manifesto e cada chunk continuam determinísticos
 * para a mesma entrega. Isso não é uma fronteira criptográfica: o objetivo é
 * reduzir assinatura de tráfego e evitar cache/colisão entre dispositivos.
 */
export const CHUNK_LIMITS = {
  minBytes: 128 * 1024,
  maxBytes: 512 * 1024,
  maxAssetBytes: 25 * 1024 * 1024,
  maxChunks: 256,
} as const;

export type ChunkCompression = "identity" | "gzip" | "deflate";

export type ChunkPlanEntry = {
  index: number;
  offset: number;
  size: number;
};

export type ChunkPlan = {
  strategy: "session-variable";
  compression: ChunkCompression;
  totalChunks: number;
  chunks: ChunkPlanEntry[];
};

const COMPRESSIONS: ChunkCompression[] = ["gzip", "deflate", "identity"];

function digest(...parts: Array<string | number>): Buffer {
  return crypto.createHash("sha256").update(parts.join("|")).digest();
}

export function normalizeDeliveryId(value: unknown): string | null {
  const text = typeof value === "string" ? value.trim().toLowerCase() : "";
  return /^[a-f0-9]{16,64}$/.test(text) ? text : null;
}

/**
 * Constrói um plano que cobre exatamente `totalBytes`, sem buracos nem
 * sobreposição. O último chunk absorve o restante para manter o total exato.
 */
export function buildChunkPlan(
  totalBytes: number,
  deliveryId: string,
  assetId: number,
  version: number
): ChunkPlan {
  if (!Number.isSafeInteger(totalBytes) || totalBytes < 0) {
    throw new Error("totalBytes must be a non-negative safe integer");
  }
  if (totalBytes > CHUNK_LIMITS.maxAssetBytes) {
    throw new Error("asset exceeds the chunking limit");
  }
  const normalizedDelivery = normalizeDeliveryId(deliveryId);
  if (!normalizedDelivery) throw new Error("invalid delivery id");

  const chunks: ChunkPlanEntry[] = [];
  let offset = 0;
  let index = 0;
  while (offset < totalBytes) {
    const seed = digest(normalizedDelivery, assetId, version, index);
    const span =
      CHUNK_LIMITS.minBytes +
      (seed.readUInt32BE(0) % (CHUNK_LIMITS.maxBytes - CHUNK_LIMITS.minBytes + 1));
    const size = Math.min(span, totalBytes - offset);
    chunks.push({ index, offset, size });
    offset += size;
    index += 1;
    if (chunks.length > CHUNK_LIMITS.maxChunks) {
      throw new Error("asset would exceed the maximum number of chunks");
    }
  }
  if (chunks.length === 0) {
    chunks.push({ index: 0, offset: 0, size: 0 });
  }

  const compression = COMPRESSIONS[digest(normalizedDelivery, assetId, version, "compression")[0] % COMPRESSIONS.length];
  return {
    strategy: "session-variable",
    compression,
    totalChunks: chunks.length,
    chunks,
  };
}

/**
 * Comprime um chunk. Se a compressão não reduzir o tamanho, devolve
 * `identity`; o cabeçalho por chunk é a fonte de verdade para o cliente.
 */
export function compressChunk(
  data: Buffer,
  compression: ChunkCompression
): { body: Buffer; encoding: ChunkCompression } {
  if (compression === "identity" || data.length === 0) {
    return { body: data, encoding: "identity" };
  }
  const compressed =
    compression === "gzip"
      ? zlib.gzipSync(data, { level: 6 })
      : zlib.deflateSync(data, { level: 6 });
  if (compressed.length >= data.length) {
    return { body: data, encoding: "identity" };
  }
  return { body: compressed, encoding: compression };
}
