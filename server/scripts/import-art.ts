import "dotenv/config";
import { and, eq } from "drizzle-orm";
import { apps, assets } from "../../drizzle/schema";
import { getDb } from "../db";
import { publishRelease } from "../lib/releases";
import { storageGetSignedUrl, storagePut } from "../storage";

const SOURCE_BASE = "async-images/sOIqEbLgRa5u1XnfPITl63";

const ART = [
  { key: "keyart", file: "image-1.webp" },
  { key: "char-sera", file: "image-2.webp" },
  { key: "char-kael", file: "image-3.webp" },
  { key: "char-orin", file: "image-4.webp" },
  { key: "world-veridian", file: "image-5.webp" },
];

async function main() {
  const db = await getDb();
  if (!db) throw new Error("DATABASE_URL is required");

  const appRows = await db.select().from(apps).where(eq(apps.slug, "aurora")).limit(1);
  if (appRows.length === 0) throw new Error("App aurora not found");
  const app = appRows[0];

  let changed = 0;

  for (const art of ART) {
    const rows = await db
      .select()
      .from(assets)
      .where(and(eq(assets.appId, app.id), eq(assets.key, art.key)))
      .limit(1);

    if (rows.length === 0) {
      console.warn(`[art] asset ${art.key} not found, skipping`);
      continue;
    }

    const asset = rows[0];
    const source = `${SOURCE_BASE}/${art.file}`;

    try {
      const signed = await storageGetSignedUrl(source);
      const response = await fetch(signed);
      if (!response.ok) throw new Error(`download ${response.status}`);

      const mime = response.headers.get("content-type") ?? "image/webp";
      if (!mime.startsWith("image/")) throw new Error(`unexpected content-type ${mime}`);

      const buffer = Buffer.from(await response.arrayBuffer());
      if (buffer.length < 10_000) throw new Error(`file too small (${buffer.length} bytes)`);

      const uploaded = await storagePut(`apps/${app.slug}/art/${art.key}.webp`, buffer, "image/webp");

      await db
        .update(assets)
        .set({
          url: uploaded.url,
          storageKey: uploaded.key,
          size: buffer.length,
          mime: "image/webp",
          version: asset.version + 1,
        })
        .where(eq(assets.id, asset.id));

      changed += 1;
      console.log(`[art] ${art.key} → ${uploaded.url} (${buffer.length} bytes)`);
    } catch (error) {
      console.warn(`[art] failed ${art.key}: ${(error as Error).message}`);
    }
  }

  if (changed > 0) {
    const release = await publishRelease(app, "production", `Artes finais importadas (${changed} assets)`, "import-art");
    console.log(`[art] published release v${release.version}`);
  } else {
    console.log("[art] nothing changed");
  }

  process.exit(0);
}

main().catch(error => {
  console.error("[art] failed:", error);
  process.exit(1);
});
