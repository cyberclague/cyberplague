import "dotenv/config";
import { eq } from "drizzle-orm";
import { apiKeys, apps } from "../../drizzle/schema";
import { getDb } from "../db";
import { generateApiKey, type ApiScope } from "../lib/api-keys";

/**
 * Usage: pnpm tsx server/scripts/make-key.ts <app-slug> "<name>" read,write,preview
 */
async function main() {
  const [slug, name = "CLI key", scopesArg = "read"] = process.argv.slice(2);
  if (!slug) {
    console.error('Usage: pnpm tsx server/scripts/make-key.ts <app-slug> "<name>" read,write');
    process.exit(1);
  }

  const db = await getDb();
  if (!db) throw new Error("DATABASE_URL is required");

  const appRows = await db.select().from(apps).where(eq(apps.slug, slug)).limit(1);
  if (appRows.length === 0) throw new Error(`App "${slug}" not found`);

  const scopes = scopesArg
    .split(",")
    .map(scope => scope.trim())
    .filter(Boolean) as ApiScope[];

  const generated = generateApiKey("live");
  await db.insert(apiKeys).values({
    appId: appRows[0].id,
    name,
    prefix: generated.prefix,
    hash: generated.hash,
    scopesJson: scopes,
  });

  console.log(`App:    ${slug}`);
  console.log(`Scopes: ${scopes.join(", ")}`);
  console.log(`Token:  ${generated.token}`);
  console.log("Store it now; only the hash is persisted.");
  process.exit(0);
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
