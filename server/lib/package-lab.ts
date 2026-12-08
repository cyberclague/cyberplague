import { and, desc, eq } from "drizzle-orm";
import {
  appTargetPackages,
  type App,
  type AppShell,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import {
  BLOCKED_PACKAGE_PREFIXES,
  BUILTIN_PACKAGES,
  OWNED_PACKAGE_PREFIX,
  blockedPackageReason,
  isBuiltinPackage,
  isOwnedPackage,
  normalizePackageName,
} from "./package-policy";
import {
  defaultShellDocument,
  getPublishedShellRow,
  normalizeShellDocument,
  publishShellVersion,
  saveShellDraft,
  shellRowMeta,
  type AppShellDocument,
} from "./app-shell";

/**
 * Package Compatibility Lab.
 *
 * The lab only changes the `targetPackage` of the signed shell. It never
 * uploads or executes code, never writes to another app, and never bypasses
 * Android package visibility. The shell consumer still needs a launcher Intent
 * that the device resolves normally.
 */

export type PackageOrigin = "owned" | "external";

export type PackageLabEntry = {
  id: number | null;
  packageName: string;
  label: string;
  origin: PackageOrigin;
  status: "active" | "blocked";
  ownershipNote: string | null;
  createdBy: string | null;
  createdAt: string | null;
  builtin: boolean;
};

export {
  BLOCKED_PACKAGE_PREFIXES,
  BUILTIN_PACKAGES,
  OWNED_PACKAGE_PREFIX,
  blockedPackageReason,
  isBlockedPackage,
  isBuiltinPackage,
  isOwnedPackage,
  normalizePackageName,
} from "./package-policy";

function cleanLabel(value: unknown): string {
  if (typeof value !== "string")
    throw badRequest("Informe um rótulo para o pacote.");
  const label = value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (label.length < 2 || label.length > 80) {
    throw badRequest("O rótulo deve ter entre 2 e 80 caracteres.");
  }
  return label;
}

function cleanOwnershipNote(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string")
    throw badRequest("Nota de propriedade inválida.");
  const note = value
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!note) return null;
  if (note.length > 255)
    throw badRequest(
      "A nota de propriedade deve ter no máximo 255 caracteres."
    );
  return note;
}

function toEntry(row: typeof appTargetPackages.$inferSelect): PackageLabEntry {
  return {
    id: row.id,
    packageName: row.packageName,
    label: row.label,
    origin: row.origin,
    status: row.status,
    ownershipNote: row.ownershipNote,
    createdBy: row.createdBy,
    createdAt: row.createdAt.toISOString(),
    builtin: isBuiltinPackage(row.packageName),
  };
}

function builtinEntry(packageName: string): PackageLabEntry {
  return {
    id: null,
    packageName,
    label:
      packageName === "com.cyberplague.official"
        ? "Cyber Plague (oficial)"
        : packageName,
    origin: "owned",
    status: "active",
    ownershipNote: "Namespace oficial do projeto.",
    createdBy: null,
    createdAt: null,
    builtin: true,
  };
}

async function requireDb() {
  const db = await getDb();
  if (!db) throw notFound("Banco de dados indisponível.");
  return db;
}

export async function listPackageLabEntries(
  appId: number
): Promise<PackageLabEntry[]> {
  const db = await requireDb();
  const rows = await db
    .select()
    .from(appTargetPackages)
    .where(eq(appTargetPackages.appId, appId))
    .orderBy(desc(appTargetPackages.createdAt));
  const stored = rows.map(toEntry);
  const storedNames = new Set(stored.map(entry => entry.packageName));
  const builtins = BUILTIN_PACKAGES.filter(name => !storedNames.has(name)).map(
    builtinEntry
  );
  return [...builtins, ...stored];
}

export async function addPackageLabEntry(input: {
  appId: number;
  packageName: unknown;
  label: unknown;
  ownershipConfirmed?: unknown;
  ownershipNote?: unknown;
  actor?: string | null;
}): Promise<PackageLabEntry> {
  const packageName = normalizePackageName(input.packageName);
  const blocked = blockedPackageReason(packageName);
  if (blocked) throw badRequest(blocked);

  const origin: PackageOrigin = isOwnedPackage(packageName)
    ? "owned"
    : "external";
  const label = cleanLabel(input.label);
  const ownershipNote = cleanOwnershipNote(input.ownershipNote);

  if (origin === "external") {
    if (input.ownershipConfirmed !== true) {
      throw badRequest(
        "Pacotes externos exigem confirmação explícita de que você controla o app e o namespace."
      );
    }
    if (!ownershipNote || ownershipNote.length < 12) {
      throw badRequest(
        "Descreva a propriedade do pacote externo com pelo menos 12 caracteres."
      );
    }
  }

  const db = await requireDb();
  const [existing] = await db
    .select()
    .from(appTargetPackages)
    .where(
      and(
        eq(appTargetPackages.appId, input.appId),
        eq(appTargetPackages.packageName, packageName)
      )
    )
    .limit(1);
  if (existing) return toEntry(existing);

  await db.insert(appTargetPackages).values({
    appId: input.appId,
    packageName,
    label,
    origin,
    status: "active",
    ownershipNote:
      origin === "external"
        ? ownershipNote
        : (ownershipNote ?? "Namespace oficial do projeto."),
    createdBy: input.actor ?? null,
  });

  const [created] = await db
    .select()
    .from(appTargetPackages)
    .where(
      and(
        eq(appTargetPackages.appId, input.appId),
        eq(appTargetPackages.packageName, packageName)
      )
    )
    .limit(1);
  if (!created) throw notFound("Não foi possível registrar o pacote.");
  return toEntry(created);
}

export async function removePackageLabEntry(input: {
  appId: number;
  id: number;
}): Promise<{ removed: boolean; packageName: string }> {
  const db = await requireDb();
  const [row] = await db
    .select()
    .from(appTargetPackages)
    .where(
      and(
        eq(appTargetPackages.appId, input.appId),
        eq(appTargetPackages.id, input.id)
      )
    )
    .limit(1);
  if (!row) throw notFound("Pacote não encontrado na allowlist.");
  if (isBuiltinPackage(row.packageName)) {
    throw badRequest(
      "O pacote oficial embutido não pode ser removido da allowlist."
    );
  }
  await db.delete(appTargetPackages).where(eq(appTargetPackages.id, row.id));
  return { removed: true, packageName: row.packageName };
}

export async function assertPackageAllowed(
  appId: number,
  value: unknown
): Promise<{
  packageName: string;
  origin: PackageOrigin;
  builtin: boolean;
}> {
  const packageName = normalizePackageName(value);
  const blocked = blockedPackageReason(packageName);
  if (blocked) throw badRequest(blocked);

  if (isOwnedPackage(packageName)) {
    return {
      packageName,
      origin: "owned",
      builtin: isBuiltinPackage(packageName),
    };
  }

  const db = await requireDb();
  const [row] = await db
    .select()
    .from(appTargetPackages)
    .where(
      and(
        eq(appTargetPackages.appId, appId),
        eq(appTargetPackages.packageName, packageName),
        eq(appTargetPackages.status, "active")
      )
    )
    .limit(1);
  if (!row) {
    throw badRequest(
      "Pacote externo não autorizado. Adicione-o à allowlist com confirmação de propriedade antes de publicar."
    );
  }
  return { packageName, origin: "external", builtin: false };
}

export type PackageLabStatus = {
  currentTarget: string | null;
  published: ReturnType<typeof shellRowMeta> | null;
  entries: PackageLabEntry[];
  ownedPrefix: string;
  builtins: string[];
  blockedPrefixes: string[];
  publicKeyConfigured: boolean;
};

export async function packageLabStatus(
  app: Pick<App, "id">
): Promise<PackageLabStatus> {
  const [published, entries] = await Promise.all([
    getPublishedShellRow(app.id),
    listPackageLabEntries(app.id),
  ]);
  return {
    currentTarget:
      typeof published?.schemaJson?.targetPackage === "string"
        ? published.schemaJson.targetPackage
        : null,
    published: published ? shellRowMeta(published) : null,
    entries,
    ownedPrefix: OWNED_PACKAGE_PREFIX,
    builtins: [...BUILTIN_PACKAGES],
    blockedPrefixes: [...BLOCKED_PACKAGE_PREFIXES],
    publicKeyConfigured: Boolean(published?.keyId),
  };
}

/**
 * Creates a new shell draft from the currently published shell (or from the
 * default shell when none exists), sets only `targetPackage`, then publishes it
 * through the same Ed25519 path used by the shell editor.
 */
export async function publishPackageTarget(input: {
  app: Pick<App, "id" | "slug" | "name" | "systemStatus" | "statusMessage">;
  packageName: unknown;
  note?: string | null;
  actor?: string | null;
}): Promise<{
  targetPackage: string;
  version: number;
  sha256: string;
  keyId: string | null;
  publishedAt: string | null;
  note: string | null;
}> {
  const allowed = await assertPackageAllowed(input.app.id, input.packageName);
  const published = await getPublishedShellRow(input.app.id);
  const base: AppShellDocument = published
    ? normalizeShellDocument(published.schemaJson, {
        appSlug: input.app.slug,
        appName: input.app.name,
        revision: published.version,
      })
    : defaultShellDocument(input.app);

  const document = normalizeShellDocument(
    {
      ...base,
      targetPackage: allowed.packageName,
      revision: 0,
      issuedAt: new Date().toISOString(),
    },
    { appSlug: input.app.slug, appName: input.app.name, revision: 0 }
  );

  const actor = input.actor ?? null;
  const note = input.note?.trim()
    ? input.note.trim().slice(0, 240)
    : `Package Lab: alvo ${allowed.packageName}`;

  const draft = await saveShellDraft({
    app: input.app,
    document,
    actor,
    note,
  });
  const row: AppShell = await publishShellVersion({
    app: input.app,
    version: draft.version,
    actor,
    note,
  });

  return {
    targetPackage: allowed.packageName,
    version: row.version,
    sha256: row.sha256,
    keyId: row.keyId,
    publishedAt: row.publishedAt ? row.publishedAt.toISOString() : null,
    note: row.note,
  };
}
