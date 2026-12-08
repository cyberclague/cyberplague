import { and, asc, desc, eq, inArray } from "drizzle-orm";
import {
  assets,
  collections,
  configs,
  fileReports,
  items,
  libraries,
  releases,
  type App,
  type FileReport,
} from "../../drizzle/schema";
import { getDb } from "../db";
import { badRequest, notFound } from "./http-error";
import type { Environment } from "./runtime";

export type TreeNode = {
  name: string;
  path: string;
  type: "folder" | "file";
  size?: number;
  kind?: string;
  assetKey?: string;
  version?: number | string;
  protected?: boolean;
  tags?: string[];
  children?: TreeNode[];
};

export type FileTree = {
  root: TreeNode;
  stats: { files: number; folders: number; bytes: number };
};

function cleanPath(value: string): string {
  return String(value ?? "")
    .replace(/\\/g, "/")
    .replace(/^\/+|\/+$/g, "")
    .split("/")
    .filter(segment => segment && segment !== "." && segment !== "..")
    .join("/");
}

function ensureFolder(root: TreeNode, path: string): TreeNode {
  let current = root;
  let accumulated = "";
  for (const segment of path.split("/").filter(Boolean)) {
    accumulated = accumulated ? `${accumulated}/${segment}` : segment;
    let child = current.children?.find(node => node.type === "folder" && node.name === segment);
    if (!child) {
      child = { name: segment, path: accumulated, type: "folder", children: [] };
      current.children!.push(child);
    }
    current = child;
  }
  return current;
}

function addFile(root: TreeNode, path: string, meta: Omit<TreeNode, "name" | "path" | "type">) {
  const clean = cleanPath(path);
  if (!clean) return;
  const parts = clean.split("/");
  const name = parts.pop()!;
  const folder = ensureFolder(root, parts.join("/"));
  if (folder.children!.some(node => node.type === "file" && node.name === name)) return;
  folder.children!.push({ name, path: clean, type: "file", ...meta });
}

function sortTree(node: TreeNode) {
  if (!node.children) return;
  node.children.sort((a, b) => {
    if (a.type !== b.type) return a.type === "folder" ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
  for (const child of node.children) sortTree(child);
}

function treeStats(root: TreeNode) {
  let files = 0;
  let folders = 0;
  let bytes = 0;
  const walk = (node: TreeNode) => {
    if (node.type === "folder") {
      folders += 1;
      for (const child of node.children ?? []) walk(child);
    } else {
      files += 1;
      bytes += node.size ?? 0;
    }
  };
  walk(root);
  return { files, folders, bytes };
}

function filterTree(node: TreeNode, term: string): TreeNode | null {
  if (node.type === "file") {
    const haystack = `${node.path} ${node.name} ${node.assetKey ?? ""}`.toLowerCase();
    return haystack.includes(term) ? node : null;
  }
  const children = (node.children ?? [])
    .map(child => filterTree(child, term))
    .filter((child): child is TreeNode => Boolean(child));
  if (children.length === 0) return null;
  return { ...node, children };
}

export function flattenTree(root: TreeNode): TreeNode[] {
  const files: TreeNode[] = [];
  const walk = (node: TreeNode) => {
    if (node.type === "file") files.push(node);
    for (const child of node.children ?? []) walk(child);
  };
  walk(root);
  return files;
}

export async function buildFileTree(
  app: App,
  environment: Environment = "production",
  q?: string
): Promise<FileTree> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");

  const [assetRows, configRows, libraryRows, collectionRows, releaseRows] = await Promise.all([
    db.select().from(assets).where(eq(assets.appId, app.id)),
    db.select().from(configs).where(and(eq(configs.appId, app.id), eq(configs.environment, environment))),
    db.select().from(libraries),
    db.select().from(collections).where(eq(collections.appId, app.id)),
    db.select().from(releases).where(and(eq(releases.appId, app.id), eq(releases.environment, environment))),
  ]);

  const collectionIds = collectionRows.map(row => row.id);
  const itemRows =
    collectionIds.length > 0
      ? await db
          .select()
          .from(items)
          .where(inArray(items.collectionId, collectionIds))
          .orderBy(asc(items.itemKey))
      : [];

  const root: TreeNode = { name: app.slug, path: "", type: "folder", children: [] };

  for (const asset of assetRows) {
    const path = asset.path || `${asset.folder === "/" ? "" : `${asset.folder}/`}${asset.filename || asset.name}`;
    addFile(root, `assets/${path}`, {
      size: asset.size,
      kind: asset.kind,
      assetKey: asset.key,
      version: asset.version,
      protected: asset.protectedPayload,
      tags: (asset.tagsJson ?? []) as string[],
    });
  }

  for (const config of configRows) {
    const value = config.valueJson ?? config.draftJson ?? null;
    const serialized = JSON.stringify(value ?? null);
    addFile(root, `config/${environment}/${config.key}.json`, {
      size: Buffer.byteLength(serialized, "utf8"),
      kind: "config",
      version: config.version,
    });
  }

  for (const library of libraryRows) {
    if (library.appId && library.appId !== app.id) continue;
    const scope = library.appId ? "app" : "global";
    addFile(root, `libraries/${scope}/${library.slug}/${library.version}/manifest.json`, {
      size: Buffer.byteLength(JSON.stringify(library.manifestJson ?? {}), "utf8"),
      kind: "library",
      version: library.version,
    });
    if (library.entryUrl) {
      const filename = library.entryUrl.split("?")[0].split("/").filter(Boolean).pop() ?? "entry.js";
      addFile(root, `libraries/${scope}/${library.slug}/${library.version}/${filename}`, {
        kind: "library",
        version: library.version,
      });
    }
  }

  for (const collection of collectionRows) {
    const collectionItems = itemRows.filter(item => item.collectionId === collection.id);
    if (collectionItems.length === 0) {
      addFile(root, `content/${collection.slug}/_schema.json`, {
        size: Buffer.byteLength(JSON.stringify(collection.schemaJson ?? {}), "utf8"),
        kind: "content",
      });
    }
    for (const item of collectionItems) {
      addFile(root, `content/${collection.slug}/${item.itemKey}.json`, {
        size: Buffer.byteLength(JSON.stringify(item.dataJson ?? {}), "utf8"),
        kind: "content",
        version: item.status,
      });
    }
  }

  for (const release of releaseRows) {
    addFile(root, `releases/${release.channel}/v${release.version}.json`, {
      size: Buffer.byteLength(release.bundleJson ?? "", "utf8"),
      kind: "release",
      version: release.version,
    });
  }

  sortTree(root);
  const stats = treeStats(root);
  const term = q?.trim().toLowerCase();
  if (term) {
    const filtered = filterTree(root, term);
    return {
      root: filtered ?? { name: app.slug, path: "", type: "folder", children: [] },
      stats,
    };
  }
  return { root, stats };
}

export type FileReportInput = {
  hwid?: string | null;
  memberKey?: string | null;
  deviceModel?: string | null;
  osVersion?: string | null;
  appVersion?: string | null;
  rootPath?: string | null;
  files: Array<Record<string, unknown>>;
  configs?: Record<string, unknown> | null;
};

export async function recordFileReport(app: App, input: FileReportInput): Promise<FileReport> {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  if (!Array.isArray(input.files)) throw badRequest("files must be an array");
  if (input.files.length > 2000) throw badRequest("files is limited to 2000 entries");

  const files = input.files
    .map(entry => {
      const path = cleanPath(String(entry.path ?? ""));
      if (!path) return null;
      return {
        path,
        size: Number.isFinite(Number(entry.size)) ? Number(entry.size) : null,
        sha256: typeof entry.sha256 === "string" ? entry.sha256.slice(0, 64) : null,
        type: typeof entry.type === "string" ? entry.type.slice(0, 32) : "file",
      };
    })
    .filter(Boolean);

  const result = await db.insert(fileReports).values({
    appId: app.id,
    hwid: input.hwid?.trim().slice(0, 128) || null,
    memberKey: input.memberKey?.trim().slice(0, 120) || null,
    deviceModel: input.deviceModel?.trim().slice(0, 120) || null,
    osVersion: input.osVersion?.trim().slice(0, 40) || null,
    appVersion: input.appVersion?.trim().slice(0, 40) || null,
    rootPath: input.rootPath?.trim().slice(0, 255) || null,
    filesJson: files as Array<Record<string, unknown>>,
    configsJson: input.configs && typeof input.configs === "object" ? input.configs : null,
  });

  const rows = await db
    .select()
    .from(fileReports)
    .where(eq(fileReports.id, Number(result[0].insertId)))
    .limit(1);
  return rows[0];
}

export async function listFileReports(appId: number, hwid?: string | null, limit = 20) {
  const db = await getDb();
  if (!db) throw notFound("Database unavailable");
  const conditions = [eq(fileReports.appId, appId)];
  if (hwid?.trim()) conditions.push(eq(fileReports.hwid, hwid.trim().slice(0, 128)));
  return db
    .select()
    .from(fileReports)
    .where(and(...conditions))
    .orderBy(desc(fileReports.createdAt))
    .limit(Math.min(Math.max(limit, 1), 100));
}

export function compareReport(report: FileReport, tree: FileTree) {
  const expected = flattenTree(tree.root).map(node => node.path);
  const reported = new Set(
    ((report.filesJson ?? []) as Array<Record<string, unknown>>).map(entry => cleanPath(String(entry.path ?? "")))
  );
  const expectedSet = new Set(expected);
  return {
    expected: expected.length,
    reported: reported.size,
    matched: expected.filter(path => reported.has(path)).length,
    missing: expected.filter(path => !reported.has(path)).slice(0, 200),
    extra: Array.from(reported)
      .filter(path => !expectedSet.has(path))
      .slice(0, 200),
  };
}
