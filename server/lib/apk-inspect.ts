import crypto from "node:crypto";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export const APK_LIMITS = {
  maxBytes: 32 * 1024 * 1024,
  commandTimeoutMs: 30_000,
  maxOutputBytes: 2 * 1024 * 1024,
} as const;

export type ApkInspection = {
  packageName: string;
  versionCode: number | null;
  versionName: string | null;
  apkCertSha256: string;
  apkSha256: string;
  sizeBytes: number;
};

export class ApkInspectionError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ApkInspectionError";
    this.code = code;
  }
}

function sha256(value: Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function decodeApkBase64(value: unknown): Buffer {
  const raw = String(value ?? "").trim();
  if (!raw) throw new ApkInspectionError("apk_missing", "apkBase64 is required");
  const withoutPrefix = raw.startsWith("data:") ? raw.slice(raw.indexOf(",") + 1) : raw;
  if (!/^[A-Za-z0-9+/=\s]+$/.test(withoutPrefix)) {
    throw new ApkInspectionError("apk_base64_invalid", "apkBase64 is not valid base64");
  }
  const buffer = Buffer.from(withoutPrefix.replace(/\s+/g, ""), "base64");
  if (buffer.length < 4 || buffer[0] !== 0x50 || buffer[1] !== 0x4b) {
    throw new ApkInspectionError("apk_not_zip", "The uploaded file is not an APK/ZIP archive");
  }
  if (buffer.length > APK_LIMITS.maxBytes) {
    throw new ApkInspectionError(
      "apk_too_large",
      `APK exceeds the ${Math.floor(APK_LIMITS.maxBytes / (1024 * 1024))} MB upload limit`
    );
  }
  return buffer;
}

async function exists(candidate: string): Promise<boolean> {
  try {
    await fs.access(candidate);
    return true;
  } catch {
    return false;
  }
}

async function resolveTool(name: "apksigner" | "aapt"): Promise<string> {
  const envName = name === "apksigner" ? "APKSIGNER_PATH" : "AAPT_PATH";
  const explicit = process.env[envName];
  if (explicit && (await exists(explicit))) return explicit;

  const roots = [
    process.env.ANDROID_BUILD_TOOLS,
    process.env.ANDROID_HOME ? path.join(process.env.ANDROID_HOME, "build-tools", "29.0.3") : null,
    process.env.ANDROID_SDK_ROOT
      ? path.join(process.env.ANDROID_SDK_ROOT, "build-tools", "29.0.3")
      : null,
    "/usr/lib/android-sdk/build-tools/29.0.3",
    "/opt/android-sdk/build-tools/29.0.3",
  ].filter((value): value is string => Boolean(value));
  for (const root of roots) {
    const candidate = path.join(root, name);
    if (await exists(candidate)) return candidate;
  }
  // Last resort: rely on PATH. execFile will fail with a clear error if absent.
  return name;
}

function parseCertSha256(output: string): string {
  const matches = [...output.matchAll(/certificate SHA-256 digest:\s*([0-9a-fA-F:]+)/g)];
  if (matches.length === 0) {
    throw new ApkInspectionError(
      "apk_cert_missing",
      "apksigner did not report a signing certificate SHA-256 digest"
    );
  }
  const normalized = matches[0][1].replace(/:/g, "").toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(normalized)) {
    throw new ApkInspectionError("apk_cert_invalid", "Signing certificate digest is malformed");
  }
  return normalized;
}

function parseBadging(output: string): {
  packageName: string;
  versionCode: number | null;
  versionName: string | null;
} {
  const packageLine = output.split(/\r?\n/).find(line => line.startsWith("package:"));
  if (!packageLine) {
    throw new ApkInspectionError("apk_badging_missing", "aapt did not report a package line");
  }
  const name = /name='([^']+)'/.exec(packageLine)?.[1] ?? "";
  if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(name)) {
    throw new ApkInspectionError("apk_package_invalid", "APK package name is invalid");
  }
  const versionCodeRaw = /versionCode='([^']*)'/.exec(packageLine)?.[1] ?? "";
  const versionCodeNumber = Number(versionCodeRaw);
  const versionCode = Number.isFinite(versionCodeNumber) ? Math.trunc(versionCodeNumber) : null;
  const versionNameRaw = /versionName='([^']*)'/.exec(packageLine)?.[1] ?? "";
  const versionName = versionNameRaw.trim() || null;
  return { packageName: name, versionCode, versionName };
}

/**
 * Inspects an uploaded APK without executing it. Only apksigner and aapt are
 * invoked; the file is written to a private temporary directory and removed in
 * a finally block.
 */
export async function inspectApk(apkBase64: unknown): Promise<ApkInspection> {
  const buffer = decodeApkBase64(apkBase64);
  const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "cp-apk-"));
  const apkPath = path.join(tempDir, "upload.apk");
  try {
    await fs.writeFile(apkPath, buffer, { mode: 0o600 });
    const apksigner = await resolveTool("apksigner");
    const aapt = await resolveTool("aapt");

    let signerOutput: string;
    try {
      const result = await execFileAsync(apksigner, ["verify", "--print-certs", apkPath], {
        timeout: APK_LIMITS.commandTimeoutMs,
        maxBuffer: APK_LIMITS.maxOutputBytes,
      });
      signerOutput = `${result.stdout}\n${result.stderr}`;
    } catch (error) {
      const detail =
        typeof error === "object" && error && "stderr" in error
          ? String((error as { stderr?: unknown }).stderr ?? "")
          : "";
      throw new ApkInspectionError(
        "apk_signature_invalid",
        `apksigner rejected the APK${detail ? `: ${detail.slice(0, 300)}` : ""}`
      );
    }

    let badgingOutput: string;
    try {
      const result = await execFileAsync(aapt, ["dump", "badging", apkPath], {
        timeout: APK_LIMITS.commandTimeoutMs,
        maxBuffer: APK_LIMITS.maxOutputBytes,
      });
      badgingOutput = result.stdout;
    } catch {
      throw new ApkInspectionError("apk_badging_failed", "aapt could not read the APK manifest");
    }

    const badging = parseBadging(badgingOutput);
    return {
      ...badging,
      apkCertSha256: parseCertSha256(signerOutput),
      apkSha256: sha256(buffer),
      sizeBytes: buffer.length,
    };
  } finally {
    await fs.rm(tempDir, { recursive: true, force: true }).catch(() => undefined);
  }
}
