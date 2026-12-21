import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  ManifestEntrySchema,
  PROTOCOL_LIMITS,
  type ManifestEntry,
} from "@token-bank/protocol";
import * as tar from "tar";
import { CliCoreError, ensureDir0700 } from "./config.js";
import type { DiffInspection, PackOptions, PackedWorkspace, SecretMatch } from "./contracts.js";

const SECRET_REGEX_RULES: ReadonlyArray<{ rule: string; regex: RegExp }> = [
  { rule: "openai_api_key", regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}\b/ },
  { rule: "aws_access_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { rule: "github_pat", regex: /\bghp_[A-Za-z0-9_]{20,}\b/ },
  { rule: "github_fine_grained_pat", regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  {
    rule: "jwt_token",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  },
  { rule: "pem_private_key", regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
];

const EXCLUDED_DIR_SEGMENTS = new Set([".git", "node_modules", "dist", ".token-bank"]);

const SENSITIVE_DIR_SEGMENTS = new Set([".git", ".husky", ".codex", ".claude", ".vscode"]);
const SENSITIVE_BASENAMES = new Set(["package.json", ".envrc", "Makefile", "AGENTS.md", "CLAUDE.md"]);

export function computeTreeSha256(
  entries: ReadonlyArray<{ path: string; size: number; sha256: string }>,
): string {
  const sorted = [...entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const hash = createHash("sha256");
  hash.update("tb-tree-v1\0");
  for (const entry of sorted) {
    hash.update(`${entry.path}\0${entry.size}\0${entry.sha256}\n`);
  }
  return hash.digest("hex");
}

function toPosixRelPath(relPath: string): string {
  return relPath.split(path.sep).join("/");
}

function isHardExcludedPath(relPosixPath: string): boolean {
  const segments = relPosixPath.split("/");
  for (const seg of segments) {
    if (EXCLUDED_DIR_SEGMENTS.has(seg)) {
      return true;
    }
  }
  const base = segments[segments.length - 1] ?? "";
  if (base === ".env" || base.startsWith(".env.")) {
    return true;
  }
  if (base.endsWith(".pem") || base.endsWith(".key") || base.endsWith(".p12")) {
    return true;
  }
  if (base.startsWith("id_rsa") || base.startsWith("id_ed25519")) {
    return true;
  }
  return false;
}

function isLfsPointerStub(buf: Buffer): boolean {
  if (buf.length === 0 || buf.length > 1024 || buf.includes(0)) {
    return false;
  }
  const text = buf.toString("utf8");
  return (
    text.startsWith("version https://git-lfs.github.com/spec/v1\n") &&
    text.includes("\noid sha256:")
  );
}

function assertNoSymlinkInRelativePath(rootDir: string, relPosixPath: string): fs.Stats {
  const segments = relPosixPath.split("/");
  let current = rootDir;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    if (!seg || seg === "." || seg === "..") {
      throw new CliCoreError("UNSAFE_PATH", `Unsafe relative path segment in "${relPosixPath}"`);
    }
    current = path.join(current, seg);
    const lst = fs.lstatSync(current);
    if (lst.isSymbolicLink()) {
      throw new CliCoreError(
        "SYMLINK_REJECTED",
        `Symlinks are not allowed in workspace bundle: "${relPosixPath}"`,
      );
    }
    if (i < segments.length - 1 && !lst.isDirectory()) {
      throw new CliCoreError("NOT_A_DIRECTORY", `Expected directory component at "${current}"`);
    }
    if (i === segments.length - 1) {
      return lst;
    }
  }
  throw new CliCoreError("UNSAFE_PATH", `Invalid empty relative path "${relPosixPath}"`);
}

function isGitWorkingTree(cwd: string): boolean {
  const res = spawnSync("git", ["-C", cwd, "rev-parse", "--is-inside-work-tree"], {
    encoding: "utf8",
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
  });
  return res.status === 0 && res.stdout.trim() === "true";
}

function listGitTrackedFiles(cwd: string): Array<{ path: string; isGitlink: boolean; isSymlink: boolean }> {
  const out = execFileSync("git", ["-C", cwd, "ls-files", "--stage", "-z"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
  });
  const records = out.split("\0").filter((item) => item.length > 0);
  const seen = new Set<string>();
  const results: Array<{ path: string; isGitlink: boolean; isSymlink: boolean }> = [];

  for (const record of records) {
    const tabIdx = record.indexOf("\t");
    if (tabIdx === -1) {
      continue;
    }
    const meta = record.slice(0, tabIdx);
    const filePath = record.slice(tabIdx + 1);
    const mode = meta.split(" ")[0] ?? "";
    if (seen.has(filePath)) {
      continue;
    }
    seen.add(filePath);
    results.push({
      path: filePath,
      isGitlink: mode === "160000",
      isSymlink: mode === "120000",
    });
  }
  return results;
}

function listGitUntrackedFiles(cwd: string): string[] {
  const out = execFileSync("git", ["-C", cwd, "ls-files", "--others", "--exclude-standard", "-z"], {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
  });
  return out.split("\0").filter((item) => item.length > 0);
}

function collectIncludePathFiles(rootDir: string, includeRelPath: string, out: Set<string>): void {
  if (includeRelPath.includes("\0")) {
    throw new CliCoreError("UNSAFE_PATH", "Include path must not contain NUL byte");
  }
  const resolvedTarget = path.resolve(rootDir, includeRelPath);
  const relFromRoot = path.relative(rootDir, resolvedTarget);
  if (
    relFromRoot.length === 0 ||
    relFromRoot === "." ||
    relFromRoot.startsWith("..") ||
    path.isAbsolute(relFromRoot)
  ) {
    throw new CliCoreError(
      "UNSAFE_INCLUDE_PATH",
      `Include path escapes workspace root: "${includeRelPath}"`,
    );
  }
  const posixRel = toPosixRelPath(relFromRoot);
  if (isHardExcludedPath(posixRel)) {
    return;
  }
  const lst = assertNoSymlinkInRelativePath(rootDir, posixRel);
  if (lst.isFile()) {
    out.add(posixRel);
    return;
  }
  if (lst.isDirectory()) {
    const stack = [posixRel];
    while (stack.length > 0) {
      const currentRel = stack.pop();
      if (!currentRel) {
        continue;
      }
      const currentAbs = path.join(rootDir, ...currentRel.split("/"));
      const entries = fs.readdirSync(currentAbs, { withFileTypes: true });
      for (const entry of entries) {
        const childRel = `${currentRel}/${entry.name}`;
        if (isHardExcludedPath(childRel)) {
          continue;
        }
        const childLst = fs.lstatSync(path.join(rootDir, ...childRel.split("/")));
        if (childLst.isSymbolicLink()) {
          throw new CliCoreError(
            "SYMLINK_REJECTED",
            `Symlinks are not allowed in workspace bundle: "${childRel}"`,
          );
        }
        if (childLst.isDirectory()) {
          stack.push(childRel);
        } else if (childLst.isFile()) {
          out.add(childRel);
        }
      }
    }
  }
}

function scanBufferForSecrets(relPath: string, content: Buffer): SecretMatch[] {
  if (content.includes(0)) {
    return [];
  }
  const matches: SecretMatch[] = [];
  const lines = content.toString("utf8").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineText = lines[i] ?? "";
    for (const { rule, regex } of SECRET_REGEX_RULES) {
      if (regex.test(lineText)) {
        matches.push({ path: relPath, rule, line: i + 1 });
      }
    }
  }
  return matches;
}

function collectPackCandidates(opts: {
  cwd: string;
  includeUntracked: boolean;
  includePaths?: string[];
}): string[] {
  const rootDir = path.resolve(opts.cwd);
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new CliCoreError("INVALID_CWD", `Workspace directory does not exist: ${rootDir}`);
  }

  const candidates = new Set<string>();
  const inGit = isGitWorkingTree(rootDir);

  if (inGit) {
    for (const tracked of listGitTrackedFiles(rootDir)) {
      if (tracked.isGitlink) {
        continue;
      }
      if (isHardExcludedPath(tracked.path)) {
        continue;
      }
      if (tracked.isSymlink) {
        throw new CliCoreError(
          "SYMLINK_REJECTED",
          `Symlinks are not allowed in workspace bundle: "${tracked.path}"`,
        );
      }
      candidates.add(tracked.path);
    }
    if (opts.includeUntracked) {
      for (const untracked of listGitUntrackedFiles(rootDir)) {
        if (!isHardExcludedPath(untracked)) {
          candidates.add(untracked);
        }
      }
    }
  } else if (!opts.includePaths || opts.includePaths.length === 0) {
    throw new CliCoreError(
      "NOT_A_GIT_REPO",
      `Directory "${rootDir}" is not a Git repository; pass explicit includePaths`,
    );
  }

  if (opts.includePaths) {
    for (const inc of opts.includePaths) {
      collectIncludePathFiles(rootDir, inc, candidates);
    }
  }

  return [...candidates].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function clampArchiveMode(mode: number): number {
  return (mode & 0o100) !== 0 ? 0o755 : 0o644;
}

export function computeLocalTrackedTreeSha256(cwd: string): string {
  const rootDir = path.resolve(cwd);
  const candidates = collectPackCandidates({ cwd: rootDir, includeUntracked: false });
  const entries: Array<{ path: string; size: number; sha256: string }> = [];

  for (const relPath of candidates) {
    let lst: fs.Stats;
    try {
      lst = assertNoSymlinkInRelativePath(rootDir, relPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw err;
    }
    if (!lst.isFile()) {
      continue;
    }
    const absPath = path.join(rootDir, ...relPath.split("/"));
    const content = fs.readFileSync(absPath);
    if (isLfsPointerStub(content)) {
      continue;
    }
    entries.push({
      path: relPath,
      size: content.length,
      sha256: createHash("sha256").update(content).digest("hex"),
    });
  }

  return computeTreeSha256(entries);
}

export async function packWorkspaceSnapshot(opts: PackOptions): Promise<PackedWorkspace> {
  const rootDir = path.resolve(opts.cwd);
  const candidates = collectPackCandidates({
    cwd: rootDir,
    includeUntracked: opts.includeUntracked === true,
    includePaths: opts.includePaths,
  });

  const manifest: ManifestEntry[] = [];
  const packedFiles: Array<{ path: string; mode: number; content: Buffer }> = [];
  const lowerSeen = new Set<string>();
  const secretWarnings: SecretMatch[] = [];
  let uncompressedBytes = 0;

  for (const relPath of candidates) {
    let lst: fs.Stats;
    try {
      lst = assertNoSymlinkInRelativePath(rootDir, relPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw err;
    }
    if (!lst.isFile()) {
      continue;
    }

    const absPath = path.join(rootDir, ...relPath.split("/"));
    if (lst.size > PROTOCOL_LIMITS.maxSingleFileBytes) {
      throw new CliCoreError(
        "FILE_TOO_LARGE",
        `File "${relPath}" (${lst.size} bytes) exceeds ${PROTOCOL_LIMITS.maxSingleFileBytes} byte limit`,
      );
    }

    const content = fs.readFileSync(absPath);
    if (content.length > PROTOCOL_LIMITS.maxSingleFileBytes) {
      throw new CliCoreError(
        "FILE_TOO_LARGE",
        `File "${relPath}" (${content.length} bytes) exceeds ${PROTOCOL_LIMITS.maxSingleFileBytes} byte limit`,
      );
    }
    if (isLfsPointerStub(content)) {
      continue;
    }

    const lowerPath = relPath.toLowerCase();
    if (lowerSeen.has(lowerPath)) {
      throw new CliCoreError(
        "CASE_COLLISION",
        `Case-insensitive path collision detected for "${relPath}"`,
      );
    }
    lowerSeen.add(lowerPath);

    if (manifest.length >= PROTOCOL_LIMITS.maxArchiveFiles) {
      throw new CliCoreError(
        "TOO_MANY_FILES",
        `Archive exceeds maximum ${PROTOCOL_LIMITS.maxArchiveFiles} files`,
      );
    }

    uncompressedBytes += content.length;
    if (uncompressedBytes > PROTOCOL_LIMITS.maxUncompressedArchiveBytes) {
      throw new CliCoreError(
        "ARCHIVE_UNCOMPRESSED_LIMIT",
        `Uncompressed workspace exceeds ${PROTOCOL_LIMITS.maxUncompressedArchiveBytes} bytes`,
      );
    }

    secretWarnings.push(...scanBufferForSecrets(relPath, content));

    const mode = clampArchiveMode(lst.mode);
    const entry = ManifestEntrySchema.parse({
      path: relPath,
      mode,
      size: content.length,
      sha256: createHash("sha256").update(content).digest("hex"),
    });
    manifest.push(entry);
    packedFiles.push({ path: relPath, mode, content });
  }

  if (secretWarnings.length > 0 && opts.allowSuspectMatch !== true) {
    const first = secretWarnings[0];
    throw new CliCoreError(
      "SECRET_DETECTED",
      `Potential secret detected in ${first?.path ?? "workspace"} (${first?.rule ?? "secret"} at line ${first?.line ?? 1}). Remove the secret or pass allowSuspectMatch to override.`,
    );
  }

  // Stream exact in-memory scanned buffers into tar.Pack so disk mutations (TOCTOU) or '@' filenames cannot alter archive contents.
  const chunks: Buffer[] = [];
  const packStream = new tar.Pack({
    gzip: true,
    portable: true,
    mtime: new Date(0),
  });
  const packDone = new Promise<void>((resolve, reject) => {
    packStream.on("data", (chunk: Buffer | Uint8Array) => {
      chunks.push(Buffer.from(chunk));
    });
    packStream.on("end", resolve);
    packStream.on("error", reject);
  });
  for (const item of packedFiles) {
    const tarEntry = new tar.ReadEntry(
      new tar.Header({
        path: item.path,
        type: "File",
        mode: item.mode,
        size: item.content.length,
        mtime: new Date(0),
      }),
    );
    packStream.add(tarEntry);
    tarEntry.end(item.content);
  }
  packStream.end();
  await packDone;

  const archiveTarGz = Buffer.concat(chunks);
  if (archiveTarGz.length > PROTOCOL_LIMITS.maxCompressedArchiveBytes) {
    throw new CliCoreError(
      "ARCHIVE_COMPRESSED_LIMIT",
      `Compressed archive (${archiveTarGz.length} bytes) exceeds ${PROTOCOL_LIMITS.maxCompressedArchiveBytes} byte limit`,
    );
  }

  const treeSha256 = computeTreeSha256(manifest);
  return {
    manifest,
    archiveTarGz,
    archiveBytes: archiveTarGz.length,
    uncompressedBytes,
    fileCount: manifest.length,
    treeSha256,
    secretWarnings,
  };
}

function validateArchiveEntryPath(rawPath: string, entryType: string): string {
  if (rawPath.length === 0) {
    throw new CliCoreError("ARCHIVE_UNSAFE_PATH", "Archive entry has empty path");
  }
  if (rawPath.includes("\0")) {
    throw new CliCoreError("ARCHIVE_UNSAFE_PATH", "Archive entry path contains NUL byte");
  }
  if (rawPath.includes("\\")) {
    throw new CliCoreError("ARCHIVE_UNSAFE_PATH", `Archive entry path contains backslash: ${rawPath}`);
  }
  if (rawPath.startsWith("/") || /^[A-Za-z]:/.test(rawPath)) {
    throw new CliCoreError("ARCHIVE_ABSOLUTE_PATH", `Archive entry uses absolute path: ${rawPath}`);
  }
  if (rawPath.includes("//")) {
    throw new CliCoreError("ARCHIVE_UNSAFE_PATH", `Archive entry contains empty segment: ${rawPath}`);
  }

  const normalized = entryType === "Directory" ? rawPath.replace(/\/+$/, "") : rawPath;
  if (entryType === "File" && rawPath.endsWith("/")) {
    throw new CliCoreError("ARCHIVE_UNSAFE_PATH", `File entry must not end with slash: ${rawPath}`);
  }
  if (normalized.length === 0) {
    throw new CliCoreError("ARCHIVE_UNSAFE_PATH", `Unsafe directory entry path: ${rawPath}`);
  }

  const segments = normalized.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      throw new CliCoreError("ARCHIVE_PATH_TRAVERSAL", `Unsafe path segment "${seg}" in ${rawPath}`);
    }
    if (seg.toLowerCase() === ".git") {
      throw new CliCoreError("ARCHIVE_GIT_PATH", `Archive contains forbidden .git path: ${rawPath}`);
    }
  }
  return normalized;
}

async function runTarParserPass(
  archiveTarGz: Buffer,
  onEntry: (entry: tar.ReadEntry) => Promise<void> | void,
): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    let settled = false;
    let pendingChain = Promise.resolve();

    const fail = (err: unknown): void => {
      if (!settled) {
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    };

    const parser = new tar.Parser({
      strict: true,
      maxDecompressionRatio: 1000,
      onReadEntry(entry) {
        pendingChain = pendingChain
          .then(() => onEntry(entry))
          .catch((err) => {
            entry.resume();
            parser.abort(err instanceof Error ? err : new Error(String(err)));
            fail(err);
          });
      },
      ondone() {
        pendingChain
          .then(() => {
            if (!settled) {
              settled = true;
              resolve();
            }
          })
          .catch(fail);
      },
    });

    parser.on("warn", (code, message) => {
      fail(new CliCoreError("ARCHIVE_TAR_WARNING", `${code}: ${message}`));
    });
    parser.on("error", fail);
    parser.end(archiveTarGz);
  });
}

function ensureQuarantineSubdir(quarantineRoot: string, relDirPath: string): string {
  const segments = relDirPath.split("/").filter((s) => s.length > 0);
  let current = quarantineRoot;
  for (const seg of segments) {
    current = path.join(current, seg);
    let lst: fs.Stats | undefined;
    try {
      lst = fs.lstatSync(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        throw err;
      }
    }
    if (lst === undefined) {
      fs.mkdirSync(current, { mode: 0o700 });
      if (process.platform !== "win32") {
        fs.chmodSync(current, 0o700);
      }
    } else if (lst.isSymbolicLink()) {
      throw new CliCoreError("SYMLINK_REJECTED", `Symlink encountered at ${current}`);
    } else if (!lst.isDirectory()) {
      throw new CliCoreError("ARCHIVE_PATH_CONFLICT", `Path conflict at directory ${current}`);
    }
  }
  return current;
}

export async function validateAndExtractArchive(params: {
  archiveTarGz: Buffer;
  expectedManifest: ManifestEntry[];
  quarantineDir: string;
}): Promise<{ fileCount: number; totalBytes: number }> {
  if (params.archiveTarGz.length > PROTOCOL_LIMITS.maxCompressedArchiveBytes) {
    throw new CliCoreError(
      "ARCHIVE_COMPRESSED_LIMIT",
      `Compressed archive exceeds ${PROTOCOL_LIMITS.maxCompressedArchiveBytes} bytes`,
    );
  }

  const expectedMap = new Map<string, ManifestEntry>();
  const expectedLowerSet = new Set<string>();
  for (const item of params.expectedManifest) {
    const validated = ManifestEntrySchema.parse(item);
    const lower = validated.path.toLowerCase();
    if (expectedLowerSet.has(lower)) {
      throw new CliCoreError(
        "MANIFEST_CASE_COLLISION",
        `Expected manifest has case-insensitive duplicate: ${validated.path}`,
      );
    }
    expectedLowerSet.add(lower);
    expectedMap.set(validated.path, validated);
  }

  // Pass 1: Strict archive header & metadata validation using tar.t / tar.Parser before touching disk.
  const archiveFiles = new Map<string, { size: number }>();
  const seenLowerFiles = new Set<string>();
  const seenLowerDirs = new Map<string, string>();
  let totalHeaderBytes = 0;

  const registerDirPrefixes = (relPath: string, includeSelf: boolean): void => {
    const segs = relPath.split("/");
    const limit = includeSelf ? segs.length : segs.length - 1;
    for (let i = 1; i <= limit; i += 1) {
      const prefix = segs.slice(0, i).join("/");
      const prefixLower = prefix.toLowerCase();
      if (seenLowerFiles.has(prefixLower)) {
        throw new CliCoreError(
          "ARCHIVE_CASE_COLLISION",
          `Directory path "${prefix}" collides with file path`,
        );
      }
      const existingDir = seenLowerDirs.get(prefixLower);
      if (existingDir !== undefined && existingDir !== prefix) {
        throw new CliCoreError(
          "ARCHIVE_CASE_COLLISION",
          `Case-insensitive directory collision: "${prefix}" vs "${existingDir}"`,
        );
      }
      seenLowerDirs.set(prefixLower, prefix);
    }
  };

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const fail = (err: unknown): void => {
      if (!settled) {
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    };

    const listParser = tar.t({
      strict: true,
      maxDecompressionRatio: 1000,
      onReadEntry(entry) {
        try {
          if (entry.type !== "File" && entry.type !== "Directory") {
            throw new CliCoreError(
              "ARCHIVE_FORBIDDEN_ENTRY_TYPE",
              `Unsupported tar entry type "${entry.type}" for "${entry.path}"`,
            );
          }
          if (entry.linkpath && entry.linkpath.length > 0) {
            throw new CliCoreError(
              "ARCHIVE_LINKPATH_FORBIDDEN",
              `Archive entry "${entry.path}" carries unexpected linkpath`,
            );
          }
          const normalized = validateArchiveEntryPath(entry.path, entry.type);
          const lower = normalized.toLowerCase();

          if (entry.type === "Directory") {
            registerDirPrefixes(normalized, true);
            return;
          }

          if (seenLowerFiles.has(lower) || seenLowerDirs.has(lower)) {
            throw new CliCoreError(
              "ARCHIVE_CASE_COLLISION",
              `Case-insensitive path collision in archive: ${normalized}`,
            );
          }
          registerDirPrefixes(normalized, false);
          seenLowerFiles.add(lower);

          if (archiveFiles.size >= PROTOCOL_LIMITS.maxArchiveFiles) {
            throw new CliCoreError(
              "ARCHIVE_TOO_MANY_FILES",
              `Archive exceeds maximum ${PROTOCOL_LIMITS.maxArchiveFiles} files`,
            );
          }
          if (!Number.isSafeInteger(entry.size) || entry.size < 0) {
            throw new CliCoreError("ARCHIVE_INVALID_SIZE", `Invalid entry size for ${normalized}`);
          }
          if (entry.size > PROTOCOL_LIMITS.maxSingleFileBytes) {
            throw new CliCoreError(
              "ARCHIVE_FILE_TOO_LARGE",
              `Archive file "${normalized}" exceeds ${PROTOCOL_LIMITS.maxSingleFileBytes} bytes`,
            );
          }
          totalHeaderBytes += entry.size;
          if (totalHeaderBytes > PROTOCOL_LIMITS.maxUncompressedArchiveBytes) {
            throw new CliCoreError(
              "ARCHIVE_UNCOMPRESSED_LIMIT",
              `Uncompressed archive size exceeds ${PROTOCOL_LIMITS.maxUncompressedArchiveBytes} bytes`,
            );
          }
          archiveFiles.set(normalized, { size: entry.size });
        } catch (err) {
          listParser.abort(err instanceof Error ? err : new Error(String(err)));
          fail(err);
        }
      },
      ondone() {
        if (!settled) {
          settled = true;
          resolve();
        }
      },
    });

    listParser.on("warn", (code, message) => {
      fail(new CliCoreError("ARCHIVE_TAR_WARNING", `${code}: ${message}`));
    });
    listParser.on("error", fail);
    listParser.end(params.archiveTarGz);
  });

  if (archiveFiles.size !== expectedMap.size) {
    throw new CliCoreError(
      "MANIFEST_MISMATCH",
      `Archive file count (${archiveFiles.size}) does not match expected manifest (${expectedMap.size})`,
    );
  }
  for (const [filePath, expectedEntry] of expectedMap.entries()) {
    const actual = archiveFiles.get(filePath);
    if (!actual) {
      throw new CliCoreError("MANIFEST_MISMATCH", `Missing file in archive: ${filePath}`);
    }
    if (actual.size !== expectedEntry.size) {
      throw new CliCoreError(
        "MANIFEST_MISMATCH",
        `File size mismatch for "${filePath}": archive=${actual.size}, manifest=${expectedEntry.size}`,
      );
    }
  }

  // Pass 2: Extract manually into 0700 quarantineDir clamping modes and verifying SHA-256.
  const quarantineRoot = ensureDir0700(params.quarantineDir);
  const existingEntries = fs.readdirSync(quarantineRoot);
  if (existingEntries.length > 0) {
    throw new CliCoreError(
      "QUARANTINE_NOT_EMPTY",
      `Quarantine directory must be empty before extraction: ${quarantineRoot}`,
    );
  }

  let totalBytes = 0;
  let extractedCount = 0;
  const verifiedFiles = new Set<string>();

  try {
    await runTarParserPass(params.archiveTarGz, async (entry) => {
      if (entry.type !== "File" && entry.type !== "Directory") {
        throw new CliCoreError(
          "ARCHIVE_FORBIDDEN_ENTRY_TYPE",
          `Unsupported tar entry type "${entry.type}"`,
        );
      }
      const normalized = validateArchiveEntryPath(entry.path, entry.type);

      if (entry.type === "Directory") {
        ensureQuarantineSubdir(quarantineRoot, normalized);
        entry.resume();
        return;
      }

      const expected = expectedMap.get(normalized);
      if (!expected) {
        throw new CliCoreError("MANIFEST_MISMATCH", `Unexpected file in archive: ${normalized}`);
      }

      const chunks: Buffer[] = [];
      let entryBytes = 0;
      for await (const chunk of entry) {
        const buf = Buffer.from(chunk);
        entryBytes += buf.length;
        if (entryBytes > PROTOCOL_LIMITS.maxSingleFileBytes || entryBytes > expected.size) {
          throw new CliCoreError(
            "ARCHIVE_SIZE_VIOLATION",
            `Actual stream size for "${normalized}" exceeded declared size`,
          );
        }
        totalBytes += buf.length;
        if (totalBytes > PROTOCOL_LIMITS.maxUncompressedArchiveBytes) {
          throw new CliCoreError(
            "ARCHIVE_UNCOMPRESSED_LIMIT",
            `Uncompressed total bytes exceeded ${PROTOCOL_LIMITS.maxUncompressedArchiveBytes}`,
          );
        }
        chunks.push(buf);
      }

      const fileBytes = Buffer.concat(chunks);
      if (fileBytes.length !== expected.size) {
        throw new CliCoreError(
          "MANIFEST_MISMATCH",
          `Extracted size mismatch for "${normalized}": got ${fileBytes.length}, expected ${expected.size}`,
        );
      }

      const actualSha = createHash("sha256").update(fileBytes).digest("hex");
      if (actualSha !== expected.sha256) {
        throw new CliCoreError(
          "MANIFEST_HASH_MISMATCH",
          `SHA-256 mismatch for "${normalized}": got ${actualSha}, expected ${expected.sha256}`,
        );
      }

      const parentRel = path.posix.dirname(normalized);
      const parentAbs =
        parentRel === "." ? quarantineRoot : ensureQuarantineSubdir(quarantineRoot, parentRel);
      const destPath = path.join(parentAbs, path.posix.basename(normalized));
      const clampedMode = clampArchiveMode(entry.mode ?? expected.mode);

      let fd: number | undefined;
      try {
        fd = fs.openSync(
          destPath,
          fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
          clampedMode,
        );
        let written = 0;
        while (written < fileBytes.length) {
          written += fs.writeSync(fd, fileBytes, written, fileBytes.length - written);
        }
      } finally {
        if (fd !== undefined) {
          fs.closeSync(fd);
        }
      }
      if (process.platform !== "win32") {
        fs.chmodSync(destPath, clampedMode);
      }

      verifiedFiles.add(normalized);
      extractedCount += 1;
    });

    if (verifiedFiles.size !== expectedMap.size) {
      throw new CliCoreError(
        "MANIFEST_MISMATCH",
        `Extracted ${verifiedFiles.size} files, expected ${expectedMap.size}`,
      );
    }

    return { fileCount: extractedCount, totalBytes };
  } catch (err) {
    for (const child of fs.readdirSync(quarantineRoot)) {
      fs.rmSync(path.join(quarantineRoot, child), { recursive: true, force: true });
    }
    throw err;
  }
}

export function escapeAnsi(input: string): string {
  // Strip ANSI OSC, DCS/SOS/PM/APC, CSI (7-bit and 8-bit), ESC sequences, CR, and C0/C1 controls (keep \n and \t).
  return input
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "")
    .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
    .replace(/\x1b[PX^_][^\x1b]*\x1b\\/g, "")
    .replace(/(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]/g, "")
    .replace(/\x1b[@-Z\\-_]/g, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "");
}

function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"') || !trimmed.endsWith('"')) {
    return trimmed;
  }
  return trimmed
    .slice(1, -1)
    .replace(/\\"/g, '"')
    .replace(/\\\\/g, "\\")
    .replace(/\\t/g, "\t")
    .replace(/\\n/g, "\n");
}

function stripGitPrefix(rawPath: string): string {
  const unquoted = unquoteGitPath(rawPath);
  if (unquoted === "/dev/null") {
    return unquoted;
  }
  if (unquoted.startsWith("a/") || unquoted.startsWith("b/")) {
    return unquoted.slice(2);
  }
  return unquoted;
}

function parseDiffGitHeaderPaths(line: string): [string, string] | null {
  const rest = line.slice("diff --git ".length);
  const quotedMatch = /^("(?:[^"\\]|\\.)+")\s+("(?:[^"\\]|\\.)+")$/.exec(rest);
  if (quotedMatch && quotedMatch[1] && quotedMatch[2]) {
    return [stripGitPrefix(quotedMatch[1]), stripGitPrefix(quotedMatch[2])];
  }
  const tokens: string[] = [];
  let current = "";
  let inQuotes = false;
  let escaped = false;
  for (let i = 0; i < rest.length; i += 1) {
    const ch = rest[i]!;
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inQuotes) {
      current += ch;
      escaped = true;
      continue;
    }
    if (ch === '"') {
      current += ch;
      inQuotes = !inQuotes;
      continue;
    }
    if (ch === " " && !inQuotes) {
      if (current.length > 0) {
        tokens.push(current);
        current = "";
      }
      continue;
    }
    current += ch;
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  if (tokens.length === 2 && tokens[0] && tokens[1]) {
    return [stripGitPrefix(tokens[0]), stripGitPrefix(tokens[1])];
  }
  // Fallback for unquoted paths containing spaces: split on " b/" boundary
  const bMarker = rest.indexOf(" b/");
  if (rest.startsWith("a/") && bMarker > 2) {
    return [rest.slice(2, bMarker), rest.slice(bMarker + 3)];
  }
  return null;
}

export function isSensitiveRepoPath(relPath: string): boolean {
  const normalized = relPath.replace(/\\/g, "/");
  const segments = normalized.split("/");
  for (const seg of segments) {
    if (SENSITIVE_DIR_SEGMENTS.has(seg) || seg.toLowerCase() === ".git") {
      return true;
    }
  }
  if (normalized === ".github/workflows" || normalized.startsWith(".github/workflows/")) {
    return true;
  }
  const base = segments[segments.length - 1] ?? "";
  return SENSITIVE_BASENAMES.has(base);
}

function addUnique(target: string[], item: string): void {
  if (item && item !== "/dev/null" && !target.includes(item)) {
    target.push(item);
  }
}

const HUNK_HEADER_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;

function parseHunkCounts(line: string): { oldCount: number; newCount: number } | null {
  const m = HUNK_HEADER_RE.exec(line);
  if (!m) {
    return null;
  }
  const oldCount = m[2] !== undefined ? Number(m[2]) : 1;
  const newCount = m[4] !== undefined ? Number(m[4]) : 1;
  return {
    oldCount: Number.isFinite(oldCount) ? oldCount : 0,
    newCount: Number.isFinite(newCount) ? newCount : 0,
  };
}

export function inspectPatchForBorrower(patchDiff: string): DiffInspection {
  const binaryFiles: string[] = [];
  const symlinks: string[] = [];
  const modeChanges: string[] = [];
  const deletedFiles: string[] = [];
  const sensitivePaths: string[] = [];

  const lines = patchDiff.split(/\r?\n/);
  let currentA = "";
  let currentB = "";
  let remainingOld = 0;
  let remainingNew = 0;

  const recordPaths = (aPath: string, bPath: string): void => {
    for (const p of [aPath, bPath]) {
      if (p && p !== "/dev/null" && isSensitiveRepoPath(p)) {
        addUnique(sensitivePaths, p);
      }
    }
  };

  for (const line of lines) {
    if (remainingOld > 0 || remainingNew > 0) {
      if (line.startsWith("-")) {
        remainingOld = Math.max(0, remainingOld - 1);
        continue;
      }
      if (line.startsWith("+")) {
        remainingNew = Math.max(0, remainingNew - 1);
        continue;
      }
      if (line.startsWith(" ") || line === "") {
        remainingOld = Math.max(0, remainingOld - 1);
        remainingNew = Math.max(0, remainingNew - 1);
        continue;
      }
      if (line.startsWith("\\")) {
        continue;
      }
      remainingOld = 0;
      remainingNew = 0;
    }

    if (line.startsWith("diff --git ")) {
      const parsed = parseDiffGitHeaderPaths(line);
      currentA = parsed?.[0] ?? "";
      currentB = parsed?.[1] ?? "";
      recordPaths(currentA, currentB);
      continue;
    }

    if (line.startsWith("@@ ")) {
      const counts = parseHunkCounts(line);
      if (counts) {
        remainingOld = counts.oldCount;
        remainingNew = counts.newCount;
      }
      continue;
    }

    if (line.startsWith("--- ")) {
      const p = stripGitPrefix(line.slice(4));
      if (p !== "/dev/null") {
        currentA = p;
        recordPaths(currentA, "");
      } else {
        currentA = "/dev/null";
      }
      continue;
    }

    if (line.startsWith("+++ ")) {
      const p = stripGitPrefix(line.slice(4));
      if (p === "/dev/null") {
        addUnique(deletedFiles, currentA);
      } else {
        currentB = p;
        recordPaths("", currentB);
      }
      continue;
    }

    if (line.startsWith("rename from ") || line.startsWith("copy from ")) {
      const p = unquoteGitPath(line.slice(line.indexOf(" from ") + 6));
      currentA = p;
      recordPaths(currentA, currentB);
      continue;
    }

    if (line.startsWith("rename to ") || line.startsWith("copy to ")) {
      const p = unquoteGitPath(line.slice(line.indexOf(" to ") + 4));
      currentB = p;
      recordPaths(currentA, currentB);
      continue;
    }

    const activePath = currentB && currentB !== "/dev/null" ? currentB : currentA;

    if (line === "GIT binary patch") {
      addUnique(binaryFiles, activePath);
      continue;
    }

    const binaryDifferMatch = /^Binary files (.+) and (.+) differ$/.exec(line);
    if (binaryDifferMatch) {
      const p1 = stripGitPrefix(binaryDifferMatch[1] ?? "");
      const p2 = stripGitPrefix(binaryDifferMatch[2] ?? "");
      addUnique(binaryFiles, p2 !== "/dev/null" ? p2 : p1);
      continue;
    }

    if (line.startsWith("deleted file mode ")) {
      const mode = line.slice("deleted file mode ".length).trim();
      addUnique(deletedFiles, currentA || activePath);
      if (mode === "120000") {
        addUnique(symlinks, currentA || activePath);
      }
      continue;
    }

    if (line.startsWith("new file mode ")) {
      const mode = line.slice("new file mode ".length).trim();
      if (mode === "120000") {
        addUnique(symlinks, activePath);
      }
      if (mode === "100755") {
        addUnique(modeChanges, activePath);
      }
      continue;
    }

    if (line.startsWith("old mode ") || line.startsWith("new mode ")) {
      const mode = line.split(" ").pop()?.trim() ?? "";
      addUnique(modeChanges, activePath);
      if (mode === "120000") {
        addUnique(symlinks, activePath);
      }
      continue;
    }

    const indexModeMatch = /^index [0-9a-f]+\.\.[0-9a-f]+ (\d+)$/.exec(line);
    if (indexModeMatch && indexModeMatch[1] === "120000") {
      addUnique(symlinks, activePath);
    }
  }

  return {
    binaryFiles,
    symlinks,
    modeChanges,
    deletedFiles,
    sensitivePaths,
    sanitizedDiff: escapeAnsi(patchDiff),
  };
}

function collectAllDiffPaths(patchDiff: string): string[] {
  const paths: string[] = [];
  const lines = patchDiff.split(/\r?\n/);
  let remainingOld = 0;
  let remainingNew = 0;
  for (const line of lines) {
    if (remainingOld > 0 || remainingNew > 0) {
      if (line.startsWith("-")) {
        remainingOld = Math.max(0, remainingOld - 1);
        continue;
      }
      if (line.startsWith("+")) {
        remainingNew = Math.max(0, remainingNew - 1);
        continue;
      }
      if (line.startsWith(" ") || line === "") {
        remainingOld = Math.max(0, remainingOld - 1);
        remainingNew = Math.max(0, remainingNew - 1);
        continue;
      }
      if (line.startsWith("\\")) {
        continue;
      }
      remainingOld = 0;
      remainingNew = 0;
    }

    if (line.startsWith("diff --git ")) {
      const parsed = parseDiffGitHeaderPaths(line);
      if (parsed) {
        addUnique(paths, parsed[0]);
        addUnique(paths, parsed[1]);
      }
      continue;
    }
    if (line.startsWith("@@ ")) {
      const counts = parseHunkCounts(line);
      if (counts) {
        remainingOld = counts.oldCount;
        remainingNew = counts.newCount;
      }
      continue;
    }
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      addUnique(paths, stripGitPrefix(line.slice(4)));
    } else if (line.startsWith("rename from ") || line.startsWith("copy from ")) {
      addUnique(paths, unquoteGitPath(line.slice(line.indexOf(" from ") + 6)));
    } else if (line.startsWith("rename to ") || line.startsWith("copy to ")) {
      addUnique(paths, unquoteGitPath(line.slice(line.indexOf(" to ") + 4)));
    }
  }
  return paths;
}

function runGitInspectApply(
  rootDir: string,
  patchDiff: string,
  gitEnv: NodeJS.ProcessEnv,
): {
  paths: string[];
  binaryFiles: string[];
  symlinks: string[];
  createdFiles: string[];
} {
  const numstatRes = spawnSync(
    "git",
    ["apply", "--numstat", "-z"],
    { cwd: rootDir, input: patchDiff, encoding: "utf8", env: gitEnv },
  );
  if (numstatRes.status !== 0) {
    throw new CliCoreError(
      "PATCH_PARSE_FAILED",
      `git apply --numstat failed: ${(numstatRes.stderr || numstatRes.stdout || "invalid patch").trim()}`,
    );
  }

  const summaryRes = spawnSync(
    "git",
    ["apply", "--summary"],
    { cwd: rootDir, input: patchDiff, encoding: "utf8", env: gitEnv },
  );
  if (summaryRes.status !== 0) {
    throw new CliCoreError(
      "PATCH_PARSE_FAILED",
      `git apply --summary failed: ${(summaryRes.stderr || summaryRes.stdout || "invalid patch").trim()}`,
    );
  }

  const paths: string[] = [];
  const binaryFiles: string[] = [];
  const symlinks: string[] = [];
  const createdFiles: string[] = [];

  const tokens = (numstatRes.stdout ?? "").split("\0");
  for (let i = 0; i < tokens.length; i += 1) {
    const rec = tokens[i];
    if (!rec) {
      continue;
    }
    const parts = rec.split("\t");
    if (parts.length < 3) {
      continue;
    }
    const addCol = parts[0] ?? "";
    const delCol = parts[1] ?? "";
    const restPath = parts.slice(2).join("\t");
    if (restPath === "") {
      const srcPath = tokens[i + 1] ?? "";
      const dstPath = tokens[i + 2] ?? "";
      i += 2;
      addUnique(paths, srcPath);
      addUnique(paths, dstPath);
      if (addCol === "-" && delCol === "-") {
        addUnique(binaryFiles, dstPath || srcPath);
      }
    } else {
      addUnique(paths, restPath);
      if (addCol === "-" && delCol === "-") {
        addUnique(binaryFiles, restPath);
      }
    }
  }

  for (const rawLine of (summaryRes.stdout ?? "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }
    const createMatch = /^create mode (\d+) (.+)$/.exec(line);
    if (createMatch) {
      const mode = createMatch[1] ?? "";
      const p = unquoteGitPath(createMatch[2] ?? "");
      addUnique(paths, p);
      if (mode === "120000") {
        addUnique(symlinks, p);
      } else {
        addUnique(createdFiles, p);
      }
      continue;
    }
    const modeMatch = /^(?:delete|mode change \d+ =>) (?:mode )?(\d+) (.+)$/.exec(line);
    if (modeMatch) {
      const mode = modeMatch[1] ?? "";
      const p = unquoteGitPath(modeMatch[2] ?? "");
      addUnique(paths, p);
      if (mode === "120000") {
        addUnique(symlinks, p);
      }
      continue;
    }
    const renameMatch = /^(?:rename|copy) (.+) => (.+) \(\d+%\)$/.exec(line);
    if (renameMatch) {
      const src = unquoteGitPath(renameMatch[1] ?? "");
      const dst = unquoteGitPath(renameMatch[2] ?? "");
      addUnique(paths, src);
      addUnique(paths, dst);
      if (!dst.includes("{")) {
        addUnique(createdFiles, dst);
      }
    }
  }

  return { paths, binaryFiles, symlinks, createdFiles };
}

export async function applyPatchSafely(params: {
  cwd: string;
  patchDiff: string;
  threeWay?: boolean;
  allowBinary?: boolean;
  confirmSensitive?: (paths: string[]) => Promise<boolean>;
}): Promise<{ applied: boolean; filesChanged: string[] }> {
  if (params.patchDiff.trim().length === 0) {
    return { applied: false, filesChanged: [] };
  }

  const rootDir = path.resolve(params.cwd);
  const gitEnv: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
  };

  const inspection = inspectPatchForBorrower(params.patchDiff);
  const parserPaths = collectAllDiffPaths(params.patchDiff);

  const checkUnsafePaths = (pathsToCheck: string[]): void => {
    for (const p of pathsToCheck) {
      if (p.includes("\0") || p.startsWith("/") || p.includes("\\")) {
        throw new CliCoreError("PATCH_UNSAFE_PATH", `Patch contains unsafe path: "${p}"`);
      }
      const segs = p.split("/");
      if (segs.some((s) => s === ".." || s.toLowerCase() === ".git")) {
        throw new CliCoreError("PATCH_FORBIDDEN_PATH", `Patch modifies forbidden path: "${p}"`);
      }
    }
  };

  checkUnsafePaths(parserPaths);
  if (inspection.symlinks.length > 0) {
    throw new CliCoreError(
      "PATCH_SYMLINK_BLOCKED",
      `Refusing to apply patch containing symlink changes: ${inspection.symlinks.join(", ")}`,
    );
  }
  if (inspection.binaryFiles.length > 0 && params.allowBinary !== true) {
    throw new CliCoreError(
      "PATCH_BINARY_BLOCKED",
      `Refusing to apply binary patch without allowBinary: ${inspection.binaryFiles.join(", ")}`,
    );
  }

  const gitInspect = runGitInspectApply(rootDir, params.patchDiff, gitEnv);

  const touchedPaths: string[] = [];
  for (const p of [...parserPaths, ...gitInspect.paths]) {
    addUnique(touchedPaths, p);
  }
  const allSymlinks = Array.from(new Set([...inspection.symlinks, ...gitInspect.symlinks]));
  const allBinaries = Array.from(new Set([...inspection.binaryFiles, ...gitInspect.binaryFiles]));
  const allSensitivePaths: string[] = [...inspection.sensitivePaths];
  for (const p of touchedPaths) {
    if (isSensitiveRepoPath(p)) {
      addUnique(allSensitivePaths, p);
    }
  }

  checkUnsafePaths(touchedPaths);

  if (allSymlinks.length > 0) {
    throw new CliCoreError(
      "PATCH_SYMLINK_BLOCKED",
      `Refusing to apply patch containing symlink changes: ${allSymlinks.join(", ")}`,
    );
  }
  if (allBinaries.length > 0 && params.allowBinary !== true) {
    throw new CliCoreError(
      "PATCH_BINARY_BLOCKED",
      `Refusing to apply binary patch without allowBinary: ${allBinaries.join(", ")}`,
    );
  }

  if (allSensitivePaths.length > 0) {
    if (!params.confirmSensitive) {
      throw new CliCoreError(
        "PATCH_SENSITIVE_UNCONFIRMED",
        `Patch touches sensitive paths (${allSensitivePaths.join(", ")}) and requires confirmation`,
      );
    }
    const confirmed = await params.confirmSensitive(allSensitivePaths);
    if (!confirmed) {
      return { applied: false, filesChanged: [] };
    }
  }

  // Avoid `git apply --intent-to-add`, which in Git <= 2.50 drops previously intent-added entries on subsequent applies.
  const checkArgs = ["apply", "--check", ...(params.threeWay ? ["--3way"] : [])];
  const checkRes = spawnSync("git", checkArgs, {
    cwd: rootDir,
    input: params.patchDiff,
    encoding: "utf8",
    env: gitEnv,
  });
  if (checkRes.status !== 0) {
    throw new CliCoreError(
      "PATCH_APPLY_CHECK_FAILED",
      `git apply --check failed: ${(checkRes.stderr || checkRes.stdout || "unknown error").trim()}`,
    );
  }

  const applyArgs = ["apply", ...(params.threeWay ? ["--3way"] : [])];
  const applyRes = spawnSync("git", applyArgs, {
    cwd: rootDir,
    input: params.patchDiff,
    encoding: "utf8",
    env: gitEnv,
  });
  if (applyRes.status !== 0) {
    throw new CliCoreError(
      "PATCH_APPLY_FAILED",
      `git apply failed: ${(applyRes.stderr || applyRes.stdout || "unknown error").trim()}`,
    );
  }

  if (isGitWorkingTree(rootDir) && gitInspect.createdFiles.length > 0) {
    const existingNewFiles = gitInspect.createdFiles.filter((relPath) =>
      fs.existsSync(path.join(rootDir, ...relPath.split("/"))),
    );
    if (existingNewFiles.length > 0) {
      const addRes = spawnSync("git", ["add", "--intent-to-add", "--", ...existingNewFiles], {
        cwd: rootDir,
        encoding: "utf8",
        env: gitEnv,
      });
      if (addRes.status !== 0) {
        throw new CliCoreError(
          "PATCH_INDEX_ADD_FAILED",
          `git add --intent-to-add failed: ${(addRes.stderr || addRes.stdout || "unknown error").trim()}`,
        );
      }
    }
  }

  return { applied: true, filesChanged: touchedPaths };
}
