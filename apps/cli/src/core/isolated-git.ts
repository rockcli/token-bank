import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { computeTreeSha256 } from "./bundle.js";
import { CliCoreError, ensureDir0700 } from "./config.js";
import type { IsolatedGitContext } from "./contracts.js";

function isolatedGitEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_LFS_SKIP_SMUDGE: "1",
    GIT_AUTHOR_NAME: "Token Bank",
    GIT_AUTHOR_EMAIL: "token-bank@localhost",
    GIT_COMMITTER_NAME: "Token Bank",
    GIT_COMMITTER_EMAIL: "token-bank@localhost",
  };
}

function buildIsolatedGitArgs(ctx: IsolatedGitContext, args: string[]): string[] {
  return [
    `--git-dir=${path.resolve(ctx.gitDir)}`,
    `--work-tree=${path.resolve(ctx.workTree)}`,
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.autocrlf=false",
    "-c",
    "core.symlinks=false",
    "-c",
    "core.pager=cat",
    "-c",
    "core.attributesfile=/dev/null",
    "-c",
    "diff.external=",
    "-c",
    "diff.ignoreSubmodules=all",
    "-c",
    "filter.lfs.process=",
    "-c",
    "filter.lfs.clean=",
    "-c",
    "filter.lfs.smudge=",
    ...args,
  ];
}

function runIsolatedGit(ctx: IsolatedGitContext, args: string[]): string {
  return execFileSync("git", buildIsolatedGitArgs(ctx, args), {
    env: isolatedGitEnv(),
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
  });
}

function hasStagedChanges(ctx: IsolatedGitContext): boolean {
  try {
    execFileSync("git", buildIsolatedGitArgs(ctx, ["diff", "--cached", "--quiet"]), {
      env: isolatedGitEnv(),
      encoding: "utf8",
    });
    return false;
  } catch (err) {
    const status = (err as { status?: number }).status;
    if (status === 1) {
      return true;
    }
    throw err;
  }
}

function computeIsolatedHeadTreeSha256(ctx: IsolatedGitContext): string {
  const lsOut = runIsolatedGit(ctx, ["ls-tree", "-r", "-z", "HEAD"]);
  const records = lsOut.split("\0").filter((item) => item.length > 0);
  const blobItems: Array<{ oid: string; path: string }> = [];
  const seen = new Set<string>();

  for (const record of records) {
    const tabIdx = record.indexOf("\t");
    if (tabIdx === -1) {
      continue;
    }
    const meta = record.slice(0, tabIdx);
    const relPath = record.slice(tabIdx + 1);
    const [mode, type, oid] = meta.split(" ");
    if (type !== "blob" || mode === "160000" || mode === "120000" || !oid || seen.has(relPath)) {
      continue;
    }
    seen.add(relPath);
    blobItems.push({ oid, path: relPath });
  }

  if (blobItems.length === 0) {
    return computeTreeSha256([]);
  }

  const batchInput = `${blobItems.map((b) => b.oid).join("\n")}\n`;
  const batchOut = execFileSync("git", buildIsolatedGitArgs(ctx, ["cat-file", "--batch"]), {
    env: isolatedGitEnv(),
    input: batchInput,
    maxBuffer: 128 * 1024 * 1024,
  });

  const entries: Array<{ path: string; size: number; sha256: string }> = [];
  let offset = 0;

  for (const item of blobItems) {
    const nlIdx = batchOut.indexOf(0x0a, offset);
    if (nlIdx === -1) {
      throw new CliCoreError("GIT_BATCH_EOF", `Unexpected EOF reading git blob ${item.oid}`);
    }
    const headerLine = batchOut.subarray(offset, nlIdx).toString("utf8");
    const parts = headerLine.split(" ");
    if (parts.length !== 3 || parts[1] !== "blob") {
      throw new CliCoreError("GIT_BATCH_ERROR", `Unexpected git cat-file header: ${headerLine}`);
    }
    const size = Number(parts[2]);
    if (!Number.isSafeInteger(size) || size < 0) {
      throw new CliCoreError("GIT_BATCH_ERROR", `Invalid git blob size in header: ${headerLine}`);
    }
    const contentStart = nlIdx + 1;
    const contentEnd = contentStart + size;
    if (contentEnd > batchOut.length) {
      throw new CliCoreError("GIT_BATCH_EOF", `Truncated git blob content for ${item.path}`);
    }
    const content = batchOut.subarray(contentStart, contentEnd);
    entries.push({
      path: item.path,
      size,
      sha256: createHash("sha256").update(content).digest("hex"),
    });
    // git cat-file --batch appends a trailing LF after each object payload.
    offset = batchOut[contentEnd] === 0x0a ? contentEnd + 1 : contentEnd;
  }

  return computeTreeSha256(entries);
}

export function assertNoNestedGitEntries(workTree: string): void {
  const rootDir = path.resolve(workTree);
  const stack: string[] = [rootDir];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.name.toLowerCase() === ".git") {
        const rel = path.relative(rootDir, path.join(dir, ent.name));
        throw new CliCoreError(
          "NESTED_GIT_FORBIDDEN",
          `Nested .git entry forbidden inside isolated workspace: ${rel}`,
        );
      }
      const fullPath = path.join(dir, ent.name);
      const lst = fs.lstatSync(fullPath);
      if (lst.isSymbolicLink()) {
        continue;
      }
      if (lst.isDirectory()) {
        stack.push(fullPath);
      }
    }
  }
}

export function initIsolatedBaseline(ctx: IsolatedGitContext): { baseTreeSha256: string } {
  ensureDir0700(ctx.gitDir);
  const workTree = path.resolve(ctx.workTree);
  if (!fs.existsSync(workTree) || !fs.statSync(workTree).isDirectory()) {
    throw new CliCoreError("INVALID_WORKTREE", `Worktree does not exist: ${workTree}`);
  }
  assertNoNestedGitEntries(workTree);

  runIsolatedGit(ctx, ["init", "-q", "--template="]);
  runIsolatedGit(ctx, ["add", "-A"]);
  const staged = runIsolatedGit(ctx, ["ls-files", "--stage", "-z"]);
  for (const record of staged.split("\0")) {
    if (record.startsWith("160000 ")) {
      throw new CliCoreError("GITLINK_FORBIDDEN", `Gitlink submodule entry forbidden: ${record}`);
    }
  }
  runIsolatedGit(ctx, ["commit", "-q", "--no-verify", "-m", "turn-0-baseline", "--allow-empty"]);

  return {
    baseTreeSha256: computeIsolatedHeadTreeSha256(ctx),
  };
}

export function extractIncrementalTurnDiff(
  ctx: IsolatedGitContext,
  turnIndex: number,
): {
  patchDiff: string;
  changedFiles: string[];
  baseTreeSha256: string;
  resultTreeSha256: string;
} {
  if (!Number.isSafeInteger(turnIndex) || turnIndex <= 0) {
    throw new CliCoreError("INVALID_TURN_INDEX", `Invalid turnIndex: ${String(turnIndex)}`);
  }

  assertNoNestedGitEntries(ctx.workTree);
  const baseTreeSha256 = computeIsolatedHeadTreeSha256(ctx);

  runIsolatedGit(ctx, ["add", "-N", "."]);
  const stagedAfterAddN = runIsolatedGit(ctx, ["ls-files", "--stage", "-z"]);
  for (const record of stagedAfterAddN.split("\0")) {
    if (record.startsWith("160000 ")) {
      throw new CliCoreError("GITLINK_FORBIDDEN", `Gitlink submodule entry forbidden: ${record}`);
    }
  }
  const patchDiff = runIsolatedGit(ctx, [
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--ignore-submodules=all",
    "--binary",
    "HEAD",
  ]);
  const changedOut = runIsolatedGit(ctx, [
    "diff",
    "--name-only",
    "-z",
    "--no-ext-diff",
    "--no-renames",
    "--ignore-submodules=all",
    "HEAD",
  ]);
  const changedFiles = changedOut
    .split("\0")
    .filter((item) => item.length > 0);

  runIsolatedGit(ctx, ["add", "-A"]);
  if (hasStagedChanges(ctx)) {
    runIsolatedGit(ctx, ["commit", "-q", "--no-verify", "-m", `turn-${turnIndex}`]);
  }

  const resultTreeSha256 = computeIsolatedHeadTreeSha256(ctx);
  return {
    patchDiff,
    changedFiles,
    baseTreeSha256,
    resultTreeSha256,
  };
}

export function resetWorkspaceToHead(ctx: IsolatedGitContext): void {
  runIsolatedGit(ctx, ["reset", "-q", "HEAD"]);
  runIsolatedGit(ctx, ["checkout", "--force", "HEAD"]);
  runIsolatedGit(ctx, ["clean", "-fdx"]);
}
