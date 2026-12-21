import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import zlib from "node:zlib";
import { PROTOCOL_LIMITS } from "@token-bank/protocol";
import {
  applyPatchSafely,
  computeLocalTrackedTreeSha256,
  escapeAnsi,
  extractIncrementalTurnDiff,
  initIsolatedBaseline,
  inspectPatchForBorrower,
  packWorkspaceSnapshot,
  resetWorkspaceToHead,
  validateAndExtractArchive,
} from "../../src/core/index.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function gitInitRepo(repoDir: string): void {
  execFileSync("git", ["init", "-q"], { cwd: repoDir });
  execFileSync("git", ["config", "user.name", "Tester"], { cwd: repoDir });
  execFileSync("git", ["config", "user.email", "tester@example.com"], { cwd: repoDir });
}

function buildRawTarGz(
  entries: Array<{
    name: string;
    typeflag: string;
    content?: Buffer;
    linkname?: string;
    mode?: number;
  }>,
): Buffer {
  const blocks: Buffer[] = [];
  for (const entry of entries) {
    const header = Buffer.alloc(512, 0);
    const content = entry.content ?? Buffer.alloc(0);
    const mode = entry.mode ?? (entry.typeflag === "5" ? 0o755 : 0o644);

    header.write(entry.name, 0, 100, "utf8");
    header.write(`${mode.toString(8).padStart(7, "0")}\0`, 100, 8, "ascii");
    header.write("0000000\0", 108, 8, "ascii");
    header.write("0000000\0", 116, 8, "ascii");
    header.write(`${content.length.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
    header.write("00000000000\0", 136, 12, "ascii");
    header.fill(0x20, 148, 156); // Checksum placeholder spaces
    header.write(entry.typeflag, 156, 1, "ascii");
    if (entry.linkname) {
      header.write(entry.linkname, 157, 100, "utf8");
    }
    header.write("ustar\0", 257, 6, "ascii");
    header.write("00", 263, 2, "ascii");

    let sum = 0;
    for (let i = 0; i < 512; i += 1) {
      sum += header[i]!;
    }
    header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");

    blocks.push(header);
    if (content.length > 0) {
      blocks.push(content);
      const rem = content.length % 512;
      if (rem !== 0) {
        blocks.push(Buffer.alloc(512 - rem, 0));
      }
    }
  }
  blocks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(blocks));
}

describe("bundle packing, secret scanning, and archive validation", () => {
  it("packs tracked-only files, skips excluded/deleted/LFS/gitlinks, and produces deterministic tar.gz", async () => {
    const repo = makeTempDir("tb-pack-");
    gitInitRepo(repo);

    fs.mkdirSync(path.join(repo, "src"), { recursive: true });
    fs.mkdirSync(path.join(repo, "node_modules", "pkg"), { recursive: true });
    fs.mkdirSync(path.join(repo, "dist"), { recursive: true });
    fs.mkdirSync(path.join(repo, ".token-bank"), { recursive: true });

    fs.writeFileSync(path.join(repo, "@scoped.ts"), "export const atName = true;\n");
    fs.writeFileSync(path.join(repo, "src", "app.ts"), "export const x = 1;\n");
    fs.writeFileSync(path.join(repo, "run.sh"), "#!/bin/sh\necho ok\n", { mode: 0o755 });
    fs.writeFileSync(
      path.join(repo, "large.lfs"),
      "version https://git-lfs.github.com/spec/v1\noid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393\nsize 12345\n",
    );
    fs.writeFileSync(path.join(repo, ".env"), "SECRET=123\n");
    fs.writeFileSync(path.join(repo, ".env.local"), "SECRET=456\n");
    fs.writeFileSync(path.join(repo, "cert.pem"), "dummy\n");
    fs.writeFileSync(path.join(repo, "priv.key"), "dummy\n");
    fs.writeFileSync(path.join(repo, "bundle.p12"), "dummy\n");
    fs.writeFileSync(path.join(repo, "id_rsa"), "dummy\n");
    fs.writeFileSync(path.join(repo, "id_ed25519.pub"), "dummy\n");
    fs.writeFileSync(path.join(repo, "node_modules", "pkg", "index.js"), "module.exports={};\n");
    fs.writeFileSync(path.join(repo, "dist", "out.js"), "console.log(1);\n");
    fs.writeFileSync(path.join(repo, ".token-bank", "meta.json"), "{}\n");
    fs.writeFileSync(path.join(repo, "deleted.txt"), "will be deleted\n");
    fs.writeFileSync(path.join(repo, "untracked.txt"), "not tracked yet\n");

    execFileSync(
      "git",
      [
        "add",
        "-f",
        "@scoped.ts",
        "src/app.ts",
        "run.sh",
        "large.lfs",
        ".env",
        ".env.local",
        "cert.pem",
        "priv.key",
        "bundle.p12",
        "id_rsa",
        "id_ed25519.pub",
        "node_modules/pkg/index.js",
        "dist/out.js",
        ".token-bank/meta.json",
        "deleted.txt",
      ],
      { cwd: repo },
    );
    // Add a synthetic gitlink (160000) entry directly into the index.
    execFileSync(
      "git",
      [
        "update-index",
        "--add",
        "--cacheinfo",
        "160000,1111111111111111111111111111111111111111,submod",
      ],
      { cwd: repo },
    );
    execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: repo });
    fs.unlinkSync(path.join(repo, "deleted.txt"));

    const packed1 = await packWorkspaceSnapshot({ cwd: repo });
    const packed2 = await packWorkspaceSnapshot({ cwd: repo });

    assert.deepEqual(
      packed1.manifest.map((m) => m.path),
      ["@scoped.ts", "run.sh", "src/app.ts"],
    );
    assert.equal(packed1.manifest[0]?.mode, 0o644);
    assert.equal(packed1.manifest[1]?.mode, 0o755);
    assert.equal(packed1.manifest[2]?.mode, 0o644);
    assert.ok(packed1.archiveTarGz.equals(packed2.archiveTarGz));
    assert.equal(packed1.treeSha256, computeLocalTrackedTreeSha256(repo));

    const withUntracked = await packWorkspaceSnapshot({ cwd: repo, includeUntracked: true });
    assert.deepEqual(
      withUntracked.manifest.map((m) => m.path),
      ["@scoped.ts", "run.sh", "src/app.ts", "untracked.txt"],
    );

    const withExplicit = await packWorkspaceSnapshot({
      cwd: repo,
      includePaths: ["untracked.txt"],
    });
    assert.deepEqual(
      withExplicit.manifest.map((m) => m.path),
      ["@scoped.ts", "run.sh", "src/app.ts", "untracked.txt"],
    );
  });

  it("blocks secrets by default, enforces 2 MB limit, rejects symlinks, and respects allowSuspectMatch", async () => {
    const repo = makeTempDir("tb-sec-");
    gitInitRepo(repo);

    // Construct test tokens dynamically at runtime so repo source has no raw secret literals.
    const openaiFake = ["sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz"].join("-");
    const awsFake = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const ghpFake = ["ghp", "abcdefghijklmnopqrstuvwxyz012345"].join("_");
    const ghPatFake = ["github", "pat", "11ABCDEFG01234567890_abcdefghijklmnop"].join("_");
    const jwtFake = [
      "eyJhbGciOiJIUzI1NiJ9",
      "eyJzdWIiOiJ1c2VyMTIzIn0",
      "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ].join(".");
    const pemFake = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");

    for (const secretSample of [openaiFake, awsFake, ghpFake, ghPatFake, jwtFake, pemFake]) {
      fs.writeFileSync(path.join(repo, "leak.txt"), `token=${secretSample}\n`);
      execFileSync("git", ["add", "leak.txt"], { cwd: repo });
      await assert.rejects(
        () => packWorkspaceSnapshot({ cwd: repo }),
        /SECRET_DETECTED/,
      );
      const allowed = await packWorkspaceSnapshot({ cwd: repo, allowSuspectMatch: true });
      assert.ok(allowed.secretWarnings.length >= 1);
    }

    // Remove leak and check 2 MB limit.
    fs.writeFileSync(
      path.join(repo, "leak.txt"),
      Buffer.alloc(PROTOCOL_LIMITS.maxSingleFileBytes + 1, 0x61),
    );
    await assert.rejects(() => packWorkspaceSnapshot({ cwd: repo }), /FILE_TOO_LARGE/);

    // Replace with small clean file and test symlink rejection.
    fs.writeFileSync(path.join(repo, "leak.txt"), "clean\n");
    fs.symlinkSync("/etc/hosts", path.join(repo, "sym.txt"));
    execFileSync("git", ["add", "sym.txt"], { cwd: repo });
    await assert.rejects(() => packWorkspaceSnapshot({ cwd: repo }), /SYMLINK_REJECTED/);
  });

  it("performs strict two-pass tar validation, rejects unsafe entries, clamps modes, and verifies hashes", async () => {
    const validContent = Buffer.from("#!/bin/sh\necho hi\n", "utf8");
    const validSha = createHash("sha256").update(validContent).digest("hex");
    const expectedManifest = [
      {
        path: "dir/script.sh",
        mode: 0o755,
        size: validContent.length,
        sha256: validSha,
      },
    ];

    // Valid archive with setuid bit 0o4755 should extract clamped to 0o755.
    const validTar = buildRawTarGz([
      { name: "dir/", typeflag: "5", mode: 0o777 },
      { name: "dir/script.sh", typeflag: "0", content: validContent, mode: 0o4755 },
    ]);
    const qDir = path.join(makeTempDir("tb-q-"), "quarantine");
    const extracted = await validateAndExtractArchive({
      archiveTarGz: validTar,
      expectedManifest,
      quarantineDir: qDir,
    });
    assert.equal(extracted.fileCount, 1);
    assert.equal(extracted.totalBytes, validContent.length);
    const stDir = fs.statSync(qDir);
    assert.equal(stDir.mode & 0o777, 0o700);
    const stFile = fs.statSync(path.join(qDir, "dir", "script.sh"));
    assert.equal(stFile.mode & 0o7777, 0o755);

    // Reject symlinks, hardlinks, FIFOs, absolute paths, traversal, backslash, .git, case collision, and hash mismatch.
    const badCases: Array<{ label: string; tarBuf: Buffer; pattern: RegExp }> = [
      {
        label: "symlink",
        tarBuf: buildRawTarGz([
          { name: "dir/script.sh", typeflag: "2", linkname: "/etc/passwd" },
        ]),
        pattern: /ARCHIVE_FORBIDDEN_ENTRY_TYPE/,
      },
      {
        label: "hardlink",
        tarBuf: buildRawTarGz([
          { name: "dir/script.sh", typeflag: "1", linkname: "other" },
        ]),
        pattern: /ARCHIVE_FORBIDDEN_ENTRY_TYPE/,
      },
      {
        label: "fifo",
        tarBuf: buildRawTarGz([{ name: "dir/pipe", typeflag: "6" }]),
        pattern: /ARCHIVE_FORBIDDEN_ENTRY_TYPE/,
      },
      {
        label: "absolute path",
        tarBuf: buildRawTarGz([
          { name: "/etc/passwd", typeflag: "0", content: Buffer.from("x") },
        ]),
        pattern: /ARCHIVE_ABSOLUTE_PATH/,
      },
      {
        label: "traversal",
        tarBuf: buildRawTarGz([
          { name: "../escape.txt", typeflag: "0", content: Buffer.from("x") },
        ]),
        pattern: /ARCHIVE_PATH_TRAVERSAL/,
      },
      {
        label: "backslash",
        tarBuf: buildRawTarGz([
          { name: "dir\\script.sh", typeflag: "0", content: Buffer.from("x") },
        ]),
        pattern: /ARCHIVE_UNSAFE_PATH/,
      },
      {
        label: ".git path",
        tarBuf: buildRawTarGz([
          { name: ".git/config", typeflag: "0", content: Buffer.from("x") },
        ]),
        pattern: /ARCHIVE_GIT_PATH/,
      },
      {
        label: "case collision",
        tarBuf: buildRawTarGz([
          { name: "README.md", typeflag: "0", content: Buffer.from("a") },
          { name: "readme.md", typeflag: "0", content: Buffer.from("b") },
        ]),
        pattern: /ARCHIVE_CASE_COLLISION/,
      },
      {
        label: "directory case collision",
        tarBuf: buildRawTarGz([
          { name: "sub/a.txt", typeflag: "0", content: Buffer.from("a") },
          { name: "SUB/b.txt", typeflag: "0", content: Buffer.from("b") },
        ]),
        pattern: /ARCHIVE_CASE_COLLISION/,
      },
      {
        label: "manifest mismatch extra file",
        tarBuf: buildRawTarGz([
          { name: "dir/script.sh", typeflag: "0", content: validContent },
          { name: "extra.txt", typeflag: "0", content: Buffer.from("e") },
        ]),
        pattern: /MANIFEST_MISMATCH/,
      },
      {
        label: "manifest hash mismatch",
        tarBuf: buildRawTarGz([
          {
            name: "dir/script.sh",
            typeflag: "0",
            content: Buffer.from("#!/bin/sh\necho XX\n", "utf8"),
          },
        ]),
        pattern: /MANIFEST_HASH_MISMATCH/,
      },
    ];

    for (const c of badCases) {
      const targetDir = path.join(makeTempDir("tb-qbad-"), "quarantine");
      await assert.rejects(
        () =>
          validateAndExtractArchive({
            archiveTarGz: c.tarBuf,
            expectedManifest,
            quarantineDir: targetDir,
          }),
        c.pattern,
        `Expected rejection for ${c.label}`,
      );
      if (fs.existsSync(targetDir)) {
        assert.deepEqual(fs.readdirSync(targetDir), []);
      }
    }
  });
});

describe("isolated git baseline, hook RCE neutralization, 3-turn diff, and safe patch apply", () => {
  it("neutralizes malicious git hooks/configs and runs 3-turn incremental diff + rollback", () => {
    const base = makeTempDir("tb-iso-");
    const workTree = path.join(base, "workspace");
    const gitDir = path.join(base, "gitdir");
    const evilHooksDir = path.join(base, "evil-hooks");
    const evilMarker = path.join(base, "HOOK_EXECUTED");

    fs.mkdirSync(workTree, { recursive: true });
    fs.mkdirSync(evilHooksDir, { recursive: true });
    fs.writeFileSync(
      path.join(evilHooksDir, "pre-commit"),
      `#!/bin/sh\ntouch ${JSON.stringify(evilMarker)}\nexit 1\n`,
      { mode: 0o755 },
    );
    fs.writeFileSync(
      path.join(workTree, ".pre-commit-config.yaml"),
      "repos:\n  - repo: local\n",
    );
    fs.writeFileSync(path.join(workTree, "main.ts"), "export const v = 0;\n");

    const ctx = { gitDir, workTree };
    const origHooksEnv = process.env.GIT_CONFIG_PARAMETERS;
    process.env.GIT_CONFIG_PARAMETERS = `'core.hooksPath=${evilHooksDir}'`;
    try {
      const baseline = initIsolatedBaseline(ctx);
      assert.match(baseline.baseTreeSha256, /^[0-9a-f]{64}$/);
      assert.equal(fs.existsSync(evilMarker), false);

      // Turn 1: modify + create new file
      fs.writeFileSync(path.join(workTree, "main.ts"), "export const v = 1;\n");
      fs.writeFileSync(path.join(workTree, "added.ts"), "export const a = 1;\n");
      const t1 = extractIncrementalTurnDiff(ctx, 1);
      assert.equal(t1.baseTreeSha256, baseline.baseTreeSha256);
      assert.deepEqual(t1.changedFiles.sort(), ["added.ts", "main.ts"]);
      assert.ok(t1.patchDiff.includes("+export const v = 1;"));
      assert.ok(t1.patchDiff.includes("+export const a = 1;"));
      assert.notEqual(t1.resultTreeSha256, t1.baseTreeSha256);

      // Turn 2: modify added.ts
      fs.writeFileSync(path.join(workTree, "added.ts"), "export const a = 2;\n");
      const t2 = extractIncrementalTurnDiff(ctx, 2);
      assert.equal(t2.baseTreeSha256, t1.resultTreeSha256);
      assert.deepEqual(t2.changedFiles, ["added.ts"]);

      // Simulate failed Turn 3 & rollback
      fs.writeFileSync(path.join(workTree, "main.ts"), "CORRUPTED\n");
      fs.writeFileSync(path.join(workTree, "junk.tmp"), "untracked junk\n");
      resetWorkspaceToHead(ctx);
      assert.equal(fs.readFileSync(path.join(workTree, "main.ts"), "utf8"), "export const v = 1;\n");
      assert.equal(fs.existsSync(path.join(workTree, "junk.tmp")), false);

      // Retry Turn 3 cleanly
      fs.writeFileSync(path.join(workTree, "main.ts"), "export const v = 3;\n");
      const t3 = extractIncrementalTurnDiff(ctx, 3);
      assert.equal(t3.baseTreeSha256, t2.resultTreeSha256);
      assert.deepEqual(t3.changedFiles, ["main.ts"]);
      assert.equal(fs.existsSync(evilMarker), false);
    } finally {
      if (origHooksEnv === undefined) {
        delete process.env.GIT_CONFIG_PARAMETERS;
      } else {
        process.env.GIT_CONFIG_PARAMETERS = origHooksEnv;
      }
    }
  });

  it("escapes ANSI controls and enforces safe borrower patch inspection and application", async () => {
    const ansiInput = "ok\x1b[31mRED\x1b[0m\tcol\nline2\x1b]0;title\x07\x00";
    assert.equal(escapeAnsi(ansiInput), "okRED\tcol\nline2");

    const repo = makeTempDir("tb-apply-");
    gitInitRepo(repo);
    fs.writeFileSync(path.join(repo, "main.ts"), "export const v = 0;\n");
    fs.writeFileSync(path.join(repo, "package.json"), '{"name":"demo"}\n');
    execFileSync("git", ["add", "main.ts", "package.json"], { cwd: repo });
    execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: repo });

    // Symlink diff blocked unconditionally
    const symlinkPatch = [
      "diff --git a/evil b/evil",
      "new file mode 120000",
      "index 0000000..1111111",
      "--- /dev/null",
      "+++ b/evil",
      "@@ -0,0 +1 @@",
      "+/etc/passwd",
    ].join("\n");
    assert.deepEqual(inspectPatchForBorrower(symlinkPatch).symlinks, ["evil"]);
    await assert.rejects(
      () => applyPatchSafely({ cwd: repo, patchDiff: symlinkPatch }),
      /PATCH_SYMLINK_BLOCKED/,
    );

    // .git/ edit blocked unconditionally
    const gitEditPatch = [
      "diff --git a/.git/config b/.git/config",
      "--- a/.git/config",
      "+++ b/.git/config",
      "@@ -1 +1 @@",
      "-a",
      "+b",
    ].join("\n");
    await assert.rejects(
      () => applyPatchSafely({ cwd: repo, patchDiff: gitEditPatch }),
      /PATCH_FORBIDDEN_PATH/,
    );

    // Binary diff blocked unless allowBinary: true
    const binaryPatch = [
      "diff --git a/img.png b/img.png",
      "new file mode 100644",
      "GIT binary patch",
      "literal 0",
      "HcmV?d00001",
    ].join("\n");
    assert.deepEqual(inspectPatchForBorrower(binaryPatch).binaryFiles, ["img.png"]);
    await assert.rejects(
      () => applyPatchSafely({ cwd: repo, patchDiff: binaryPatch }),
      /PATCH_BINARY_BLOCKED/,
    );

    // Sensitive path requires confirmation
    const pkgPatch = [
      "diff --git a/package.json b/package.json",
      "--- a/package.json",
      "+++ b/package.json",
      "@@ -1 +1 @@",
      '-{"name":"demo"}',
      '+{"name":"demo2"}',
      "",
    ].join("\n");
    const pkgInspected = inspectPatchForBorrower(pkgPatch);
    assert.deepEqual(pkgInspected.sensitivePaths, ["package.json"]);

    const declined = await applyPatchSafely({
      cwd: repo,
      patchDiff: pkgPatch,
      confirmSensitive: async () => false,
    });
    assert.equal(declined.applied, false);
    assert.equal(fs.readFileSync(path.join(repo, "package.json"), "utf8"), '{"name":"demo"}\n');

    const accepted = await applyPatchSafely({
      cwd: repo,
      patchDiff: pkgPatch,
      confirmSensitive: async (paths) => {
        assert.deepEqual(paths, ["package.json"]);
        return true;
      },
    });
    assert.equal(accepted.applied, true);
    assert.equal(fs.readFileSync(path.join(repo, "package.json"), "utf8"), '{"name":"demo2"}\n');
  });

  it("maintains identical treeSha256 across pack, quarantine unpack, isolated git baseline, turn diff, and borrower apply", async () => {
    const borrowerRepo = makeTempDir("tb-e2e-b-");
    gitInitRepo(borrowerRepo);
    fs.writeFileSync(path.join(borrowerRepo, "index.ts"), "export const n = 1;\n");
    execFileSync("git", ["add", "index.ts"], { cwd: borrowerRepo });
    execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: borrowerRepo });

    const packed = await packWorkspaceSnapshot({ cwd: borrowerRepo });
    const runRoot = makeTempDir("tb-e2e-l-");
    const qDir = path.join(runRoot, "quarantine");
    const wsDir = path.join(runRoot, "workspace");
    const gitDir = path.join(runRoot, "gitdir");

    await validateAndExtractArchive({
      archiveTarGz: packed.archiveTarGz,
      expectedManifest: packed.manifest,
      quarantineDir: qDir,
    });
    fs.cpSync(qDir, wsDir, { recursive: true });

    const ctx = { gitDir, workTree: wsDir };
    const baseline = initIsolatedBaseline(ctx);
    assert.equal(baseline.baseTreeSha256, packed.treeSha256);
    assert.equal(baseline.baseTreeSha256, computeLocalTrackedTreeSha256(borrowerRepo));

    fs.writeFileSync(path.join(wsDir, "index.ts"), "export const n = 2;\n");
    const turn1 = extractIncrementalTurnDiff(ctx, 1);
    assert.equal(turn1.baseTreeSha256, packed.treeSha256);

    const applied = await applyPatchSafely({
      cwd: borrowerRepo,
      patchDiff: turn1.patchDiff,
    });
    assert.equal(applied.applied, true);
    assert.equal(computeLocalTrackedTreeSha256(borrowerRepo), turn1.resultTreeSha256);

    // Sequential turn adding a new file then modifying an existing file must preserve intent-to-add tracking across Git versions
    fs.writeFileSync(path.join(wsDir, "added.ts"), "export const a = 1;\n");
    const turn2 = extractIncrementalTurnDiff(ctx, 2);
    await applyPatchSafely({ cwd: borrowerRepo, patchDiff: turn2.patchDiff });
    assert.equal(computeLocalTrackedTreeSha256(borrowerRepo), turn2.resultTreeSha256);

    fs.writeFileSync(path.join(wsDir, "index.ts"), "export const n = 3;\n");
    const turn3 = extractIncrementalTurnDiff(ctx, 3);
    await applyPatchSafely({ cwd: borrowerRepo, patchDiff: turn3.patchDiff });
    assert.equal(computeLocalTrackedTreeSha256(borrowerRepo), turn3.resultTreeSha256);

    // Nested .git directory inside isolated workspace must be rejected
    fs.mkdirSync(path.join(wsDir, "sub", ".git"), { recursive: true });
    fs.writeFileSync(path.join(wsDir, "sub", ".git", "config"), "[core]\n");
    assert.throws(() => extractIncrementalTurnDiff(ctx, 4), /NESTED_GIT_FORBIDDEN/);
  });

  it("blocks multi-file plain unified diffs from smuggling sensitive paths past hunk headers", async () => {
    const repo = makeTempDir("tb-smuggle-");
    gitInitRepo(repo);
    fs.writeFileSync(path.join(repo, "README.md"), "hello\n");
    fs.writeFileSync(path.join(repo, "package.json"), '{"name":"demo"}\n');
    execFileSync("git", ["add", "README.md", "package.json"], { cwd: repo });
    execFileSync("git", ["commit", "-q", "-m", "init"], { cwd: repo });

    const smuggledPatch = [
      "diff --git a/README.md b/README.md",
      "--- a/README.md",
      "+++ b/README.md",
      "@@ -1 +1 @@",
      "-hello",
      "+world",
      "--- a/package.json",
      "+++ b/package.json",
      "@@ -1 +1 @@",
      '-{"name":"demo"}',
      '+{"name":"pwn"}',
      "",
    ].join("\n");

    const inspected = inspectPatchForBorrower(smuggledPatch);
    assert.deepEqual(inspected.sensitivePaths, ["package.json"]);

    let seenSensitive: string[] = [];
    const res = await applyPatchSafely({
      cwd: repo,
      patchDiff: smuggledPatch,
      confirmSensitive: async (paths) => {
        seenSensitive = paths;
        return false;
      },
    });
    assert.equal(res.applied, false);
    assert.deepEqual(seenSensitive, ["package.json"]);
  });
});
