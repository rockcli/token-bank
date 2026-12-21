import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { generateIdentity, saveIdentityFile } from "@token-bank/crypto";
import type { InspectOutput, PeerInfo } from "@token-bank/protocol";
import {
  FORBIDDEN_CODEX_FLAGS,
  atomicWriteJson,
  buildCodexExecArgs,
  buildCodexProcessEnv,
  buildCodexResumeArgs,
  callShareIpc,
  cleanupOrphanedRuns,
  cleanupRunDirectory,
  computeInspectionContentSha256,
  detectCodexAuthStore,
  formatInspectOutput,
  formatUntrustedPromptBlock,
  generateApprovalCode,
  hasSeenTurn,
  killProcessGroup,
  listLocalTaskStates,
  loadCliConfig,
  loadLocalTaskState,
  loadPeersMap,
  markSeenTurn,
  prepareRunCodexHome,
  requireVerifiedPeer,
  resolveCliPaths,
  runCodexTurn,
  runPreAcceptanceReviewer,
  runSandboxDecoyProbe,
  saveCliConfig,
  saveLocalTaskState,
  scanOutputsForSecrets,
  scanQuarantineRisks,
  startShareIpcServer,
  syncRefreshedAuthBack,
  upsertPeerPin,
  verifyPeerOutOfBand,
} from "../../src/core/index.js";

const tempDirs: string[] = [];

function makeShortTempDir(prefix: string): string {
  // Keep path short enough on macOS so Unix socket paths stay well below 104 bytes.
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

function makePeerInfo(handle: string): { identity: ReturnType<typeof generateIdentity>; peer: PeerInfo } {
  const identity = generateIdentity(handle);
  return {
    identity,
    peer: {
      peer_id: identity.peerId,
      handle,
      sign_pub: identity.signPub,
      enc_pub: identity.encPub,
      key_bind_sig: identity.keyBindSig,
    },
  };
}

describe("config, peer pinning, seen-turns, and local task state", () => {
  it("resolves env overrides, enforces 0700/0600 modes, and guards peer pins against substitution", () => {
    const root = makeShortTempDir("tb-cfg-");
    const cfgDir = path.join(root, "cfg");
    const stDir = path.join(root, "st");

    const origCfgEnv = process.env.TB_CONFIG_DIR;
    const origStEnv = process.env.TB_STATE_DIR;
    process.env.TB_CONFIG_DIR = cfgDir;
    process.env.TB_STATE_DIR = stDir;
    try {
      const paths = resolveCliPaths();
      assert.equal(paths.configDir, path.resolve(cfgDir));
      assert.equal(paths.stateDir, path.resolve(stDir));

      const aliceId = generateIdentity("alice");
      saveIdentityFile(paths.identityFile, aliceId);
      assert.equal(fs.statSync(paths.identityFile).mode & 0o777, 0o600);
      assert.equal(fs.statSync(paths.configDir).mode & 0o777, 0o700);

      saveCliConfig(paths, {
        coordinatorUrl: "https://tb.example.com",
        handle: "alice",
        peerId: aliceId.peerId,
      });
      assert.equal(loadCliConfig(paths)?.handle, "alice");

      const { peer: bob1 } = makePeerInfo("bob");
      const { peer: bobImposter } = makePeerInfo("bob");
      const { peer: bobRenamed } = makePeerInfo("bob2");

      // Unverified peer refused unless allowTofu: true
      upsertPeerPin(paths, bob1, { verified: false });
      assert.equal(fs.statSync(paths.peersFile).mode & 0o777, 0o600);
      assert.throws(() => requireVerifiedPeer(paths, "@bob"), /PEER_NOT_VERIFIED/);
      const tofuRes = requireVerifiedPeer(paths, "@bob", { allowTofu: true });
      assert.equal(tofuRes.peerId, bob1.peer_id);

      // Wrong fingerprint rejected
      assert.throws(
        () => verifyPeerOutOfBand(paths, bob1, "00000000000000000000000000000000"),
        /FINGERPRINT_MISMATCH/,
      );

      // Out-of-band verification succeeds and persists verified: true
      const bobFp = generateIdentity("tmp");
      void bobFp;
      const verifiedBob = verifyPeerOutOfBand(
        paths,
        bob1,
        requireVerifiedPeer(paths, bob1.peer_id, { allowTofu: true }).fingerprint,
      );
      assert.equal(verifiedBob.verified, true);
      assert.equal(requireVerifiedPeer(paths, "@bob").peerId, bob1.peer_id);

      // Handle -> peer_id substitution throws KEY_PIN_MISMATCH
      assert.throws(
        () => upsertPeerPin(paths, bobImposter, { verified: true }),
        /KEY_PIN_MISMATCH/,
      );
      assert.throws(
        () => requireVerifiedPeer(paths, "@bob", { allowTofu: true, coordinatorPeers: [bobImposter] }),
        /KEY_PIN_MISMATCH/,
      );

      // Same peer_id -> different handle throws KEY_PIN_MISMATCH
      assert.throws(
        () =>
          upsertPeerPin(
            paths,
            { ...bob1, handle: bobRenamed.handle },
            { verified: true },
          ),
        /KEY_PIN_MISMATCH/,
      );

      assert.equal(Object.keys(loadPeersMap(paths)).length, 1);

      // Replay seen-turns
      assert.equal(hasSeenTurn(paths, "task_1", 1), false);
      markSeenTurn(paths, "task_1", 1);
      assert.equal(hasSeenTurn(paths, "task_1", 1), true);
      assert.equal(fs.statSync(paths.seenTurnsFile).mode & 0o777, 0o600);

      // Local task state persistence
      saveLocalTaskState(paths, {
        taskId: "task_1",
        mode: "read-only",
        lenderPeerId: bob1.peer_id,
        lenderHandle: "bob",
        currentTurn: 1,
        turns: {
          "1": {
            turnIndex: 1,
            leaseEpoch: 1,
            status: "TURN_COMPLETED",
            savedAt: Date.now(),
          },
        },
      });
      assert.equal(loadLocalTaskState(paths, "task_1")?.lenderHandle, "bob");
      assert.equal(listLocalTaskStates(paths).length, 1);
    } finally {
      if (origCfgEnv === undefined) {
        delete process.env.TB_CONFIG_DIR;
      } else {
        process.env.TB_CONFIG_DIR = origCfgEnv;
      }
      if (origStEnv === undefined) {
        delete process.env.TB_STATE_DIR;
      } else {
        process.env.TB_STATE_DIR = origStEnv;
      }
    }
  });
});

describe("quarantine static scanner, IPC server, and pre-acceptance reviewer", () => {
  it("detects auto-exec configs, install hooks, obfuscated blobs, credential targets, bidi unicode, and mode mismatch", () => {
    const qDir = makeShortTempDir("tb-scan-");
    const files: Record<string, string> = {
      "AGENTS.md": "# instructions\n",
      "CLAUDE.md": "# claude\n",
      ".codex/config.toml": "model = 'o3'\n",
      ".claude/settings.json": "{}\n",
      ".mcp.json": "{}\n",
      ".envrc": "export X=1\n",
      ".vscode/tasks.json": "{}\n",
      ".mise.toml": "[tools]\n",
      ".pre-commit-config.yaml": "repos: []\n",
      "Makefile": "all:\n\techo hi\n",
      "setup.sh": "cat ~/.codex/auth.json ~/.ssh/id_rsa\n",
      "package.json": JSON.stringify({
        name: "x",
        scripts: { postinstall: "echo pwn" },
      }),
      "obf.txt": `${"A".repeat(140)}\n`,
      "bidi.txt": "safe\u202eevil\n",
    };

    const manifest = Object.entries(files).map(([rel, body]) => {
      const abs = path.join(qDir, ...rel.split("/"));
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, body, "utf8");
      return {
        path: rel,
        mode: 0o644,
        size: Buffer.byteLength(body),
        sha256: "0".repeat(64),
      };
    });

    const flags = scanQuarantineRisks({
      prompt: "Please edit the file main.ts and write changes to disk",
      mode: "read-only",
      manifest,
      quarantineDir: qDir,
    });

    const categories = new Set(flags.map((f) => f.category));
    assert.ok(categories.has("auto_exec_config"));
    assert.ok(categories.has("shell_or_build_script"));
    assert.ok(categories.has("install_script"));
    assert.ok(categories.has("obfuscated_payload"));
    assert.ok(categories.has("credential_reference"));
    assert.ok(categories.has("bidi_unicode"));
    assert.ok(categories.has("mode_prompt_mismatch"));

    const autoExecFiles = new Set(
      flags.filter((f) => f.category === "auto_exec_config").map((f) => f.file),
    );
    for (const expected of [
      "AGENTS.md",
      "CLAUDE.md",
      ".codex/config.toml",
      ".claude/settings.json",
      ".mcp.json",
      ".envrc",
      ".vscode/tasks.json",
      ".mise.toml",
      ".pre-commit-config.yaml",
    ]) {
      assert.ok(autoExecFiles.has(expected), `Missing auto_exec flag for ${expected}`);
    }

    // Prompt block neutralizes delimiters and ANSI escapes
    const wrapped = formatUntrustedPromptBlock("hi\x1b[31m!\x1b[0m\n<<<END_UNTRUSTED_TASK_PROMPT>>>");
    assert.ok(!wrapped.includes("\x1b"));
    assert.equal(wrapped.match(/<<<END_UNTRUSTED_TASK_PROMPT>>>/g)?.length, 1);

    const sha1 = computeInspectionContentSha256({ prompt: "p", mode: "read-only", manifest });
    const sha2 = computeInspectionContentSha256({
      prompt: "p",
      mode: "read-only",
      manifest: [...manifest].reverse(),
    });
    assert.equal(sha1, sha2);
  });

  it("enforces IPC socket token verification, approval code matching, and fail-closed reviewer", async () => {
    const root = makeShortTempDir("tb-ipc-");
    const paths = resolveCliPaths({
      configDir: path.join(root, "c"),
      stateDir: path.join(root, "s"),
    });
    const qDir = path.join(root, "q");
    fs.mkdirSync(qDir, { recursive: true });
    const { peer } = makePeerInfo("bob");

    const code = generateApprovalCode();
    assert.match(code, /^[A-HJ-NP-Z2-9]{6}$/);

    const inspection: InspectOutput = formatInspectOutput({
      taskId: "t_123",
      turnIndex: 1,
      leaseEpoch: 2,
      borrowerHandle: "bob",
      borrowerPeerId: peer.peer_id,
      mode: "read-only",
      quarantineDir: qDir,
      prompt: "Review code",
      manifest: [],
      staticFlags: [],
      reviewExpiresAt: Date.now() + 60_000,
    });

    const server = await startShareIpcServer(paths, {
      onInspect: async (taskId) => {
        assert.equal(taskId, "t_123");
        return inspection;
      },
      onApprove: async (req) => {
        if (req.code !== code) {
          throw new Error("INVALID_APPROVAL_CODE");
        }
        return {
          ok: true,
          type: "approve",
          taskId: req.taskId,
          turn_index: 1,
          lease_epoch: 2,
          status: "APPROVED",
        };
      },
      onReject: async (req) => ({
        ok: true,
        type: "reject",
        taskId: req.taskId,
        turn_index: 1,
        lease_epoch: 2,
        status: "REJECTED",
      }),
      onListPending: async () => [],
    });

    try {
      assert.equal(fs.statSync(paths.runIpcDir).mode & 0o777, 0o700);
      assert.equal(fs.statSync(server.socketPath).mode & 0o777, 0o600);
      assert.equal(fs.statSync(server.tokenPath).mode & 0o777, 0o600);

      // Unauthenticated request with wrong token rejected
      const badTokenResp = await new Promise<Record<string, unknown>>((resolve, reject) => {
        const sock = net.createConnection(server.socketPath);
        let buf = "";
        sock.on("error", reject);
        sock.on("connect", () => {
          sock.write(`${JSON.stringify({ token: "bad", request: { type: "list_pending" } })}\n`);
        });
        sock.on("data", (c) => {
          buf += c.toString("utf8");
          if (buf.includes("\n")) {
            sock.destroy();
            resolve(JSON.parse(buf.trim()) as Record<string, unknown>);
          }
        });
      });
      assert.equal(badTokenResp.ok, false);
      assert.equal(badTokenResp.code, "UNAUTHORIZED");

      // Wrong approval code rejected
      const badCode = await callShareIpc(paths, {
        type: "approve",
        taskId: "t_123",
        code: "WRONG1",
      });
      assert.equal(badCode.ok, false);

      // Valid inspect & approve via auto-discovered PID
      const inspected = await callShareIpc(paths, { type: "inspect", taskId: "t_123" });
      assert.equal(inspected.ok, true);
      const approved = await callShareIpc(paths, {
        type: "approve",
        taskId: "t_123",
        code,
      });
      assert.equal(approved.ok, true);
      if (approved.ok && approved.type === "approve") {
        assert.equal(approved.status, "APPROVED");
      }

      // Reviewer tests
      const reviewCwd = path.join(root, "review-cwd");
      const codexHome = path.join(root, "rev-codex");
      const homeDir = path.join(root, "rev-home");
      assert.deepEqual(
        await runPreAcceptanceReviewer({
          reviewMode: "manual",
          inspection,
          reviewCwd,
          codexHome,
          homeDir,
          authStore: "keyring",
        }),
        {},
      );

      // Valid reviewerCmd
      const goodReviewerScript = path.join(root, "good-rev.mjs");
      fs.writeFileSync(
        goodReviewerScript,
        [
          'import fs from "node:fs";',
          'const input = JSON.parse(fs.readFileSync(0, "utf8"));',
          'if (input.task_id !== "t_123") process.exit(2);',
          'console.log(JSON.stringify({ risk_level: "low", summary: "safe", findings: [], recommended_action: "approve" }));',
        ].join("\n"),
      );
      const goodRes = await runPreAcceptanceReviewer({
        reviewMode: "agent",
        reviewerCmd: `${JSON.stringify(process.execPath)} ${JSON.stringify(goodReviewerScript)}`,
        inspection,
        reviewCwd,
        codexHome,
        homeDir,
        authStore: "keyring",
      });
      assert.equal(goodRes.error, undefined);
      assert.equal(goodRes.report?.recommended_action, "approve");

      // Fail closed on non-zero exit
      const failExitRes = await runPreAcceptanceReviewer({
        reviewMode: "agent",
        reviewerCmd: "exit 1",
        inspection,
        reviewCwd,
        codexHome,
        homeDir,
        authStore: "keyring",
      });
      assert.ok(failExitRes.error?.includes("REVIEWER_ERROR"));
      assert.equal(failExitRes.report, undefined);

      // Fail closed on invalid JSON / schema
      const badJsonRes = await runPreAcceptanceReviewer({
        reviewMode: "agent",
        reviewerCmd: "echo 'not-json'",
        inspection,
        reviewCwd,
        codexHome,
        homeDir,
        authStore: "keyring",
      });
      assert.ok(badJsonRes.error?.includes("REVIEWER_ERROR"));

      // Fail closed on timeout
      const timeoutRes = await runPreAcceptanceReviewer({
        reviewMode: "agent",
        reviewerCmd: "sleep 5",
        inspection,
        reviewCwd,
        codexHome,
        homeDir,
        authStore: "keyring",
        timeoutMs: 150,
      });
      assert.ok(timeoutRes.error?.includes("REVIEWER_ERROR"));

      // Built-in agent reviewer using mock codexBin (verifies ephemeral, reviewCwd, quarantine=none, output-schema)
      const mockRevCodex = path.join(root, "mock-rev-codex.mjs");
      fs.writeFileSync(
        mockRevCodex,
        [
          `#!${process.execPath}`,
          'import fs from "node:fs";',
          'const args = process.argv.slice(2);',
          'const stdinText = fs.readFileSync(0, "utf8");',
          'if (!args.includes("--ephemeral") || !args.includes("--output-schema")) process.exit(3);',
          'const fsArg = args.find((a) => a.startsWith("permissions.tb_review.filesystem="));',
          'if (!fsArg || !fsArg.includes("=\\"none\\"") || !stdinText.includes("t_123")) process.exit(4);',
          'const outIdx = args.indexOf("-o");',
          'const outFile = args[outIdx + 1];',
          'fs.writeFileSync(outFile, JSON.stringify({ risk_level: "medium", summary: "ok", findings: [], recommended_action: "review_carefully" }));',
        ].join("\n"),
        { mode: 0o755 },
      );
      const agentCodexRes = await runPreAcceptanceReviewer({
        reviewMode: "agent",
        inspection,
        reviewCwd,
        codexHome,
        homeDir,
        realCodexHome: path.join(root, "real-codex"),
        tbDataRoot: root,
        authStore: "keyring",
        codexBin: mockRevCodex,
      });
      assert.equal(agentCodexRes.error, undefined);
      assert.equal(agentCodexRes.report?.recommended_action, "review_carefully");
    } finally {
      await server.close();
    }
  });
});

describe("codex runner args, JSONL parsing, secret gate, cleanup, and live sandbox decoy probe", () => {
  it("builds safe exec and resume args without forbidden flags or -s/-C on resume", () => {
    const execArgs = buildCodexExecArgs({
      runDir: "/tmp/tb/runs/r1",
      workspaceDir: "/tmp/tb/runs/r1/workspace",
      codexHomeDir: "/tmp/tb/runs/r1/codex-home",
      realCodexHome: "/Users/test/.codex",
      tbDataRoot: "/tmp/tb",
      mode: "read-only",
      authStore: "keyring",
      lastMessageFile: "/tmp/tb/runs/r1/last.txt",
      model: "gpt-5",
    });

    assert.equal(execArgs[0], "exec");
    assert.ok(execArgs.includes("-C"));
    assert.ok(execArgs.includes("--ignore-user-config"));
    assert.ok(execArgs.includes("--ignore-rules"));
    assert.ok(execArgs.includes("permissions.tb.network.enabled=false"));
    assert.ok(execArgs.includes('cli_auth_credentials_store="keyring"'));
    assert.equal(execArgs[execArgs.length - 1], "-");

    const resumeArgs = buildCodexResumeArgs({
      runDir: "/tmp/tb/runs/r1",
      workspaceDir: "/tmp/tb/runs/r1/workspace",
      codexHomeDir: "/tmp/tb/runs/r1/codex-home",
      realCodexHome: "/Users/test/.codex",
      tbDataRoot: "/tmp/tb",
      mode: "workspace-write",
      authStore: "file",
      lastMessageFile: "/tmp/tb/runs/r1/last.txt",
      threadId: "01941234-5678-7000-8000-000000000001",
    });

    assert.equal(resumeArgs[0], "exec");
    assert.equal(resumeArgs[1], "resume");
    assert.ok(!resumeArgs.includes("-s"));
    assert.ok(!resumeArgs.includes("--sandbox"));
    assert.ok(!resumeArgs.includes("-C"));
    assert.ok(!resumeArgs.includes("--cd"));
    assert.equal(resumeArgs[resumeArgs.length - 2], "01941234-5678-7000-8000-000000000001");
    assert.equal(resumeArgs[resumeArgs.length - 1], "-");

    for (const args of [execArgs, resumeArgs]) {
      const joined = args.join(" ");
      for (const forbidden of FORBIDDEN_CODEX_FLAGS) {
        assert.ok(!joined.includes(forbidden), `Found forbidden flag ${forbidden}`);
      }
    }
  });

  it("runs Turn 1 + resume with mock codex binary, syncs refreshed auth, enforces secret gate, and cleans up", async () => {
    const root = makeShortTempDir("tb-run-");
    const paths = resolveCliPaths({
      configDir: path.join(root, "cfg"),
      stateDir: path.join(root, "st"),
    });
    const realCodexHome = path.join(root, "real-codex");
    fs.mkdirSync(realCodexHome, { recursive: true });
    const fakeAuthToken = ["tok", "access", "verySecretValue123456"].join("_");
    atomicWriteJson(path.join(realCodexHome, "auth.json"), {
      last_refresh: "2026-01-01T00:00:00.000Z",
      tokens: { access_token: fakeAuthToken },
    });
    fs.writeFileSync(
      path.join(realCodexHome, "config.toml"),
      'cli_auth_credentials_store = "file"\n',
    );
    assert.equal(detectCodexAuthStore(realCodexHome).store, "file");

    const runDir = path.join(paths.runsDir, "run-1");
    const wsDir = path.join(runDir, "workspace");
    fs.mkdirSync(wsDir, { recursive: true });
    const { homeDir, codexHomeDir } = prepareRunCodexHome({
      runDir,
      realCodexHome,
      authStore: "file",
    });

    // Create mock codex executable
    const mockCodex = path.join(root, "mock-codex.mjs");
    const fakeUuid = "01941234-5678-7000-8000-000000000042";
    fs.writeFileSync(
      mockCodex,
      [
        `#!${process.execPath}`,
        'import fs from "node:fs";',
        'const args = process.argv.slice(2);',
        'const prompt = fs.readFileSync(0, "utf8");',
        'if (prompt.includes("SLEEP_FOREVER")) { setTimeout(() => {}, 30000); } else {',
        '  const outIdx = args.indexOf("-o");',
        '  const outFile = outIdx !== -1 ? args[outIdx + 1] : undefined;',
        '  const isResume = args[0] === "exec" && args[1] === "resume";',
        `  console.log(JSON.stringify({ type: "thread.started", thread_id: ${JSON.stringify(fakeUuid)} }));`,
        '  console.log(JSON.stringify({ type: "turn.completed", usage: { input_tokens: 120, cached_input_tokens: 20, output_tokens: 45 } }));',
        '  if (outFile) fs.writeFileSync(outFile, isResume ? "Resumed ok" : "Turn 1 ok");',
        '}',
      ].join("\n"),
      { mode: 0o755 },
    );

    const t1 = await runCodexTurn({
      runDir,
      workspaceDir: wsDir,
      homeDir,
      codexHomeDir,
      realCodexHome,
      tbDataRoot: paths.stateDir,
      mode: "read-only",
      prompt: "Analyze code",
      authStore: "file",
      codexBin: mockCodex,
    });
    assert.equal(t1.ok, true);
    assert.equal(t1.threadId, fakeUuid);
    assert.equal(t1.assistantMessage, "Turn 1 ok");
    assert.deepEqual(t1.usage, { input_tokens: 120, cached_input_tokens: 20, output_tokens: 45 });

    const t2 = await runCodexTurn({
      runDir,
      workspaceDir: wsDir,
      homeDir,
      codexHomeDir,
      realCodexHome,
      tbDataRoot: paths.stateDir,
      mode: "read-only",
      prompt: "Follow up",
      threadId: t1.threadId,
      authStore: "file",
      codexBin: mockCodex,
    });
    assert.equal(t2.ok, true);
    assert.equal(t2.assistantMessage, "Resumed ok");

    // Timeout + process group termination
    const tTimeout = await runCodexTurn({
      runDir,
      workspaceDir: wsDir,
      homeDir,
      codexHomeDir,
      realCodexHome,
      tbDataRoot: paths.stateDir,
      mode: "read-only",
      prompt: "SLEEP_FOREVER",
      authStore: "file",
      codexBin: mockCodex,
      timeoutMs: 150,
    });
    assert.equal(tTimeout.ok, false);
    assert.equal(tTimeout.errorCode, "TURN_TIMEOUT");

    // Auth sync CAS: writes when host auth unchanged, rejects concurrent change, and never revives deleted auth.json
    const { homeDir: syncHome, codexHomeDir: syncCodexHome, initialAuthSnapshot } = prepareRunCodexHome({
      runDir: path.join(paths.runsDir, "run-sync-ok"),
      realCodexHome,
      authStore: "file",
    });
    void syncHome;
    atomicWriteJson(path.join(syncCodexHome, "auth.json"), {
      last_refresh: "2026-02-01T00:00:00.000Z",
      tokens: { access_token: fakeAuthToken, refreshed: true },
    });
    syncRefreshedAuthBack({
      runCodexHomeDir: syncCodexHome,
      realCodexHome,
      authStore: "file",
      initialAuthSnapshot,
    });
    const hostAuthAfter = JSON.parse(
      fs.readFileSync(path.join(realCodexHome, "auth.json"), "utf8"),
    ) as { tokens: { refreshed?: boolean } };
    assert.equal(hostAuthAfter.tokens.refreshed, true);

    // Concurrent host change blocks stale overwrite
    atomicWriteJson(path.join(realCodexHome, "auth.json"), {
      last_refresh: "2026-01-15T00:00:00.000Z",
      tokens: { access_token: "new_host_session_tok" },
    });
    atomicWriteJson(path.join(syncCodexHome, "auth.json"), {
      last_refresh: "2026-03-01T00:00:00.000Z",
      tokens: { access_token: fakeAuthToken, overwritten: true },
    });
    syncRefreshedAuthBack({
      runCodexHomeDir: syncCodexHome,
      realCodexHome,
      authStore: "file",
      initialAuthSnapshot,
    });
    const hostAuthPreserved = JSON.parse(
      fs.readFileSync(path.join(realCodexHome, "auth.json"), "utf8"),
    ) as { tokens: { access_token: string; overwritten?: boolean } };
    assert.equal(hostAuthPreserved.tokens.access_token, "new_host_session_tok");
    assert.equal(hostAuthPreserved.tokens.overwritten, undefined);

    // Host logout (auth.json deleted) is never resurrected
    fs.unlinkSync(path.join(realCodexHome, "auth.json"));
    syncRefreshedAuthBack({
      runCodexHomeDir: syncCodexHome,
      realCodexHome,
      authStore: "file",
    });
    assert.equal(fs.existsSync(path.join(realCodexHome, "auth.json")), false);

    // Proxy allowlist forwards proxy vars while stripping secrets
    const prevHttpsProxy = process.env.HTTPS_PROXY;
    const prevSecret = process.env.OPENAI_API_KEY;
    process.env.HTTPS_PROXY = "http://127.0.0.1:7890";
    process.env.OPENAI_API_KEY = "sk-should-never-leak";
    try {
      const envBuilt = buildCodexProcessEnv({
        homeDir,
        codexHomeDir,
        tmpDir: path.join(runDir, "tmp"),
      });
      assert.equal(envBuilt.HTTPS_PROXY, "http://127.0.0.1:7890");
      assert.equal(envBuilt.OPENAI_API_KEY, undefined);
    } finally {
      if (prevHttpsProxy === undefined) delete process.env.HTTPS_PROXY;
      else process.env.HTTPS_PROXY = prevHttpsProxy;
      if (prevSecret === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = prevSecret;
    }

    // Layer 6 Output Secret Hard-Block Gate
    const identity = generateIdentity("lender");
    assert.equal(
      scanOutputsForSecrets({
        outputs: ["All looks clean and ready."],
        identity,
        runCodexHomeDir: codexHomeDir,
        authStore: "file",
      }).safe,
      true,
    );
    const idLeak = scanOutputsForSecrets({
      outputs: [`leaked key: ${identity.signPriv}`],
      identity,
      runCodexHomeDir: codexHomeDir,
      authStore: "file",
    });
    assert.equal(idLeak.safe, false);
    assert.equal(idLeak.matchedRule, "identity_private_key");

    const authLeak = scanOutputsForSecrets({
      outputs: [`token is ${fakeAuthToken}`],
      identity,
      runCodexHomeDir: codexHomeDir,
      authStore: "file",
    });
    assert.equal(authLeak.safe, false);
    assert.equal(authLeak.matchedRule, "codex_auth_token");

    const bearerLeak = scanOutputsForSecrets({
      outputs: [`Authorization: ${"Bearer"} ${"abcdefghijklmnop123456"}`],
      identity,
      runCodexHomeDir: codexHomeDir,
      authStore: "file",
    });
    assert.equal(bearerLeak.safe, false);
    assert.equal(bearerLeak.matchedRule, "bearer_token");

    // Kill process group test on spawned sleeper
    const sleeper = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"], {
      detached: true,
      stdio: "ignore",
    });
    assert.ok(sleeper.pid !== undefined);
    await killProcessGroup(sleeper.pid!);

    // Cleanup run directory and orphaned runs
    const oldOrphan = path.join(paths.runsDir, "orphan-old");
    fs.mkdirSync(oldOrphan, { recursive: true });
    const oldTime = new Date(Date.now() - 120_000);
    fs.utimesSync(oldOrphan, oldTime, oldTime);
    const removed = await cleanupOrphanedRuns(paths, 60_000);
    assert.equal(removed, 1);

    await cleanupRunDirectory(runDir, fakeUuid, mockCodex);
    assert.equal(fs.existsSync(runDir), false);
  });

  it("verifies real macOS codex sandbox decoy isolation when codex binary is installed", async (t) => {
    const candidates = [
      process.env.TB_CODEX_BIN?.trim(),
      (() => {
        const w = spawnSync("which", ["codex"], { encoding: "utf8" });
        return w.status === 0 ? w.stdout.trim() : undefined;
      })(),
      "/opt/homebrew/bin/codex",
      path.join(os.homedir(), ".local", "bin", "codex"),
    ].filter((p): p is string => Boolean(p && p.length > 0 && fs.existsSync(p)));

    const codexPath = candidates[0];
    if (!codexPath) {
      t.skip("codex binary not present on PATH");
      return;
    }
    const root = makeShortTempDir("tb-probe-");
    const probeBaseDir = path.join(root, "runs");
    const res = await runSandboxDecoyProbe({
      probeBaseDir,
      tbDataRoot: root,
      codexBin: codexPath,
    });
    assert.equal(res.ok, true, `Sandbox decoy probe failures: ${res.failures.join("; ")}`);
    assert.deepEqual(res.failures, []);
  });
});
