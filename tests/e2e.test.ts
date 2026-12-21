import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import {
  encryptBlobPayload,
  formatFingerprint,
  loadIdentityFile,
} from "../packages/crypto/dist/src/index.js";
import {
  RequestPayloadSchema,
  calculatePoints,
} from "../packages/protocol/dist/src/index.js";
import {
  createCoordinatorServer,
  createInvite,
  type CoordinatorServerInstance,
} from "../apps/server/dist/src/server.js";
import {
  CoordinatorClient,
} from "../apps/cli/dist/src/net/client.js";
import {
  resolveCliPaths,
  verifyPeerOutOfBand,
} from "../apps/cli/dist/src/core/index.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const TB_BIN = path.join(REPO_ROOT, "apps/cli/dist/src/index.js");
const MOCK_CODEX = path.join(REPO_ROOT, "tests/fixtures/mock-codex.mjs");
const REAL_CODEX = (() => {
  const candidates = [
    (() => {
      const w = spawnSync("which", ["codex"], { encoding: "utf8" });
      return w.status === 0 ? w.stdout.trim() : undefined;
    })(),
    "/opt/homebrew/bin/codex",
    path.join(os.homedir(), ".local", "bin", "codex"),
  ];
  return candidates.find((c): c is string => Boolean(c && fs.existsSync(c))) ?? "/opt/homebrew/bin/codex";
})();

interface PeerHarness {
  handle: string;
  configDir: string;
  stateDir: string;
  codexHome: string;
  env: NodeJS.ProcessEnv;
}

interface ShareProc {
  proc: ChildProcess;
  getLogs: () => string;
  waitForCode: (taskId?: string, afterOffset?: number) => Promise<{ code: string; offset: number }>;
  waitForLog: (regex: RegExp, afterOffset?: number, timeoutMs?: number) => Promise<{ match: RegExpExecArray; offset: number }>;
  stop: (signal?: NodeJS.Signals) => Promise<void>;
}

function makeShortRoot(): string {
  return fs.mkdtempSync("/tmp/tb-e2e-");
}

function setupPeerHarness(root: string, handle: string, extraEnv?: Record<string, string>): PeerHarness {
  const peerDir = path.join(root, `peer-${handle}`);
  const configDir = path.join(peerDir, "cfg");
  const stateDir = path.join(peerDir, "st");
  const codexHome = path.join(peerDir, "codex");
  fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(codexHome, { recursive: true, mode: 0o700 });
  fs.writeFileSync(
    path.join(codexHome, "auth.json"),
    JSON.stringify({ tokens: { access_token: `tok_${handle}_secret_value_12345` }, last_refresh: "2026-12-21T00:00:00Z" }),
    { mode: 0o600 },
  );
  fs.writeFileSync(
    path.join(codexHome, "config.toml"),
    'cli_auth_credentials_store = "file"\n',
    { mode: 0o600 },
  );
  return {
    handle,
    configDir,
    stateDir,
    codexHome,
    env: {
      ...process.env,
      TB_CONFIG_DIR: configDir,
      TB_STATE_DIR: stateDir,
      CODEX_HOME: codexHome,
      TB_CODEX_BIN: MOCK_CODEX,
      TB_ALLOW_NON_TTY_CODE_STDOUT: "1",
      ...extraEnv,
    },
  };
}

const PTY_WRAPPER_PY = [
  "import os, pty, sys",
  "master, slave = pty.openpty()",
  "pid = os.fork()",
  "if pid == 0:",
  "    os.setsid()",
  "    os.dup2(slave, 0); os.dup2(slave, 1); os.dup2(slave, 2)",
  "    os.close(master); os.close(slave)",
  "    os.execvp(sys.argv[1], sys.argv[1:])",
  "os.close(slave)",
  "while True:",
  "    try:",
  "        data = os.read(master, 4096)",
  "        if not data: break",
  "        sys.stdout.buffer.write(data)",
  "        sys.stdout.buffer.flush()",
  "    except OSError:",
  "        break",
  "os.close(master)",
  "_, st = os.waitpid(pid, 0)",
  "sys.exit(os.waitstatus_to_exitcode(st))",
].join("\n");

async function runTb(
  peer: PeerHarness,
  args: string[],
  opts?: { cwd?: string; input?: string; pty?: boolean; expectFail?: boolean; allowNonZero?: boolean },
): Promise<{ stdout: string; stderr: string; status: number }> {
  const result = await new Promise<{ stdout: string; stderr: string; status: number }>((resolve) => {
    const cmd = opts?.pty ? "python3" : process.execPath;
    const cmdArgs = opts?.pty ? ["-c", PTY_WRAPPER_PY, process.execPath, TB_BIN, ...args] : [TB_BIN, ...args];
    const child = spawn(cmd, cmdArgs, {
      cwd: opts?.cwd ?? REPO_ROOT,
      env: peer.env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
    }, 30_000);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ stdout, stderr, status: code ?? 1 });
    });
    if (opts?.input !== undefined && !opts?.pty) {
      child.stdin.end(opts.input, "utf8");
    } else {
      child.stdin.end();
    }
  });

  if (!opts?.expectFail && !opts?.allowNonZero && result.status !== 0) {
    throw new Error(
      `tb ${args.join(" ")} failed (status=${result.status}):\nSTDOUT:\n${result.stdout}\nSTDERR:\n${result.stderr}`,
    );
  }
  return result;
}

function startShareBg(peer: PeerHarness, extraArgs: string[] = []): ShareProc {
  const proc = spawn(
    process.execPath,
    [TB_BIN, "share", "--no-tui", "--hours", "1", "--max-tasks", "10", "--max-tokens", "500k", ...extraArgs],
    {
      cwd: REPO_ROOT,
      env: peer.env,
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  let logs = "";
  proc.stdout.on("data", (d) => {
    logs += d.toString("utf8");
  });
  proc.stderr.on("data", (d) => {
    logs += d.toString("utf8");
  });

  const waitForLog = async (
    regex: RegExp,
    afterOffset = 0,
    timeoutMs = 15_000,
  ): Promise<{ match: RegExpExecArray; offset: number }> => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (proc.exitCode !== null && !regex.test(logs.slice(afterOffset))) {
        throw new Error(`tb share (${peer.handle}) exited early (${proc.exitCode}):\n${logs}`);
      }
      const slice = logs.slice(afterOffset);
      const m = regex.exec(slice);
      if (m) {
        return { match: m, offset: afterOffset + m.index + m[0].length };
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`Timeout waiting for ${regex} on ${peer.handle} share logs:\n${logs}`);
  };

  const waitForCode = async (taskId?: string, afterOffset = 0): Promise<{ code: string; offset: number }> => {
    if (taskId) {
      const taskHint = await waitForLog(new RegExp(`\\[PENDING_REVIEW\\] task=${taskId}`), afterOffset);
      const codeMatch = await waitForLog(/Approval Code \(stdout only\): ([A-Za-z0-9]{6})/, taskHint.offset);
      return { code: codeMatch.match[1]!, offset: codeMatch.offset };
    }
    const codeMatch = await waitForLog(/Approval Code \(stdout only\): ([A-Za-z0-9]{6})/, afterOffset);
    return { code: codeMatch.match[1]!, offset: codeMatch.offset };
  };

  const stop = async (signal: NodeJS.Signals = "SIGINT"): Promise<void> => {
    if (proc.exitCode !== null) {
      return;
    }
    proc.kill(signal);
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => {
        proc.kill("SIGKILL");
        resolve();
      }, 4_000);
      proc.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });
  };

  return { proc, getLogs: () => logs, waitForCode, waitForLog, stop };
}

describe("Token Bank MVP 8-Scenario End-to-End Acceptance Suite", () => {
  let root: string;
  let serverUrl: string;
  let blobDir: string;
  let server: CoordinatorServerInstance;
  let serverHandle: Awaited<ReturnType<CoordinatorServerInstance["start"]>>;
  let alice: PeerHarness;
  let bob: PeerHarness;
  let carol: PeerHarness;
  let repoDir: string;

  before(async () => {
    fs.chmodSync(MOCK_CODEX, 0o755);
    fs.chmodSync(TB_BIN, 0o755);

    root = makeShortRoot();
    blobDir = path.join(root, "blobs");
    const dbPath = path.join(root, "tb.db");

    server = createCoordinatorServer({
      addr: "127.0.0.1:0",
      dbPath,
      blobDir,
      reapIntervalMs: 60_000,
    });
    serverHandle = await server.start();
    serverUrl = serverHandle.url;

    alice = setupPeerHarness(root, "alice");
    bob = setupPeerHarness(root, "bob");
    carol = setupPeerHarness(root, "carol");

    for (const peer of [alice, bob, carol]) {
      const inv = createInvite(server.db, { label: peer.handle, ttlMs: 600_000 });
      await runTb(peer, ["join", serverUrl, "--name", peer.handle, "--invite-stdin"], {
        input: `${inv.token}\n`,
      });
    }

    // Mutually verify fingerprints out-of-band
    const allPeers = [alice, bob, carol].map((p) => {
      const id = loadIdentityFile(resolveCliPaths({ configDir: p.configDir, stateDir: p.stateDir }).identityFile);
      return {
        harness: p,
        id,
        info: {
          peer_id: id.peerId,
          handle: p.handle,
          sign_pub: id.signPub,
          enc_pub: id.encPub,
          key_bind_sig: id.keyBindSig,
        },
      };
    });

    for (const self of allPeers) {
      const selfPaths = resolveCliPaths({ configDir: self.harness.configDir, stateDir: self.harness.stateDir });
      for (const other of allPeers) {
        if (other.id.peerId === self.id.peerId) {
          continue;
        }
        verifyPeerOutOfBand(selfPaths, other.info, formatFingerprint(other.id.fingerprint));
      }
    }

    // Create borrower Git repository
    repoDir = path.join(root, "borrower-repo");
    fs.mkdirSync(repoDir, { recursive: true });
    execFileSync("git", ["-C", repoDir, "init", "-q"]);
    execFileSync("git", ["-C", repoDir, "config", "user.name", "Alice"]);
    execFileSync("git", ["-C", repoDir, "config", "user.email", "alice@example.com"]);
    fs.writeFileSync(path.join(repoDir, "app.txt"), "init-line\n", "utf8");
    execFileSync("git", ["-C", repoDir, "add", "app.txt"]);
    execFileSync("git", ["-C", repoDir, "commit", "-q", "-m", "init"]);
  });

  after(async () => {
    await serverHandle?.close();
    if (root) {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("Scenario 1: live host codex sandbox decoy probe passes on macOS and tampered sandbox fails closed", async () => {
    if (fs.existsSync(REAL_CODEX)) {
      const doctorPeer = setupPeerHarness(root, "docprobe", { TB_CODEX_BIN: REAL_CODEX });
      const res = await runTb(doctorPeer, ["doctor", "--json"], { allowNonZero: true });
      const parsed = JSON.parse(res.stdout) as { sandboxIsolationOk: boolean; codexVersion?: string };
      assert.equal(parsed.sandboxIsolationOk, true);
      assert.ok(parsed.codexVersion);
    }

    const tamperedBin = path.join(root, "tampered-codex.sh");
    fs.writeFileSync(
      tamperedBin,
      `#!/bin/sh\nMOCK_SANDBOX_FAIL=1 exec ${JSON.stringify(process.execPath)} ${JSON.stringify(MOCK_CODEX)} "$@"\n`,
      { mode: 0o755 },
    );
    const tamperedPeer = setupPeerHarness(root, "tampered", { TB_CODEX_BIN: tamperedBin });
    const inv = createInvite(server.db, { label: "tampered", ttlMs: 60_000 });
    await runTb(tamperedPeer, ["join", serverUrl, "--name", "tampered", "--invite-stdin"], {
      input: `${inv.token}\n`,
    });
    const shareFail = await runTb(tamperedPeer, ["share", "--no-tui"], { expectFail: true });
    assert.notEqual(shareFail.status, 0);
    assert.match(shareFail.stderr + shareFail.stdout, /SANDBOX_READ_ISOLATION_UNAVAILABLE/);
  });

  it("Scenario 2: mandatory TTY + TUI code approval, inspect framing, and reject wipes quarantine with zero charge", async () => {
    const shareBob = startShareBg(bob, ["--allow-write"]);
    try {
      await shareBob.waitForLog(/Lender gate opened/);

      // Run task detached, reject first
      const run1 = await runTb(alice, ["run", "--write", "--to", "@bob", "--detach", "inspect then reject"], {
        cwd: repoDir,
        allowNonZero: true,
      });
      assert.equal(run1.status, 0, run1.stderr + run1.stdout);
      const task1Match = /task (t_[0-9a-f]+)/.exec(run1.stdout);
      assert.ok(task1Match?.[1], run1.stdout);
      const task1Id = task1Match[1];

      const { code: code1, offset: off1 } = await shareBob.waitForCode(task1Id);

      // tb inspect returns untrusted prompt framing and does NOT leak approval code
      const inspectRes = await runTb(bob, ["inspect", task1Id]);
      assert.equal(inspectRes.status, 0);
      assert.match(inspectRes.stdout, /<<<UNTRUSTED_TASK_PROMPT>>>/);
      assert.ok(!inspectRes.stdout.includes(code1), "tb inspect must never leak TUI approval code");

      // Non-TTY approve must be blocked
      const nonTtyApprove = await runTb(bob, ["approve", task1Id, "--code", code1], { expectFail: true });
      assert.notEqual(nonTtyApprove.status, 0);
      assert.match(nonTtyApprove.stderr + nonTtyApprove.stdout, /interactive TTY/i);

      // Wrong code in TTY must fail
      const wrongTty = await runTb(bob, ["approve", task1Id, "--code", "ZZZZZZ"], { pty: true, allowNonZero: true });
      assert.notEqual(wrongTty.status, 0);

      // Reject task
      const rejRes = await runTb(bob, ["reject", task1Id, "--reason", "not needed"]);
      assert.equal(rejRes.status, 0);
      await shareBob.waitForLog(/Wiped sandbox|Aborted pending review|Rejected/, off1);

      // Coordinator must NOT store plaintext prompt in tasks.title
      const detailAfterReject = server.db
        .prepare("SELECT title FROM tasks WHERE task_id = ?")
        .get(task1Id) as { title: string | null };
      assert.equal(detailAfterReject.title, null);

      // Wait briefly for cleanup & DB update
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(fs.readdirSync(path.join(bob.stateDir, "runs")).filter((f) => f.startsWith(task1Id)).length, 0);

      const ledgerAfterReject = await runTb(alice, ["ledger", "--json"]);
      const parsedLedger = JSON.parse(ledgerAfterReject.stdout) as { entries: unknown[] };
      assert.equal(parsedLedger.entries.length, 0);

      // Verify task status is REJECTED and gate tasks_used is still 0
      const gateRow = server.db
        .prepare("SELECT tasks_used FROM gates WHERE peer_id = ?")
        .get(loadIdentityFile(resolveCliPaths({ configDir: bob.configDir, stateDir: bob.stateDir }).identityFile).peerId) as { tasks_used: number };
      assert.equal(gateRow.tasks_used, 0);
    } finally {
      await shareBob.stop();
    }
  });

  it("Scenario 3: local read-only gate rejects rogue workspace-write lease and payload", async () => {
    const shareBob = startShareBg(bob); // NO --allow-write (default read-only)
    try {
      await shareBob.waitForLog(/Lender gate opened/);

      // Simulate a rogue coordinator / direct DB lease where mode=workspace-write despite bob gate allow_write=0
      const alicePaths = resolveCliPaths({ configDir: alice.configDir, stateDir: alice.stateDir });
      const bobPaths = resolveCliPaths({ configDir: bob.configDir, stateDir: bob.stateDir });
      const aliceId = loadIdentityFile(alicePaths.identityFile);
      const bobId = loadIdentityFile(bobPaths.identityFile);
      const aliceClient = new CoordinatorClient({ baseUrl: serverUrl, identity: aliceId });

      // Force bob's gate allow_write=1 in DB only (simulating compromised coordinator), while bob's local process has allowWrite=false!
      server.db.prepare("UPDATE gates SET allow_write = 1 WHERE peer_id = ?").run(bobId.peerId);
      const rogueLease = await aliceClient.leaseTask({
        mode: "workspace-write",
        target_peer: bobId.peerId,
        estimated_bytes: 512,
      });

      const payload = RequestPayloadSchema.parse({
        v: 1,
        task_id: rogueLease.task_id,
        turn_index: rogueLease.turn_index,
        mode: "workspace-write",
        prompt: "step1 rogue write",
        manifest: [],
        archive_tar_gz_b64: Buffer.from("invalid-should-not-matter", "utf8").toString("base64"),
      });
      const frame = encryptBlobPayload({
        plaintext: Buffer.from(JSON.stringify(payload), "utf8"),
        taskId: rogueLease.task_id,
        turnIndex: rogueLease.turn_index,
        leaseEpoch: rogueLease.lease_epoch,
        direction: "request",
        mode: "workspace-write",
        sender: aliceId,
        recipient: { peerId: bobId.peerId, encPub: bobId.encPub },
      });
      await aliceClient.uploadRequestBlob(rogueLease.task_id, rogueLease.turn_index, rogueLease.lease_epoch, frame);

      await shareBob.waitForLog(new RegExp(`Rejected ${rogueLease.task_id}:.*allow_write|MODE_NOT_ALLOWED`));
      const detail = await aliceClient.getTask(rogueLease.task_id);
      assert.equal(detail.turns[0]?.status, "REJECTED");
      assert.equal(detail.turns[0]?.error_code, "MODE_NOT_ALLOWED");
    } finally {
      await shareBob.stop();
    }
  });

  it("Scenario 4 & 5: crash-safe durable fetch-before-ACK, concurrency=1, lease_epoch fencing, and --detach recovery", async () => {
    const shareBob = startShareBg(bob);
    try {
      await shareBob.waitForLog(/Lender gate opened/);

      // Start task detached so we test concurrency=1 and offline fetch-before-ACK
      const runDetached = await runTb(alice, ["run", "--to", "@bob", "--detach", "read-only review"], {
        cwd: repoDir,
        allowNonZero: true,
      });
      assert.equal(runDetached.status, 0, runDetached.stderr + runDetached.stdout);
      const taskId = /task (t_[0-9a-f]+)/.exec(runDetached.stdout)![1]!;

      // While task is leased/pending, a second concurrent lease with short non-zero wait must fail on scheduler (concurrency=1)
      const secondRun = await runTb(alice, ["run", "--to", "@bob", "--wait", "100ms", "concurrent second"], {
        cwd: repoDir,
        expectFail: true,
      });
      assert.notEqual(secondRun.status, 0);

      const { code } = await shareBob.waitForCode(taskId);
      const appRes = await runTb(bob, ["approve", taskId, "--code", code], { pty: true, allowNonZero: true });
      assert.equal(appRes.status, 0, appRes.stderr + appRes.stdout);

      // Wait until RESULT_READY
      const alicePaths = resolveCliPaths({ configDir: alice.configDir, stateDir: alice.stateDir });
      const bobPaths = resolveCliPaths({ configDir: bob.configDir, stateDir: bob.stateDir });
      const aliceId = loadIdentityFile(alicePaths.identityFile);
      const bobId = loadIdentityFile(bobPaths.identityFile);
      const aliceClient = new CoordinatorClient({ baseUrl: serverUrl, identity: aliceId });
      const bobClient = new CoordinatorClient({ baseUrl: serverUrl, identity: bobId });

      let resultBlobId = "";
      let epoch = 0;
      for (let i = 0; i < 60; i += 1) {
        const d = await aliceClient.getTask(taskId);
        const t = d.turns[0];
        if (t?.status === "RESULT_READY" && t.result_blob) {
          resultBlobId = t.result_blob;
          epoch = t.lease_epoch;
          break;
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      assert.ok(resultBlobId, "Expected RESULT_READY blob");

      // Stale epoch result upload must be rejected (409 STALE_EPOCH)
      await assert.rejects(
        () =>
          bobClient.uploadTurnResult(taskId, 1, {
            lease_epoch: epoch + 99,
            status: "succeeded",
            usage: { input_tokens: 1, cached_input_tokens: 0, output_tokens: 1 },
            duration_ms: 10,
            encrypted_blob_b64: Buffer.from("stale-epoch-payload", "utf8").toString("base64"),
          }),
        (err: unknown) =>
          (err as { code?: string; status?: number }).code === "STALE_EPOCH" &&
          (err as { status?: number }).status === 409,
      );

      // Blob remains downloadable across repeated GET before ACK
      const b1 = await aliceClient.downloadBlob(resultBlobId);
      const b2 = await aliceClient.downloadBlob(resultBlobId);
      assert.deepEqual(b1, b2);

      // tb status recovers offline result, persists locally, and ACKs (burns disk blob)
      const stRes = await runTb(alice, ["status", taskId]);
      assert.equal(stRes.status, 0);

      await assert.rejects(
        () => aliceClient.downloadBlob(resultBlobId),
        (err: unknown) =>
          (err as { code?: string; status?: number }).code === "BLOB_NOT_FOUND" &&
          (err as { status?: number }).status === 404,
      );
      assert.equal(fs.existsSync(path.join(blobDir, `${resultBlobId}.bin`)), false);
      await runTb(alice, ["close", taskId]);
    } finally {
      await shareBob.stop();
    }
  });

  it("Scenario 6, 7 & 8: 3-turn incremental diff loop, failure rollback, divergence guard, explicit reroute to @carol, and full cleanup", async () => {
    const shareBob = startShareBg(bob, ["--allow-write"]);
    const shareCarol = startShareBg(carol, ["--allow-write"]);
    try {
      await shareBob.waitForLog(/Lender gate opened/);
      await shareCarol.waitForLog(/Lender gate opened/);

      // Auto-approve helper for bob on a specific turn
      const approveOn = async (proc: ShareProc, peer: PeerHarness, taskId?: string, offset = 0): Promise<{ taskId: string; offset: number }> => {
        const matchTid = taskId
          ? { taskId, offset }
          : await (async () => {
              const m = await proc.waitForLog(/\[PENDING_REVIEW\] task=(t_[0-9a-f]+)/, offset);
              return { taskId: m.match[1]!, offset: m.offset };
            })();
        const { code, offset: nextOff } = await proc.waitForCode(matchTid.taskId, offset);
        const appRes = await runTb(peer, ["approve", matchTid.taskId, "--code", code], { pty: true, allowNonZero: true });
        assert.equal(appRes.status, 0, appRes.stderr + appRes.stdout);
        return { taskId: matchTid.taskId, offset: nextOff };
      };

      // Turn 1 (step1 -> edits app.txt + creates added-turn-1.txt)
      const run1Promise = runTb(alice, ["run", "--write", "--to", "@bob", "step1"], { cwd: repoDir, allowNonZero: true });
      const t1Info = await approveOn(shareBob, bob);
      const taskId = t1Info.taskId;
      let bobOff = t1Info.offset;
      const run1 = await run1Promise;
      assert.equal(run1.status, 0, run1.stderr + run1.stdout);

      const apply1 = await runTb(alice, ["apply", taskId], { cwd: repoDir });
      assert.equal(apply1.status, 0);
      assert.match(fs.readFileSync(path.join(repoDir, "app.txt"), "utf8"), /line-turn-1/);
      assert.equal(fs.existsSync(path.join(repoDir, "added-turn-1.txt")), true);

      // Turn 2 (step2 -> incremental diff ONLY)
      const f2Promise = runTb(alice, ["followup", taskId, "step2"], { cwd: repoDir, allowNonZero: true });
      bobOff = (await approveOn(shareBob, bob, taskId, bobOff)).offset;
      const f2 = await f2Promise;
      assert.equal(f2.status, 0, f2.stderr + f2.stdout);

      const diff2 = await runTb(alice, ["diff", taskId, "--turn", "2"], { cwd: repoDir });
      assert.ok(!diff2.stdout.includes("+line-turn-1"), "Turn 2 diff must be incremental, not cumulative!");
      assert.match(diff2.stdout, /\+line-turn-2/);

      const apply2 = await runTb(alice, ["apply", taskId], { cwd: repoDir });
      assert.equal(apply2.status, 0);
      assert.match(fs.readFileSync(path.join(repoDir, "app.txt"), "utf8"), /line-turn-2/);

      // Turn 3a failure (MOCK_FAIL -> resets lender workspace to turn-2, zero ledger charge)
      const entriesBeforeFail = (JSON.parse((await runTb(alice, ["ledger", "--json"])).stdout) as { entries: unknown[] }).entries.length;
      const failPromise = runTb(alice, ["followup", taskId, "MOCK_FAIL"], { cwd: repoDir, allowNonZero: true });
      bobOff = (await approveOn(shareBob, bob, taskId, bobOff)).offset;
      const failRes = await failPromise;
      assert.notEqual(failRes.status, 0);
      const entriesAfterFail = (JSON.parse((await runTb(alice, ["ledger", "--json"])).stdout) as { entries: unknown[] }).entries.length;
      assert.equal(entriesAfterFail, entriesBeforeFail, "Failed turn must not add a ledger entry");

      // Turn 3b retry succeeds (step3 -> workspace was cleanly rolled back so diff applies cleanly!)
      const f3Promise = runTb(alice, ["followup", taskId, "step3"], { cwd: repoDir, allowNonZero: true });
      bobOff = (await approveOn(shareBob, bob, taskId, bobOff)).offset;
      const f3 = await f3Promise;
      assert.equal(f3.status, 0, f3.stderr + f3.stdout);
      const apply3 = await runTb(alice, ["apply", taskId], { cwd: repoDir });
      assert.equal(apply3.status, 0);
      assert.match(fs.readFileSync(path.join(repoDir, "app.txt"), "utf8"), /line-turn-3/);

      // Local divergence warning check
      fs.appendFileSync(path.join(repoDir, "app.txt"), "local-manual-edit\n", "utf8");
      const divBlocked = await runTb(alice, ["followup", taskId, "after-divergence"], {
        cwd: repoDir,
        expectFail: true,
      });
      assert.notEqual(divBlocked.status, 0);
      assert.match(divBlocked.stderr + divBlocked.stdout, /diverged/i);

      // Scenario 7: Bob goes offline -> follow-up without confirm refuses; --confirm-reroute @carol succeeds!
      await shareBob.stop();

      const rerouteRefused = await runTb(
        alice,
        ["followup", taskId, "--allow-diverged-resume", "after-reroute"],
        { cwd: repoDir, expectFail: true },
      );
      assert.notEqual(rerouteRefused.status, 0);
      assert.match(rerouteRefused.stderr + rerouteRefused.stdout, /Reroute confirmation required/i);

      const reroutePromise = runTb(
        alice,
        ["followup", taskId, "--allow-diverged-resume", "--confirm-reroute", "@carol", "after-reroute"],
        { cwd: repoDir, allowNonZero: true },
      );
      const carolApproved = await approveOn(shareCarol, carol, taskId);
      const rerouteRes = await reroutePromise;
      assert.equal(rerouteRes.status, 0, rerouteRes.stderr + rerouteRes.stdout);
      assert.ok(carolApproved.offset > 0);

      const applyCarol = await runTb(alice, ["apply", taskId], { cwd: repoDir });
      assert.equal(applyCarol.status, 0);
      assert.match(fs.readFileSync(path.join(repoDir, "app.txt"), "utf8"), /line-rerouted-carol/);

      // Verify soft ledger recorded exact expected points across all 4 succeeded turns
      const expectedPtsPerTurn = calculatePoints({
        input_tokens: 1000,
        cached_input_tokens: 200,
        output_tokens: 250,
      });
      assert.equal(expectedPtsPerTurn, 1820);
      const finalLedger = JSON.parse((await runTb(alice, ["ledger", "--json"])).stdout) as {
        entries: Array<{ task_id: string; points: number }>;
      };
      const taskEntries = finalLedger.entries.filter((e) => e.task_id === taskId);
      assert.equal(taskEntries.length, 4);
      for (const entry of taskEntries) {
        assert.equal(entry.points, 1820);
      }

      // Scenario 8: tb close triggers Carol workspace cleanup; orphan cleanup works on restart; SIGINT cleans all
      const closeRes = await runTb(alice, ["close", taskId]);
      assert.equal(closeRes.status, 0);
      await shareCarol.waitForLog(new RegExp(`Wiped sandbox for ${taskId}`)).catch(() => undefined);
      await new Promise((r) => setTimeout(r, 200));
      assert.equal(fs.readdirSync(path.join(carol.stateDir, "runs")).filter((d) => d.startsWith(taskId)).length, 0);
      assert.equal(fs.existsSync(path.join(carol.codexHome, "sessions")), false);

      await shareCarol.stop("SIGINT");
      assert.equal(fs.readdirSync(path.join(carol.stateDir, "run")).length, 0);

      // Orphan startup cleanup test
      const orphanDir = path.join(carol.stateDir, "runs", "orphan-crash-dir");
      fs.mkdirSync(orphanDir, { recursive: true });
      const oldTime = new Date(Date.now() - 45 * 60_000);
      fs.utimesSync(orphanDir, oldTime, oldTime);

      const shareCarol2 = startShareBg(carol);
      await shareCarol2.waitForLog(/Lender gate opened/);
      assert.equal(fs.existsSync(orphanDir), false, "Stale orphan run dir should be wiped on tb share startup");
      await shareCarol2.stop("SIGINT");
    } finally {
      await shareBob.stop();
      await shareCarol.stop();
    }
  });
});
