import { randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync } from "node:fs";
import path from "node:path";
import { encryptBlobPayload } from "@token-bank/crypto";
import {
  FollowupPayloadSchema,
  PROTOCOL_LIMITS,
  RequestPayloadSchema,
  parseTokenLimit,
  verifyModeParity,
  type DecisionResponse,
  type InspectOutput,
  type IpcApproveResponse,
  type IpcRejectResponse,
  type ManifestEntry,
  type PeerInfo,
  type PendingReviewSummary,
  type ReviewMode,
  type ResultPayload,
  type TaskMode,
  type WsTaskAssignedFrame,
} from "@token-bank/protocol";
import type { IsolatedGitContext, RunCodexTurnResult, ShareIpcServer } from "../core/contracts.js";
import {
  atomicWriteFile,
  atomicWriteJson,
  cleanupOrphanedRuns,
  cleanupRunDirectory,
  computeInspectionContentSha256,
  detectCodexAuthStore,
  escapeAnsi,
  extractIncrementalTurnDiff,
  formatInspectOutput,
  generateApprovalCode,
  hasSeenTurn,
  initIsolatedBaseline,
  killProcessGroup,
  markSeenTurn,
  prepareRunCodexHome,
  requireVerifiedPeer,
  resetWorkspaceToHead,
  runCodexTurn,
  runPreAcceptanceReviewer,
  runSandboxDecoyProbe,
  scanOutputsForSecrets,
  scanQuarantineRisks,
  startShareIpcServer,
  syncRefreshedAuthBack,
  validateAndExtractArchive,
} from "../core/index.js";
import { CoordinatorHttpError, CoordinatorWsClient } from "../net/client.js";
import { ShareTuiController } from "../tui/share-tui.js";
import {
  CliCommandError,
  parseDurationMs,
  requireLoadedClientContext,
  resolveRealCodexHome,
  sleep,
} from "./common.js";

export interface ShareCommandOptions {
  hours?: string | number;
  maxTasks?: string | number;
  maxTokens?: string;
  allowWrite?: boolean;
  review?: string;
  reviewerCmd?: string;
  reviewTimeout?: string;
  allowedModels?: string;
  sessionIdleTtl?: string;
  taskTimeout?: string;
  noTui?: boolean;
  tui?: boolean;
}

interface IncomingTurnJob {
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  mode: TaskMode;
  blobId: string;
  borrowerId: string;
  borrowerHandle: string;
  leaseExpiresAt: number;
}

interface RetainedSession {
  taskId: string;
  runDir: string;
  workspaceDir: string;
  gitContext: IsolatedGitContext;
  mode: TaskMode;
  threadId: string;
  borrowerPeerId: string;
  borrowerHandle: string;
  lastTurnIndex: number;
  manifest: ManifestEntry[];
  lastResultTreeSha256?: string;
  lastActivityAt: number;
}

type PendingDecisionAction =
  | {
      kind: "approve";
      source: "tui" | "ipc";
      resolveIpc?: (res: IpcApproveResponse) => void;
      rejectIpc?: (err: Error) => void;
    }
  | {
      kind: "reject";
      reason?: string;
      source: "tui" | "ipc";
      resolveIpc?: (res: IpcRejectResponse) => void;
      rejectIpc?: (err: Error) => void;
    }
  | { kind: "timeout" }
  | { kind: "cancelled"; reason?: string }
  | { kind: "killed" };

interface ActivePendingReview {
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  runDir: string;
  approvalCode: string; // Kept strictly in memory; never written to disk or IPC.
  inspection: InspectOutput;
  summary: PendingReviewSummary;
  expiresAt: number;
  settled: boolean;
  resolveDecision: (action: PendingDecisionAction) => void;
}

interface ActiveTurnContext {
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  status: "PENDING_REVIEW" | "APPROVED" | "RUNNING";
  runDir: string;
  childPid?: number;
  killed?: boolean;
  cancelled?: boolean;
}

function parsePositiveNumber(raw: string | number | undefined, fallback: number, label: string): number {
  if (raw === undefined) {
    return fallback;
  }
  const num = typeof raw === "number" ? raw : Number(raw);
  if (!Number.isFinite(num) || num <= 0) {
    throw new CliCommandError(`${label} must be a positive number.`);
  }
  return num;
}

function parsePositiveInt(raw: string | number | undefined, fallback: number, label: string): number {
  const num = parsePositiveNumber(raw, fallback, label);
  if (!Number.isInteger(num) || num <= 0) {
    throw new CliCommandError(`${label} must be a positive integer.`);
  }
  return num;
}

function constantTimeCodeEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function readChangedFileBuffersForSecretScan(
  workspaceDir: string,
  changedFiles: string[],
): Buffer[] {
  const buffers: Buffer[] = [];
  const rootDir = path.resolve(workspaceDir);
  for (const relPath of changedFiles) {
    const absPath = path.resolve(rootDir, ...relPath.split("/"));
    if (!absPath.startsWith(`${rootDir}${path.sep}`)) {
      continue;
    }
    try {
      const lst = lstatSync(absPath);
      if (lst.isSymbolicLink() || !lst.isFile() || lst.size > PROTOCOL_LIMITS.maxSingleFileBytes) {
        continue;
      }
      buffers.push(readFileSync(absPath));
    } catch {
      // Ignore deleted or unreadable files.
    }
  }
  return buffers;
}

function promoteQuarantineToWorkspace(quarantineDir: string, workspaceDir: string): void {
  if (existsSync(workspaceDir)) {
    rmSync(workspaceDir, { recursive: true, force: true });
  }
  renameSync(quarantineDir, workspaceDir);
  mkdirSync(quarantineDir, { recursive: true, mode: 0o700 });
}

export async function runShareCommand(options: ShareCommandOptions): Promise<void> {
  const hours = parsePositiveNumber(options.hours, 2, "--hours");
  const maxTasks = parsePositiveInt(options.maxTasks, 3, "--max-tasks");
  const maxTokens = parseTokenLimit(options.maxTokens ?? "500k");
  const allowWrite = Boolean(options.allowWrite);

  const rawReview = (options.review ?? "manual").trim().toLowerCase();
  if (rawReview !== "manual" && rawReview !== "agent") {
    throw new CliCommandError(
      `Invalid --review mode "${options.review}". Only "manual" or "agent" are permitted.`,
    );
  }
  const reviewMode: ReviewMode = rawReview;
  if (options.reviewerCmd && reviewMode !== "agent") {
    throw new CliCommandError("--reviewer-cmd requires --review agent.");
  }

  const reviewTimeoutMs = options.reviewTimeout
    ? parseDurationMs(options.reviewTimeout)
    : PROTOCOL_LIMITS.reviewTimeoutSec * 1_000;
  const sessionIdleTtlMs = options.sessionIdleTtl
    ? parseDurationMs(options.sessionIdleTtl)
    : PROTOCOL_LIMITS.sessionIdleTtlSec * 1_000;
  const taskTimeoutMs = options.taskTimeout ? parseDurationMs(options.taskTimeout) : 15 * 60_000;

  const allowedModels = options.allowedModels
    ? new Set(
        options.allowedModels
          .split(",")
          .map((m) => m.trim())
          .filter((m) => m.length > 0),
      )
    : undefined;

  const { paths, config, identity, client } = requireLoadedClientContext();
  const realCodexHome = resolveRealCodexHome();

  await cleanupOrphanedRuns(paths);

  const authDetect = detectCodexAuthStore(realCodexHome);
  if (authDetect.store === "unknown") {
    throw new CliCommandError(
      "Codex credentials not detected. Run 'codex login' and verify with 'tb doctor' first.",
    );
  }
  const authStore: "file" | "keyring" = authDetect.store;

  const probe = await runSandboxDecoyProbe({
    probeBaseDir: paths.runsDir,
    tbDataRoot: paths.stateDir,
  });
  if (!probe.ok) {
    throw new CliCommandError(
      `SANDBOX_READ_ISOLATION_UNAVAILABLE: refusing to open lender gate.\n${probe.failures.map((f) => `  - ${f}`).join("\n")}\nRun under a dedicated low-privilege OS user or container instead.`,
    );
  }

  const gateExpiresAt = Date.now() + Math.round(hours * 3_600_000);
  const coordHost = new URL(config.coordinatorUrl).host;

  let tasksUsed = 0;
  let tokensUsed = 0;
  let gateStatus: "OPEN" | "DRAINING" | "CLOSED" = "OPEN";
  let shuttingDown = false;
  let drainingExitRequested = false;

  const sessions = new Map<string, RetainedSession>();
  const seenJobKeys = new Set<string>();
  const jobQueue: IncomingTurnJob[] = [];
  let activeTurn: ActiveTurnContext | null = null;
  let activePending: ActivePendingReview | null = null;
  let processingJob = false;

  let ipcServer: ShareIpcServer | null = null;
  let wsClient: CoordinatorWsClient | null = null;
  let tui: ShareTuiController | null = null;

  let resolveExit!: () => void;
  const exitPromise = new Promise<void>((resolve) => {
    resolveExit = resolve;
  });

  const wipeSession = async (taskId: string, reason: string): Promise<void> => {
    const sess = sessions.get(taskId);
    if (!sess) {
      return;
    }
    sessions.delete(taskId);
    await cleanupRunDirectory(sess.runDir, sess.threadId).catch(() => undefined);
    tui?.logEvent(`Wiped sandbox for ${taskId} (${reason})`);
  };

  const evictOverflowSessions = async (protectedTaskId?: string): Promise<void> => {
    while (sessions.size > PROTOCOL_LIMITS.maxRetainedWorkspaces) {
      let oldest: RetainedSession | undefined;
      for (const s of sessions.values()) {
        if (s.taskId === protectedTaskId || activeTurn?.taskId === s.taskId) {
          continue;
        }
        if (!oldest || s.lastActivityAt < oldest.lastActivityAt) {
          oldest = s;
        }
      }
      if (!oldest) {
        break;
      }
      await wipeSession(oldest.taskId, "max retained workspaces reached");
    }
  };

  const wipeAllRuns = async (): Promise<void> => {
    const ids = [...sessions.keys()];
    for (const id of ids) {
      await wipeSession(id, "shutdown");
    }
    if (activeTurn) {
      const pid = activeTurn.childPid;
      if (pid !== undefined) {
        await killProcessGroup(pid).catch(() => undefined);
      }
      await cleanupRunDirectory(activeTurn.runDir).catch(() => undefined);
    }
  };

  const triggerDrain = async (exitWhenIdle: boolean): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    gateStatus = "DRAINING";
    drainingExitRequested = exitWhenIdle;
    tui?.updateStats({ gateStatus: "DRAINING" });
    tui?.logEvent("Draining gate (stopping new leases; finishing any active turn)...");
    await client.closeGate("drain").catch(() => undefined);
    if (!activeTurn && !processingJob) {
      await finishShutdown("drained");
    }
  };

  const triggerKill = async (reason = "killed by operator"): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    gateStatus = "CLOSED";
    tui?.updateStats({ gateStatus: "CLOSED" });
    tui?.logEvent(`Immediate kill: ${reason}`);

    if (activePending && !activePending.settled) {
      activePending.settled = true;
      activePending.resolveDecision({ kind: "killed" });
    }
    if (activeTurn) {
      activeTurn.killed = true;
      if (activeTurn.childPid !== undefined) {
        await killProcessGroup(activeTurn.childPid).catch(() => undefined);
      }
    }

    await client.closeGate("kill", 3_000).catch(() => undefined);
    await wipeAllRuns();
    await finishShutdown(reason);
  };

  let shutdownDone = false;
  const finishShutdown = async (reason: string): Promise<void> => {
    if (shutdownDone) {
      return;
    }
    shutdownDone = true;
    shuttingDown = true;
    gateStatus = "CLOSED";
    await client.closeGate("drain").catch(() => undefined);
    await wipeAllRuns();
    await ipcServer?.close().catch(() => undefined);
    await wsClient?.close().catch(() => undefined);
    tui?.logEvent(`Gate closed (${reason}).`);
    tui?.destroy();
    resolveExit();
  };

  tui = new ShareTuiController({
    initialState: {
      handle: identity.handle ?? config.handle,
      fingerprint: identity.fingerprint,
      coordHost,
      allowWrite,
      reviewMode,
      hasReviewerCmd: Boolean(options.reviewerCmd),
      gateStatus: "OPEN",
      gateExpiresAt,
      tasksUsed,
      maxTasks,
      tokensUsed,
      maxTokens,
      activeConcurrency: 0,
    },
    noTui: options.noTui === true || options.tui === false,
    callbacks: {
      onApprove: (taskId) => {
        if (!activePending || activePending.taskId !== taskId || activePending.settled) {
          return;
        }
        activePending.settled = true;
        tui?.setPendingReview(undefined);
        activePending.resolveDecision({ kind: "approve", source: "tui" });
      },
      onReject: (taskId) => {
        if (!activePending || activePending.taskId !== taskId || activePending.settled) {
          return;
        }
        activePending.settled = true;
        tui?.setPendingReview(undefined);
        activePending.resolveDecision({
          kind: "reject",
          reason: "OWNER_REJECTED_TUI",
          source: "tui",
        });
      },
      onDrain: () => triggerDrain(true),
      onKill: () => triggerKill("operator kill"),
      onQuit: () => triggerDrain(true),
    },
  });

  ipcServer = await startShareIpcServer(paths, {
    onInspect: async (taskId) => {
      if (activePending && activePending.taskId === taskId) {
        return activePending.inspection;
      }
      throw new Error(`No pending review inspection found for task "${taskId}".`);
    },
    onListPending: async () => {
      return activePending && !activePending.settled ? [activePending.summary] : [];
    },
    onApprove: async ({ taskId, code, contentSha256 }) => {
      if (!activePending || activePending.taskId !== taskId || activePending.settled) {
        throw new Error(`Task "${taskId}" is not awaiting owner approval.`);
      }
      if (Date.now() >= activePending.expiresAt) {
        throw new Error(`Review window for task "${taskId}" has expired.`);
      }
      if (!contentSha256 || contentSha256 !== activePending.inspection.content_sha256) {
        throw new Error("Content SHA-256 missing or mismatched; task contents verification failed.");
      }
      if (!constantTimeCodeEquals(code, activePending.approvalCode)) {
        throw new Error("Invalid 6-character TUI approval code.");
      }

      activePending.settled = true;
      tui?.setPendingReview(undefined);

      return new Promise<IpcApproveResponse>((resolve, reject) => {
        activePending?.resolveDecision({
          kind: "approve",
          source: "ipc",
          resolveIpc: resolve,
          rejectIpc: reject,
        });
      });
    },
    onReject: async ({ taskId, reason }) => {
      if (!activePending || activePending.taskId !== taskId || activePending.settled) {
        throw new Error(`Task "${taskId}" is not awaiting owner approval.`);
      }
      activePending.settled = true;
      tui?.setPendingReview(undefined);

      return new Promise<IpcRejectResponse>((resolve, reject) => {
        activePending?.resolveDecision({
          kind: "reject",
          reason,
          source: "ipc",
          resolveIpc: resolve,
          rejectIpc: reject,
        });
      });
    },
  });

  const handleTurnJob = async (job: IncomingTurnJob): Promise<void> => {
    const rawExistingSession = sessions.get(job.taskId);
    const eligibleSession =
      rawExistingSession &&
      rawExistingSession.borrowerPeerId === job.borrowerId &&
      rawExistingSession.mode === job.mode &&
      job.turnIndex > rawExistingSession.lastTurnIndex
        ? rawExistingSession
        : undefined;

    const freshRunDir = path.join(
      paths.runsDir,
      `${job.taskId}-t${job.turnIndex}-${randomBytes(4).toString("hex")}`,
    );
    let activeRunDir = freshRunDir;
    let approvedOnCoordinator = false;
    let execStartedAt = Date.now();
    let preserveOutboundDir = false;

    const turnCtx: ActiveTurnContext = {
      taskId: job.taskId,
      turnIndex: job.turnIndex,
      leaseEpoch: job.leaseEpoch,
      status: "PENDING_REVIEW",
      runDir: activeRunDir,
    };
    activeTurn = turnCtx;
    tui?.updateStats({
      activeConcurrency: 1,
      activeTaskLabel: `Processing ${job.taskId} turn ${job.turnIndex} from @${job.borrowerHandle}...`,
    });

    const cleanupTurnSandbox = async (threadId?: string) => {
      if (activeRunDir === eligibleSession?.runDir) {
        sessions.delete(job.taskId);
      }
      await cleanupRunDirectory(activeRunDir, threadId).catch(() => undefined);
    };

    try {
      // 1. Verify sender against locally pinned & verified peers (no blind TOFU on lender!)
      const detail = await client.getTask(job.taskId);
      const borrowerInfo: PeerInfo | undefined = detail.borrower;
      const verifiedBorrower = requireVerifiedPeer(paths, job.borrowerId, {
        coordinatorPeers: borrowerInfo ? [borrowerInfo] : undefined,
      });

      // 2. Local mode parity check against lease
      const leaseParity = verifyModeParity({
        leaseMode: job.mode,
        payloadMode: job.mode,
        localAllowWrite: allowWrite,
      });
      if (!leaseParity.ok) {
        tui?.logEvent(`Rejected ${job.taskId}: ${leaseParity.reason}`);
        await client
          .submitDecision(job.taskId, job.turnIndex, {
            decision: "reject",
            lease_epoch: job.leaseEpoch,
            reason_code: "MODE_NOT_ALLOWED",
          })
          .catch(() => undefined);
        return;
      }

      // 3. Replay check
      if (hasSeenTurn(paths, job.taskId, job.turnIndex)) {
        tui?.logEvent(`Rejected replay for (${job.taskId}, turn ${job.turnIndex})`);
        await client
          .submitDecision(job.taskId, job.turnIndex, {
            decision: "reject",
            lease_epoch: job.leaseEpoch,
            reason_code: "REPLAY_DETECTED",
          })
          .catch(() => undefined);
        return;
      }

      // 4. Crash-safe fetch -> verify Ed25519 signature -> decrypt -> persist atomically -> ACK
      mkdirSync(freshRunDir, { recursive: true, mode: 0o700 });
      let parsedRequest:
        | { kind: "request"; data: ReturnType<typeof RequestPayloadSchema.parse> }
        | { kind: "followup"; data: ReturnType<typeof FollowupPayloadSchema.parse> };

      const fetched = await client.fetchVerifyAndAckBlob({
        blobId: job.blobId,
        expectedTaskId: job.taskId,
        expectedTurnIndex: job.turnIndex,
        expectedLeaseEpoch: job.leaseEpoch,
        expectedDirection: "request",
        expectedMode: job.mode,
        expectedSender: {
          peer_id: verifiedBorrower.peerId,
          sign_pub: verifiedBorrower.signPub,
        },
        persistFn: (decrypted) => {
          if (hasSeenTurn(paths, job.taskId, job.turnIndex)) {
            throw new Error("REPLAY_DETECTED");
          }
          const rawJson: unknown = JSON.parse(decrypted.plaintext.toString("utf8"));
          const reqAttempt = RequestPayloadSchema.safeParse(rawJson);
          if (reqAttempt.success) {
            const payloadParity = verifyModeParity({
              leaseMode: job.mode,
              payloadMode: reqAttempt.data.mode,
              localAllowWrite: allowWrite,
            });
            if (!payloadParity.ok) {
              throw new Error(payloadParity.reason);
            }
            if (
              reqAttempt.data.task_id !== job.taskId ||
              reqAttempt.data.turn_index !== job.turnIndex
            ) {
              throw new Error("RequestPayload task_id/turn_index mismatch");
            }
            atomicWriteJson(
              path.join(freshRunDir, `decrypted-turn-${job.turnIndex}.json`),
              reqAttempt.data,
              0o600,
            );
            markSeenTurn(paths, job.taskId, job.turnIndex);
            return { kind: "request" as const, data: reqAttempt.data };
          }

          const followupAttempt = FollowupPayloadSchema.safeParse(rawJson);
          if (followupAttempt.success) {
            if (
              !eligibleSession ||
              eligibleSession.borrowerPeerId !== verifiedBorrower.peerId ||
              eligibleSession.mode !== followupAttempt.data.mode ||
              followupAttempt.data.turn_index <= eligibleSession.lastTurnIndex
            ) {
              throw new Error("SESSION_MISMATCH");
            }
            const payloadParity = verifyModeParity({
              leaseMode: job.mode,
              payloadMode: followupAttempt.data.mode,
              localAllowWrite: allowWrite,
            });
            if (!payloadParity.ok) {
              throw new Error(payloadParity.reason);
            }
            if (
              followupAttempt.data.task_id !== job.taskId ||
              followupAttempt.data.turn_index !== job.turnIndex
            ) {
              throw new Error("FollowupPayload task_id/turn_index mismatch");
            }
            atomicWriteJson(
              path.join(eligibleSession.runDir, `decrypted-turn-${job.turnIndex}.json`),
              followupAttempt.data,
              0o600,
            );
            markSeenTurn(paths, job.taskId, job.turnIndex);
            return { kind: "followup" as const, data: followupAttempt.data };
          }

          throw new Error("Decrypted request payload failed schema validation");
        },
      });
      parsedRequest = fetched.persisted;

      const sessionForTurn = parsedRequest.kind === "followup" ? eligibleSession : undefined;
      if (sessionForTurn) {
        activeRunDir = sessionForTurn.runDir;
        turnCtx.runDir = activeRunDir;
        rmSync(freshRunDir, { recursive: true, force: true });
      }

      // 5. Quarantine extraction (for full snapshot) or workspace manifest lookup (for follow-up)
      const quarantineDir = path.join(activeRunDir, "quarantine");
      let manifest: ManifestEntry[];
      let scanDir: string;

      if (parsedRequest.kind === "request") {
        mkdirSync(quarantineDir, { recursive: true, mode: 0o700 });
        const archiveBuf = Buffer.from(parsedRequest.data.archive_tar_gz_b64, "base64");
        await validateAndExtractArchive({
          archiveTarGz: archiveBuf,
          expectedManifest: parsedRequest.data.manifest,
          quarantineDir,
        });
        manifest = parsedRequest.data.manifest;
        scanDir = quarantineDir;
        tui?.logEvent(
          `Archive verified & unpacked to inert quarantine (${manifest.length} files)`,
        );
      } else {
        if (!sessionForTurn) {
          throw new Error("SESSION_MISMATCH: missing retained session for follow-up turn");
        }
        manifest = sessionForTurn.manifest;
        scanDir = sessionForTurn.workspaceDir;
      }

      // 6. Static risk scan + optional sandboxed pre-acceptance reviewer
      const staticFlags = scanQuarantineRisks({
        prompt: parsedRequest.data.prompt,
        mode: parsedRequest.data.mode,
        manifest,
        quarantineDir: scanDir,
      });

      if (
        parsedRequest.kind === "followup" &&
        parsedRequest.data.expected_base_tree_sha256 &&
        sessionForTurn?.lastResultTreeSha256 &&
        parsedRequest.data.expected_base_tree_sha256 !== sessionForTurn.lastResultTreeSha256
      ) {
        staticFlags.push({
          category: "tree_divergence",
          severity: "medium",
          detail: "Borrower expected_base_tree_sha256 differs from lender retained workspace state.",
        });
      }

      const reviewExpiresAt = Date.now() + reviewTimeoutMs;
      let inspection = formatInspectOutput({
        taskId: job.taskId,
        turnIndex: job.turnIndex,
        leaseEpoch: job.leaseEpoch,
        borrowerHandle: verifiedBorrower.handle,
        borrowerPeerId: verifiedBorrower.peerId,
        mode: parsedRequest.data.mode,
        quarantineDir: scanDir,
        prompt: parsedRequest.data.prompt,
        manifest,
        staticFlags,
        reviewExpiresAt,
      });

      if (reviewMode === "agent") {
        const reviewCwd = path.join(activeRunDir, "review-cwd");
        const reviewSandboxRoot = path.join(activeRunDir, "review-sandbox");
        mkdirSync(reviewCwd, { recursive: true, mode: 0o700 });
        const reviewHome = prepareRunCodexHome({
          runDir: reviewSandboxRoot,
          realCodexHome,
          authStore,
        });

        let revRes: Awaited<ReturnType<typeof runPreAcceptanceReviewer>>;
        try {
          revRes = await runPreAcceptanceReviewer({
            reviewMode,
            reviewerCmd: options.reviewerCmd,
            inspection,
            reviewCwd,
            codexHome: reviewHome.codexHomeDir,
            homeDir: reviewHome.homeDir,
            realCodexHome,
            tbDataRoot: paths.stateDir,
            authStore,
            timeoutMs: 60_000,
          });
          syncRefreshedAuthBack({
            runCodexHomeDir: reviewHome.codexHomeDir,
            realCodexHome,
            authStore,
            initialAuthSnapshot: reviewHome.initialAuthSnapshot,
          });
        } finally {
          rmSync(reviewSandboxRoot, { recursive: true, force: true });
          rmSync(reviewCwd, { recursive: true, force: true });
        }

        if (revRes.report) {
          inspection = formatInspectOutput({
            taskId: job.taskId,
            turnIndex: job.turnIndex,
            leaseEpoch: job.leaseEpoch,
            borrowerHandle: verifiedBorrower.handle,
            borrowerPeerId: verifiedBorrower.peerId,
            mode: parsedRequest.data.mode,
            quarantineDir: scanDir,
            prompt: parsedRequest.data.prompt,
            manifest,
            staticFlags,
            reviewerReport: revRes.report,
            reviewExpiresAt,
          });
          tui?.logEvent(
            `Reviewer finished (${revRes.report.risk_level}, action: ${revRes.report.recommended_action})`,
          );
        } else if (revRes.error) {
          staticFlags.push({
            category: "reviewer_error",
            severity: "high",
            detail: `Pre-acceptance reviewer failed closed: ${revRes.error}`,
          });
          inspection = formatInspectOutput({
            taskId: job.taskId,
            turnIndex: job.turnIndex,
            leaseEpoch: job.leaseEpoch,
            borrowerHandle: verifiedBorrower.handle,
            borrowerPeerId: verifiedBorrower.peerId,
            mode: parsedRequest.data.mode,
            quarantineDir: scanDir,
            prompt: parsedRequest.data.prompt,
            manifest,
            staticFlags,
            reviewExpiresAt,
          });
          tui?.logEvent(`Reviewer failed closed (${revRes.error}); manual review required`);
        }
      }

      // 7. Enter PENDING_REVIEW & notify coordinator
      const approvalCode = generateApprovalCode();
      const contentSha256 = computeInspectionContentSha256({
        prompt: parsedRequest.data.prompt,
        mode: parsedRequest.data.mode,
        manifest,
      });

      let effectiveReviewExpiresAt = reviewExpiresAt;
      try {
        const pendingAck = await client.markPendingReview(
          job.taskId,
          job.turnIndex,
          job.leaseEpoch,
          reviewExpiresAt,
        );
        effectiveReviewExpiresAt = pendingAck.review_expires_at;
        inspection = { ...inspection, review_expires_at: effectiveReviewExpiresAt };
      } catch (err) {
        if (err instanceof CoordinatorHttpError && err.status === 404) {
          wsClient?.sendPendingReview({
            taskId: job.taskId,
            turnIndex: job.turnIndex,
            leaseEpoch: job.leaseEpoch,
            reviewExpiresAt,
          });
        } else {
          throw err;
        }
      }

      const totalBytes = manifest.reduce((sum, entry) => sum + entry.size, 0);
      const summary: PendingReviewSummary = {
        task_id: job.taskId,
        turn_index: job.turnIndex,
        lease_epoch: job.leaseEpoch,
        borrower_handle: verifiedBorrower.handle,
        borrower_peer_id: verifiedBorrower.peerId,
        mode: parsedRequest.data.mode,
        content_sha256: contentSha256,
        file_count: manifest.length,
        static_flag_count: inspection.static_flags.length,
        ...(inspection.reviewer_report ? { reviewer_report: inspection.reviewer_report } : {}),
        review_expires_at: effectiveReviewExpiresAt,
      };

      const decision = await new Promise<PendingDecisionAction>((resolve) => {
        let timer: NodeJS.Timeout | undefined;
        const finishDecision = (action: PendingDecisionAction) => {
          if (timer) {
            clearTimeout(timer);
            timer = undefined;
          }
          resolve(action);
        };

        const pending: ActivePendingReview = {
          taskId: job.taskId,
          turnIndex: job.turnIndex,
          leaseEpoch: job.leaseEpoch,
          runDir: activeRunDir,
          approvalCode,
          inspection,
          summary,
          expiresAt: effectiveReviewExpiresAt,
          settled: false,
          resolveDecision: finishDecision,
        };
        activePending = pending;

        tui?.setPendingReview({
          taskId: job.taskId,
          turnIndex: job.turnIndex,
          leaseEpoch: job.leaseEpoch,
          borrowerHandle: verifiedBorrower.handle,
          mode: parsedRequest.data.mode,
          fileCount: manifest.length,
          totalBytes,
          approvalCode,
          reviewExpiresAt: effectiveReviewExpiresAt,
          staticFlagCount: inspection.static_flags.length,
          reviewerSummary: inspection.reviewer_report?.summary,
          reviewerLevel: inspection.reviewer_report?.risk_level,
          promptPreview: escapeAnsi(parsedRequest.data.prompt).replace(/\s+/g, " ").slice(0, 80),
          inspection,
        });

        timer = setTimeout(() => {
          if (!pending.settled) {
            pending.settled = true;
            tui?.setPendingReview(undefined);
            finishDecision({ kind: "timeout" });
          }
        }, Math.max(100, effectiveReviewExpiresAt - Date.now()));
        timer.unref?.();
      });

      activePending = null;
      tui?.setPendingReview(undefined);

      if (decision.kind !== "approve") {
        if (decision.kind === "reject") {
          tui?.logEvent(
            `Rejected ${job.taskId} turn ${job.turnIndex} (${decision.reason ?? "owner rejected"})`,
          );
          try {
            const rejRes = await client.submitDecision(job.taskId, job.turnIndex, {
              decision: "reject",
              lease_epoch: job.leaseEpoch,
              ...(decision.reason ? { reason_code: decision.reason.slice(0, 128) } : {}),
            });
            decision.resolveIpc?.({
              ok: true,
              type: "reject",
              taskId: job.taskId,
              turn_index: job.turnIndex,
              lease_epoch: job.leaseEpoch,
              status: rejRes.status,
            });
          } catch (err) {
            decision.rejectIpc?.(err instanceof Error ? err : new Error(String(err)));
          }
        } else if (decision.kind === "timeout") {
          await client
            .submitDecision(job.taskId, job.turnIndex, {
              decision: "reject",
              lease_epoch: job.leaseEpoch,
              reason_code: "REVIEW_EXPIRED",
            })
            .catch(() => undefined);
          tui?.logEvent(`Review expired for ${job.taskId} turn ${job.turnIndex}`);
        } else {
          tui?.logEvent(`Aborted pending review for ${job.taskId} (${decision.kind})`);
        }

        await cleanupTurnSandbox(sessionForTurn?.threadId);
        return;
      }

      // 8. ATOMIC APPROVAL GATE: Confirm POST .../decision 200 OK BEFORE touching git or Codex!
      let approvedRes: DecisionResponse;
      try {
        approvedRes = await client.submitDecision(job.taskId, job.turnIndex, {
          decision: "approve",
          lease_epoch: job.leaseEpoch,
        });
        if (approvedRes.status !== "APPROVED" && approvedRes.status !== "RUNNING") {
          throw new Error(`Unexpected decision status: ${approvedRes.status}`);
        }
        approvedOnCoordinator = true;
      } catch (err) {
        const errObj = err instanceof Error ? err : new Error(String(err));
        decision.rejectIpc?.(errObj);
        tui?.logEvent(`Approval failed for ${job.taskId}: ${errObj.message}`);
        await cleanupTurnSandbox(sessionForTurn?.threadId);
        return;
      }

      tasksUsed = approvedRes.tasks_used;
      turnCtx.status = "APPROVED";
      tui?.updateStats({ tasksUsed });
      decision.resolveIpc?.({
        ok: true,
        type: "approve",
        taskId: job.taskId,
        turn_index: job.turnIndex,
        lease_epoch: job.leaseEpoch,
        status: approvedRes.status,
      });

      if (turnCtx.killed || turnCtx.cancelled || shuttingDown) {
        await client
          .uploadTurnResult(job.taskId, job.turnIndex, {
            lease_epoch: job.leaseEpoch,
            status: "cancelled",
            duration_ms: 0,
            error_code: turnCtx.killed ? "LENDER_KILLED" : "CANCELLED",
          })
          .catch(() => undefined);
        await cleanupTurnSandbox(sessionForTurn?.threadId);
        return;
      }

      if (parsedRequest.kind === "request" && rawExistingSession) {
        await wipeSession(job.taskId, "replaced by full snapshot");
      }

      tui?.logEvent(`Approved ${job.taskId} turn ${job.turnIndex}; launching restricted Codex`);

      // 9. Hydrate isolated workspace & out-of-workspace gitdir
      let workspaceDir: string;
      let gitContext: IsolatedGitContext;
      let baseTreeSha256: string | undefined;

      if (sessionForTurn && parsedRequest.kind === "followup") {
        workspaceDir = sessionForTurn.workspaceDir;
        gitContext = sessionForTurn.gitContext;
        baseTreeSha256 = sessionForTurn.lastResultTreeSha256;
      } else {
        workspaceDir = path.join(activeRunDir, "workspace");
        gitContext = {
          gitDir: path.join(activeRunDir, "gitdir"),
          workTree: workspaceDir,
        };
        promoteQuarantineToWorkspace(quarantineDir, workspaceDir);
        const baseline = initIsolatedBaseline(gitContext);
        baseTreeSha256 = baseline.baseTreeSha256;
      }

      const runAuth = prepareRunCodexHome({
        runDir: activeRunDir,
        realCodexHome,
        authStore,
      });
      const { homeDir, codexHomeDir } = runAuth;

      const selectedModel =
        parsedRequest.data.model_hint && allowedModels?.has(parsedRequest.data.model_hint)
          ? parsedRequest.data.model_hint
          : undefined;

      if (turnCtx.killed || turnCtx.cancelled || shuttingDown) {
        await client
          .uploadTurnResult(job.taskId, job.turnIndex, {
            lease_epoch: job.leaseEpoch,
            status: "cancelled",
            duration_ms: 0,
            error_code: turnCtx.killed ? "LENDER_KILLED" : "CANCELLED",
          })
          .catch(() => undefined);
        await cleanupTurnSandbox(sessionForTurn?.threadId);
        return;
      }

      turnCtx.status = "RUNNING";
      execStartedAt = Date.now();
      wsClient?.sendHeartbeat({
        taskId: job.taskId,
        turnIndex: job.turnIndex,
        leaseEpoch: job.leaseEpoch,
        turnStatus: "RUNNING",
      });
      tui?.updateStats({
        activeTaskLabel: `Running ${job.taskId} turn ${job.turnIndex} (${parsedRequest.data.mode})`,
      });

      let codexResult: RunCodexTurnResult;
      try {
        codexResult = await runCodexTurn({
          runDir: activeRunDir,
          workspaceDir,
          homeDir,
          codexHomeDir,
          realCodexHome,
          tbDataRoot: paths.stateDir,
          mode: parsedRequest.data.mode,
          prompt: parsedRequest.data.prompt,
          threadId: sessionForTurn?.threadId,
          model: selectedModel,
          authStore,
          timeoutMs: taskTimeoutMs,
          onPid: (pid) => {
            turnCtx.childPid = pid;
          },
        });
      } finally {
        turnCtx.childPid = undefined;
        syncRefreshedAuthBack({
          runCodexHomeDir: codexHomeDir,
          realCodexHome,
          authStore,
          initialAuthSnapshot: runAuth.initialAuthSnapshot,
        });
      }

      if (turnCtx.killed || turnCtx.cancelled || shuttingDown) {
        await cleanupTurnSandbox(codexResult.threadId ?? sessionForTurn?.threadId);
        return;
      }

      // 10. Diff extraction + Layer 6 Output Secret Hard-Block Gate
      let patchDiff = "";
      let changedFiles: string[] = [];
      let changedFileBuffers: Buffer[] = [];
      let resultTreeSha256 = baseTreeSha256;

      if (codexResult.ok) {
        if (parsedRequest.data.mode === "workspace-write") {
          const diffRes = extractIncrementalTurnDiff(gitContext, job.turnIndex);
          patchDiff = diffRes.patchDiff;
          changedFiles = diffRes.changedFiles;
          baseTreeSha256 = diffRes.baseTreeSha256;
          resultTreeSha256 = diffRes.resultTreeSha256;
          changedFileBuffers = readChangedFileBuffersForSecretScan(workspaceDir, changedFiles);
        } else {
          resetWorkspaceToHead(gitContext);
        }

        const secretCheck = scanOutputsForSecrets({
          outputs: [
            codexResult.assistantMessage,
            patchDiff,
            ...changedFiles,
            ...changedFileBuffers,
          ],
          identity,
          runCodexHomeDir: codexHomeDir,
          authStore,
        });

        for (const buf of changedFileBuffers) {
          buf.fill(0);
        }

        if (!secretCheck.safe) {
          tui?.logEvent(
            `SECURITY ALERT: OUTPUT_SECRET_BLOCKED on ${job.taskId} (${secretCheck.matchedRule ?? secretCheck.reason ?? "secret detected"})`,
          );
          resetWorkspaceToHead(gitContext);
          await cleanupTurnSandbox(codexResult.threadId ?? sessionForTurn?.threadId);
          await client
            .uploadTurnResult(job.taskId, job.turnIndex, {
              lease_epoch: job.leaseEpoch,
              status: "failed",
              duration_ms: codexResult.durationMs,
              error_code: "OUTPUT_SECRET_BLOCKED",
            })
            .catch(() => undefined);
          return;
        }
      } else {
        resetWorkspaceToHead(gitContext);
        const errSecretCheck = scanOutputsForSecrets({
          outputs: [codexResult.assistantMessage, codexResult.errorMessage ?? ""],
          identity,
          runCodexHomeDir: codexHomeDir,
          authStore,
        });
        if (!errSecretCheck.safe) {
          tui?.logEvent(
            `SECURITY ALERT: OUTPUT_SECRET_BLOCKED on ${job.taskId} (${errSecretCheck.matchedRule ?? errSecretCheck.reason ?? "secret detected"})`,
          );
          await cleanupTurnSandbox(codexResult.threadId ?? sessionForTurn?.threadId);
          await client
            .uploadTurnResult(job.taskId, job.turnIndex, {
              lease_epoch: job.leaseEpoch,
              status: "failed",
              duration_ms: codexResult.durationMs,
              error_code: "OUTPUT_SECRET_BLOCKED",
            })
            .catch(() => undefined);
          return;
        }
      }

      // 11. Encrypt result for borrower, write outbound retry copy, and upload
      const outcomeStatus = codexResult.ok ? "succeeded" : "failed";
      const resultPayload: ResultPayload = {
        v: 1,
        task_id: job.taskId,
        turn_index: job.turnIndex,
        lease_epoch: job.leaseEpoch,
        status: outcomeStatus,
        assistant_message: codexResult.assistantMessage,
        patch_diff: patchDiff,
        changed_files: changedFiles,
        usage: codexResult.usage,
        ...(baseTreeSha256 ? { base_tree_sha256: baseTreeSha256 } : {}),
        ...(resultTreeSha256 ? { result_tree_sha256: resultTreeSha256 } : {}),
        duration_ms: codexResult.durationMs,
        ...(codexResult.errorCode ? { error_code: codexResult.errorCode } : {}),
        ...(codexResult.errorMessage ? { error_message: codexResult.errorMessage } : {}),
      };

      const encryptedFrame = encryptBlobPayload({
        plaintext: Buffer.from(JSON.stringify(resultPayload), "utf8"),
        taskId: job.taskId,
        turnIndex: job.turnIndex,
        leaseEpoch: job.leaseEpoch,
        direction: "result",
        mode: parsedRequest.data.mode,
        sender: identity,
        recipient: {
          peerId: verifiedBorrower.peerId,
          encPub: verifiedBorrower.encPub,
        },
      });

      const outboundRetryPath = path.join(activeRunDir, `outbound-turn-${job.turnIndex}.bin`);
      atomicWriteFile(outboundRetryPath, encryptedFrame, 0o600);
      preserveOutboundDir = true;

      let uploadDone = false;
      for (let attempt = 1; attempt <= 3; attempt += 1) {
        try {
          await client.uploadTurnResult(job.taskId, job.turnIndex, {
            lease_epoch: job.leaseEpoch,
            status: outcomeStatus,
            usage: codexResult.usage,
            duration_ms: codexResult.durationMs,
            ...(codexResult.errorCode ? { error_code: codexResult.errorCode } : {}),
            frameBytes: encryptedFrame,
          });
          uploadDone = true;
          preserveOutboundDir = false;
          break;
        } catch (err) {
          if (err instanceof CoordinatorHttpError && err.status >= 400 && err.status < 500) {
            preserveOutboundDir = false;
            throw err;
          }
          if (attempt < 3) {
            await sleep(attempt * 1_500);
          } else {
            throw err;
          }
        }
      }

      if (uploadDone && existsSync(outboundRetryPath)) {
        rmSync(outboundRetryPath, { force: true });
      }

      if (codexResult.ok) {
        tokensUsed +=
          codexResult.usage.input_tokens + codexResult.usage.output_tokens;
        tui?.updateStats({ tokensUsed });
        tui?.logEvent(
          `Completed ${job.taskId} turn ${job.turnIndex} (${changedFiles.length} file(s), ${codexResult.usage.input_tokens + codexResult.usage.output_tokens} tokens)`,
        );

        const nextThreadId = codexResult.threadId ?? sessionForTurn?.threadId;
        if (nextThreadId) {
          sessions.set(job.taskId, {
            taskId: job.taskId,
            runDir: activeRunDir,
            workspaceDir,
            gitContext,
            mode: parsedRequest.data.mode,
            threadId: nextThreadId,
            borrowerPeerId: verifiedBorrower.peerId,
            borrowerHandle: verifiedBorrower.handle,
            lastTurnIndex: job.turnIndex,
            manifest,
            lastResultTreeSha256: resultTreeSha256,
            lastActivityAt: Date.now(),
          });
          await evictOverflowSessions(job.taskId);
        }
      } else {
        tui?.logEvent(
          `Turn failed for ${job.taskId} turn ${job.turnIndex} (${codexResult.errorCode ?? "FAILED"})`,
        );
        if (!sessionForTurn) {
          await cleanupTurnSandbox(codexResult.threadId);
        }
      }
    } catch (err) {
      tui?.logEvent(
        `Error handling ${job.taskId} turn ${job.turnIndex}: ${err instanceof Error ? err.message : String(err)}`,
      );
      if (activePending && activePending.taskId === job.taskId) {
        activePending = null;
        tui?.setPendingReview(undefined);
      }
      if (approvedOnCoordinator) {
        await client
          .uploadTurnResult(job.taskId, job.turnIndex, {
            lease_epoch: job.leaseEpoch,
            status: "failed",
            duration_ms: Math.max(0, Date.now() - execStartedAt),
            error_code: "LENDER_EXEC_ERROR",
          })
          .catch(() => undefined);
      } else {
        await client
          .submitDecision(job.taskId, job.turnIndex, {
            decision: "reject",
            lease_epoch: job.leaseEpoch,
            reason_code: "LENDER_PREP_ERROR",
          })
          .catch(() => undefined);
      }
      if (!eligibleSession && !preserveOutboundDir) {
        await cleanupTurnSandbox();
      }
    } finally {
      activeTurn = null;
      tui?.updateStats({
        activeConcurrency: 0,
        activeTaskLabel: undefined,
      });
    }
  };

  const pumpQueue = async (): Promise<void> => {
    if (processingJob || shuttingDown) {
      return;
    }
    processingJob = true;
    try {
      while (jobQueue.length > 0 && !shuttingDown) {
        const nextJob = jobQueue.shift();
        if (!nextJob) {
          continue;
        }
        await handleTurnJob(nextJob);
      }
    } finally {
      processingJob = false;
      if (drainingExitRequested && !activeTurn && !shuttingDown) {
        await finishShutdown("drained");
      }
    }
  };

  const enqueueJob = (job: IncomingTurnJob): void => {
    if (shuttingDown) {
      return;
    }
    const key = `${job.taskId}:${job.turnIndex}:${job.leaseEpoch}`;
    if (seenJobKeys.has(key)) {
      return;
    }
    seenJobKeys.add(key);
    jobQueue.push(job);
    tui?.logEvent(
      `Lease accepted for ${job.taskId} (turn ${job.turnIndex}, epoch ${job.leaseEpoch}) from @${job.borrowerHandle}`,
    );
    void pumpQueue();
  };

  const pollTasksFallback = async (): Promise<void> => {
    if (shuttingDown) {
      return;
    }
    try {
      const list = await client.listTasks();
      for (const task of list.tasks) {
        if (task.lender_id !== identity.peerId) {
          continue;
        }
        if (task.status !== "ACTIVE" && sessions.has(task.task_id)) {
          await wipeSession(task.task_id, `task ${task.status}`);
          continue;
        }
        if (task.status === "ACTIVE" && task.current_turn_status === "UPLOADED") {
          const detail = await client.getTask(task.task_id);
          const turn = detail.turns.find(
            (t) => t.turn_index === detail.task.current_turn && t.status === "UPLOADED",
          );
          if (turn && turn.request_blob) {
            enqueueJob({
              taskId: detail.task.task_id,
              turnIndex: turn.turn_index,
              leaseEpoch: turn.lease_epoch,
              mode: detail.task.mode,
              blobId: turn.request_blob,
              borrowerId: detail.task.borrower_id,
              borrowerHandle: detail.task.borrower_handle ?? detail.task.borrower_id,
              leaseExpiresAt: turn.lease_expires_at,
            });
          }
        }
      }
    } catch {
      // Transient polling errors are tolerated; next interval retries.
    }
  };

  wsClient = new CoordinatorWsClient({
    baseUrl: config.coordinatorUrl,
    identity,
    allowInsecureHttp: config.allowInsecureHttp,
  });

  wsClient.on("TASK_ASSIGNED", (frame: WsTaskAssignedFrame) => {
    enqueueJob({
      taskId: frame.task_id,
      turnIndex: frame.turn_index,
      leaseEpoch: frame.lease_epoch,
      mode: frame.mode,
      blobId: frame.blob_id,
      borrowerId: frame.borrower_id,
      borrowerHandle: frame.borrower_handle,
      leaseExpiresAt: frame.lease_expires_at,
    });
  });

  wsClient.on("TASK_CLOSED", (frame) => {
    void wipeSession(frame.task_id, "TASK_CLOSED");
  });

  wsClient.on("TASK_CANCELLED", (frame) => {
    if (activePending && activePending.taskId === frame.task_id && !activePending.settled) {
      activePending.settled = true;
      tui?.setPendingReview(undefined);
      activePending.resolveDecision({ kind: "cancelled", reason: frame.reason });
    }
    if (activeTurn && activeTurn.taskId === frame.task_id) {
      activeTurn.cancelled = true;
      if (activeTurn.childPid !== undefined) {
        void killProcessGroup(activeTurn.childPid);
      }
    }
    void wipeSession(frame.task_id, "TASK_CANCELLED");
  });

  wsClient.on("TURN_REJECTED", (frame) => {
    if (activePending && activePending.taskId === frame.task_id && !activePending.settled) {
      activePending.settled = true;
      tui?.setPendingReview(undefined);
      activePending.resolveDecision({ kind: "cancelled", reason: frame.status });
    }
  });

  wsClient.on("error", (err) => {
    tui?.logEvent(`WebSocket warning: ${err.message}`);
  });

  let reconnectAttempt = 0;
  wsClient.on("close", () => {
    if (shuttingDown) {
      return;
    }
    reconnectAttempt += 1;
    const delayMs = Math.min(15_000, 1_000 * 2 ** Math.min(reconnectAttempt, 4));
    const retryTimer = setTimeout(() => {
      if (shuttingDown || !wsClient) {
        return;
      }
      wsClient
        .connect()
        .then(() => {
          reconnectAttempt = 0;
          tui?.logEvent("WebSocket reconnected");
          void pollTasksFallback();
        })
        .catch(() => undefined);
    }, delayMs);
    retryTimer.unref?.();
  });

  await wsClient.connect();
  const gateOpenRes = await client.openGate({
    allow_write: allowWrite,
    max_tasks: maxTasks,
    max_tokens: maxTokens,
    expires_at: gateExpiresAt,
  });
  tasksUsed = gateOpenRes.tasks_used;
  tokensUsed = gateOpenRes.tokens_used;
  gateStatus = gateOpenRes.status;

  tui.start();
  tui.updateStats({ gateStatus, tasksUsed, tokensUsed });
  tui.logEvent(`Gate open (${allowWrite ? "workspace-write" : "read-only"}, review=${reviewMode})`);

  await pollTasksFallback();

  const heartbeatIntervalMs = PROTOCOL_LIMITS.heartbeatIntervalSec * 1_000;
  const heartbeatTimer = setInterval(() => {
    if (shuttingDown || !wsClient) {
      return;
    }
    wsClient.sendHeartbeat(
      activeTurn
        ? {
            taskId: activeTurn.taskId,
            turnIndex: activeTurn.turnIndex,
            leaseEpoch: activeTurn.leaseEpoch,
            turnStatus: activeTurn.status,
          }
        : {},
    );
  }, heartbeatIntervalMs);
  heartbeatTimer.unref?.();

  const maintenanceTimer = setInterval(() => {
    if (shuttingDown) {
      return;
    }
    const now = Date.now();
    if (now >= gateExpiresAt && !activeTurn && !processingJob) {
      void finishShutdown("gate TTL expired");
      return;
    }
    for (const sess of [...sessions.values()]) {
      if (activeTurn?.taskId !== sess.taskId && now - sess.lastActivityAt >= sessionIdleTtlMs) {
        void wipeSession(sess.taskId, "idle TTL expired");
      }
    }
    void pollTasksFallback();
  }, 10_000);
  maintenanceTimer.unref?.();

  const onSigint = () => {
    void triggerKill("SIGINT");
  };
  const onSigterm = () => {
    void triggerKill("SIGTERM");
  };
  process.on("SIGINT", onSigint);
  process.on("SIGTERM", onSigterm);

  try {
    await exitPromise;
  } finally {
    clearInterval(heartbeatTimer);
    clearInterval(maintenanceTimer);
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
  }
}
