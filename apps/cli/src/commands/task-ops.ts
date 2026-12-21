import fs from "node:fs";
import path from "node:path";
import type { IdentityKeys } from "@token-bank/crypto";
import {
  ResultPayloadSchema,
  calculatePoints,
  formatCompactTokens,
  isTerminalTurnStatus,
  type PeerInfo,
  type ResultPayload,
  type TaskDetailResponse,
  type TaskMode,
  type TurnOutcomeStatus,
  type TurnSummary,
  type UsageStats,
} from "@token-bank/protocol";
import type { CliConfig, CliPaths, LocalTaskState, LocalTurnRecord } from "../core/contracts.js";
import {
  atomicWriteFile,
  atomicWriteJson,
  escapeAnsi,
  inspectPatchForBorrower,
  loadLocalTaskState,
  loadPeersMap,
  requireVerifiedPeer,
  saveLocalTaskState,
} from "../core/index.js";
import { CoordinatorClient, CoordinatorHttpError, CoordinatorWsClient } from "../net/client.js";
import { CliCommandError, sleep } from "./common.js";

export interface TurnPersistOutput {
  result: ResultPayload;
  localState: LocalTaskState;
}

export interface LedgerCrossCheckResult {
  matched: boolean;
  points?: number;
  warning?: string;
}

export function resolveTurnArtifactDir(paths: CliPaths, taskId: string, turnIndex: number): string {
  return path.join(paths.tasksDir, taskId, `turn-${turnIndex}`);
}

export function persistBorrowerTurnResult(params: {
  paths: CliPaths;
  taskId: string;
  mode: TaskMode;
  lenderPeerId: string;
  lenderHandle: string;
  leaseEpoch: number;
  result: ResultPayload;
  baseTreeSha256Fallback?: string;
  ackedAt?: number;
}): LocalTaskState {
  const turnDir = resolveTurnArtifactDir(params.paths, params.taskId, params.result.turn_index);
  atomicWriteJson(path.join(turnDir, "result.json"), params.result, 0o600);
  atomicWriteFile(path.join(turnDir, "patch.diff"), params.result.patch_diff, 0o600);

  const existing = loadLocalTaskState(params.paths, params.taskId);
  const existingTurn = existing?.turns[String(params.result.turn_index)];

  const turnRecord: LocalTurnRecord = {
    turnIndex: params.result.turn_index,
    leaseEpoch: params.leaseEpoch,
    status: params.result.status === "succeeded" ? "TURN_COMPLETED" : params.result.status.toUpperCase(),
    assistantMessage: params.result.assistant_message,
    patchDiff: params.result.patch_diff,
    changedFiles: params.result.changed_files,
    usage: params.result.usage,
    baseTreeSha256:
      params.result.base_tree_sha256 ?? existingTurn?.baseTreeSha256 ?? params.baseTreeSha256Fallback,
    resultTreeSha256: params.result.result_tree_sha256 ?? existingTurn?.resultTreeSha256,
    savedAt: existingTurn?.savedAt ?? Date.now(),
    ...(params.ackedAt !== undefined
      ? { ackedAt: params.ackedAt }
      : existingTurn?.ackedAt !== undefined
        ? { ackedAt: existingTurn.ackedAt }
        : {}),
  };

  const nextState: LocalTaskState = {
    taskId: params.taskId,
    mode: params.mode,
    lenderPeerId: params.lenderPeerId,
    lenderHandle: params.lenderHandle,
    currentTurn: Math.max(existing?.currentTurn ?? 0, params.result.turn_index),
    turns: {
      ...(existing?.turns ?? {}),
      [String(params.result.turn_index)]: turnRecord,
    },
  };

  saveLocalTaskState(params.paths, nextState);
  return nextState;
}

export async function crossCheckLedgerUsage(params: {
  client: CoordinatorClient;
  taskId: string;
  turnIndex: number;
  signedUsage: UsageStats;
  outcome: TurnOutcomeStatus;
}): Promise<LedgerCrossCheckResult> {
  if (params.outcome !== "succeeded") {
    return { matched: true };
  }
  const expectedPoints = calculatePoints(params.signedUsage);

  try {
    const ledger = await params.client.getLedger();
    const entry = ledger.entries.find(
      (e) => e.task_id === params.taskId && e.turn_index === params.turnIndex,
    );
    if (!entry) {
      return {
        matched: false,
        points: expectedPoints,
        warning: `LEDGER_ENTRY_MISSING: coordinator ledger does not contain (${params.taskId}, turn ${params.turnIndex})`,
      };
    }

    const mismatch =
      entry.input_tokens !== params.signedUsage.input_tokens ||
      entry.cached_input_tokens !== params.signedUsage.cached_input_tokens ||
      entry.output_tokens !== params.signedUsage.output_tokens ||
      entry.points !== expectedPoints;

    if (mismatch) {
      return {
        matched: false,
        points: entry.points,
        warning:
          `LEDGER_USAGE_MISMATCH: signed usage (${params.signedUsage.input_tokens}/${params.signedUsage.cached_input_tokens}/${params.signedUsage.output_tokens}, ${expectedPoints} pts) ` +
          `differs from coordinator ledger (${entry.input_tokens}/${entry.cached_input_tokens}/${entry.output_tokens}, ${entry.points} pts)`,
      };
    }

    return { matched: true, points: entry.points };
  } catch (err) {
    return {
      matched: false,
      points: expectedPoints,
      warning: `Could not verify coordinator ledger entry: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export async function fetchPersistAndAckTurnResult(params: {
  client: CoordinatorClient;
  paths: CliPaths;
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  mode: TaskMode;
  blobId: string;
  lender: Pick<PeerInfo, "peer_id" | "handle" | "sign_pub">;
}): Promise<{
  result: ResultPayload;
  localState: LocalTaskState;
  ledgerCheck: LedgerCrossCheckResult;
}> {
  const { persisted } = await params.client.fetchVerifyAndAckBlob<TurnPersistOutput>({
    blobId: params.blobId,
    expectedTaskId: params.taskId,
    expectedTurnIndex: params.turnIndex,
    expectedLeaseEpoch: params.leaseEpoch,
    expectedDirection: "result",
    expectedMode: params.mode,
    expectedSender: {
      peer_id: params.lender.peer_id,
      sign_pub: params.lender.sign_pub,
    },
    persistFn: (decrypted) => {
      const json: unknown = JSON.parse(decrypted.plaintext.toString("utf8"));
      const parsed = ResultPayloadSchema.parse(json);
      if (
        parsed.task_id !== params.taskId ||
        parsed.turn_index !== params.turnIndex ||
        parsed.lease_epoch !== params.leaseEpoch
      ) {
        throw new Error(
          `Result payload metadata mismatch: expected (${params.taskId}, turn ${params.turnIndex}, epoch ${params.leaseEpoch})`,
        );
      }
      const localState = persistBorrowerTurnResult({
        paths: params.paths,
        taskId: params.taskId,
        mode: params.mode,
        lenderPeerId: params.lender.peer_id,
        lenderHandle: params.lender.handle,
        leaseEpoch: params.leaseEpoch,
        result: parsed,
      });
      return { result: parsed, localState };
    },
  });

  const finalState = persistBorrowerTurnResult({
    paths: params.paths,
    taskId: params.taskId,
    mode: params.mode,
    lenderPeerId: params.lender.peer_id,
    lenderHandle: params.lender.handle,
    leaseEpoch: params.leaseEpoch,
    result: persisted.result,
    ackedAt: Date.now(),
  });

  const ledgerCheck = await crossCheckLedgerUsage({
    client: params.client,
    taskId: params.taskId,
    turnIndex: params.turnIndex,
    signedUsage: persisted.result.usage,
    outcome: persisted.result.status,
  });

  return {
    result: persisted.result,
    localState: finalState,
    ledgerCheck,
  };
}

function loadPersistedLocalResult(
  paths: CliPaths,
  taskId: string,
  turnIndex: number,
  expectedEpoch: number,
): ResultPayload | null {
  const turnDir = resolveTurnArtifactDir(paths, taskId, turnIndex);
  const resultPath = path.join(turnDir, "result.json");
  try {
    if (!fs.existsSync(resultPath)) {
      return null;
    }
    const raw = JSON.parse(fs.readFileSync(resultPath, "utf8")) as unknown;
    const parsed = ResultPayloadSchema.parse(raw);
    if (
      parsed.task_id !== taskId ||
      parsed.turn_index !== turnIndex ||
      parsed.lease_epoch !== expectedEpoch
    ) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

async function recoverOrFetchTurnResult(params: {
  client: CoordinatorClient;
  paths: CliPaths;
  taskId: string;
  turn: TurnSummary;
  mode: TaskMode;
  lender: Pick<PeerInfo, "peer_id" | "handle" | "sign_pub">;
}): Promise<{
  result: ResultPayload;
  localState: LocalTaskState;
  ledgerCheck: LedgerCrossCheckResult;
} | null> {
  const existingState = loadLocalTaskState(params.paths, params.taskId);
  const existingLocal = existingState?.turns[String(params.turn.turn_index)];
  if (
    existingLocal &&
    existingLocal.leaseEpoch === params.turn.lease_epoch &&
    existingLocal.assistantMessage !== undefined &&
    existingLocal.patchDiff !== undefined
  ) {
    const persistedResult = loadPersistedLocalResult(
      params.paths,
      params.taskId,
      params.turn.turn_index,
      params.turn.lease_epoch,
    );
    if (persistedResult) {
      let updatedState = existingState!;
      if (!existingLocal.ackedAt && params.turn.result_blob) {
        try {
          await params.client.ackBlob(params.turn.result_blob);
        } catch (err) {
          if (!(err instanceof CoordinatorHttpError && (err.status === 404 || err.status === 409))) {
            throw err;
          }
        }
        updatedState = persistBorrowerTurnResult({
          paths: params.paths,
          taskId: params.taskId,
          mode: params.mode,
          lenderPeerId: params.lender.peer_id,
          lenderHandle: params.lender.handle,
          leaseEpoch: params.turn.lease_epoch,
          result: persistedResult,
          ackedAt: Date.now(),
        });
      }
      const ledgerCheck = await crossCheckLedgerUsage({
        client: params.client,
        taskId: params.taskId,
        turnIndex: params.turn.turn_index,
        signedUsage: persistedResult.usage,
        outcome: persistedResult.status,
      });
      return {
        result: persistedResult,
        localState: updatedState,
        ledgerCheck,
      };
    }
  }

  if (!params.turn.result_blob) {
    return null;
  }

  return fetchPersistAndAckTurnResult({
    client: params.client,
    paths: params.paths,
    taskId: params.taskId,
    turnIndex: params.turn.turn_index,
    leaseEpoch: params.turn.lease_epoch,
    mode: params.mode,
    blobId: params.turn.result_blob,
    lender: params.lender,
  });
}

export async function syncTaskResultsOffline(params: {
  client: CoordinatorClient;
  paths: CliPaths;
  identity: IdentityKeys;
  taskId: string;
}): Promise<{
  detail: TaskDetailResponse;
  syncedTurns: number[];
  warnings: string[];
}> {
  const detail = await params.client.getTask(params.taskId);
  const syncedTurns: number[] = [];
  const warnings: string[] = [];

  if (detail.task.borrower_id !== params.identity.peerId) {
    return { detail, syncedTurns, warnings };
  }

  const localState = loadLocalTaskState(params.paths, params.taskId);
  const peersMap = loadPeersMap(params.paths);

  for (const turn of detail.turns) {
    if (
      turn.status !== "RESULT_READY" &&
      turn.status !== "TURN_COMPLETED" &&
      turn.status !== "FAILED"
    ) {
      continue;
    }
    if (!turn.result_blob) {
      continue;
    }
    const existingLocal = localState?.turns[String(turn.turn_index)];
    if (existingLocal?.ackedAt && existingLocal.leaseEpoch === turn.lease_epoch) {
      continue;
    }

    const pinned = peersMap[turn.lender_id];
    const lenderCandidate =
      detail.lender && detail.lender.peer_id === turn.lender_id ? detail.lender : undefined;

    const verifiedLender = requireVerifiedPeer(params.paths, turn.lender_id, {
      allowTofu: Boolean(pinned && !pinned.verified),
      coordinatorPeers: lenderCandidate ? [lenderCandidate] : undefined,
    });

    const synced = await recoverOrFetchTurnResult({
      client: params.client,
      paths: params.paths,
      taskId: params.taskId,
      turn,
      mode: detail.task.mode,
      lender: {
        peer_id: verifiedLender.peerId,
        handle: verifiedLender.handle,
        sign_pub: verifiedLender.signPub,
      },
    });
    if (synced) {
      syncedTurns.push(turn.turn_index);
      if (synced.ledgerCheck.warning) {
        warnings.push(synced.ledgerCheck.warning);
      }
    }
  }

  const refreshed = syncedTurns.length > 0 ? await params.client.getTask(params.taskId) : detail;
  return { detail: refreshed, syncedTurns, warnings };
}

export async function waitForTurnResult(params: {
  client: CoordinatorClient;
  paths: CliPaths;
  config: CliConfig;
  identity: IdentityKeys;
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  mode: TaskMode;
  lender: Pick<PeerInfo, "peer_id" | "handle" | "sign_pub">;
}): Promise<{
  result?: ResultPayload;
  turn?: TurnSummary;
  ledgerCheck?: LedgerCrossCheckResult;
  terminalStatus: string;
}> {
  const ws = new CoordinatorWsClient({
    baseUrl: params.config.coordinatorUrl,
    identity: params.identity,
    allowInsecureHttp: params.config.allowInsecureHttp,
  });

  let wsNotify = false;
  ws.on("RESULT_READY", (frame) => {
    if (frame.task_id === params.taskId && frame.turn_index === params.turnIndex) {
      wsNotify = true;
    }
  });
  ws.on("TURN_REJECTED", (frame) => {
    if (frame.task_id === params.taskId && frame.turn_index === params.turnIndex) {
      wsNotify = true;
    }
  });
  ws.on("TASK_CANCELLED", (frame) => {
    if (frame.task_id === params.taskId) {
      wsNotify = true;
    }
  });
  ws.on("error", () => {
    // Polling fallback handles transient WebSocket errors seamlessly.
  });

  try {
    await ws.connect().catch(() => undefined);

    for (;;) {
      wsNotify = false;
      const detail = await params.client.getTask(params.taskId);
      const turn = detail.turns.find((t) => t.turn_index === params.turnIndex);

      if (turn) {
        if (
          turn.status === "RESULT_READY" ||
          turn.status === "TURN_COMPLETED" ||
          (turn.status === "FAILED" && turn.result_blob)
        ) {
          const recovered = await recoverOrFetchTurnResult({
            client: params.client,
            paths: params.paths,
            taskId: params.taskId,
            turn,
            mode: params.mode,
            lender: params.lender,
          });
          if (recovered) {
            return {
              result: recovered.result,
              turn,
              ledgerCheck: recovered.ledgerCheck,
              terminalStatus: turn.status,
            };
          }
          if (turn.status === "RESULT_READY") {
            throw new CliCommandError(
              "Coordinator reported RESULT_READY without a downloadable result ciphertext blob.",
            );
          }
        }

        if (isTerminalTurnStatus(turn.status)) {
          return {
            turn,
            terminalStatus: turn.status,
          };
        }
      }

      const deadline = Date.now() + 2_000;
      while (Date.now() < deadline && !wsNotify) {
        await sleep(200);
      }
    }
  } finally {
    await ws.close();
  }
}

export function printTurnOutcomeSummary(params: {
  taskId: string;
  result: ResultPayload;
  ledgerCheck?: LedgerCrossCheckResult;
}): void {
  const { result } = params;
  console.log("");
  console.log(
    `=== Task ${escapeAnsi(params.taskId)} Turn ${result.turn_index} (${result.status.toUpperCase()}) ===`,
  );

  if (result.status !== "succeeded") {
    console.log(
      `Error: ${escapeAnsi(result.error_code ?? "FAILED")} - ${escapeAnsi(result.error_message ?? "Turn failed on lender host.")}`,
    );
  }

  if (result.assistant_message.trim().length > 0) {
    console.log("");
    console.log(escapeAnsi(result.assistant_message));
  }

  const pts = calculatePoints(result.usage);
  console.log("");
  console.log(
    `Usage: in=${formatCompactTokens(result.usage.input_tokens)} cached=${formatCompactTokens(result.usage.cached_input_tokens)} out=${formatCompactTokens(result.usage.output_tokens)} | Points=${pts} | Duration=${(result.duration_ms / 1000).toFixed(1)}s`,
  );

  if (params.ledgerCheck?.warning) {
    console.warn(`Warning: ${escapeAnsi(params.ledgerCheck.warning)}`);
  }

  if (result.patch_diff.trim().length > 0) {
    const diffInfo = inspectPatchForBorrower(result.patch_diff);
    console.log(
      `Changed files (${result.changed_files.length}): ${result.changed_files.map((f) => escapeAnsi(f)).join(", ") || "(see diff)"}`,
    );
    if (diffInfo.sensitivePaths.length > 0) {
      console.warn(
        `Warning: patch touches sensitive paths: ${diffInfo.sensitivePaths.map((p) => escapeAnsi(p)).join(", ")}`,
      );
    }
    if (diffInfo.binaryFiles.length > 0) {
      console.warn(
        `Warning: patch includes binary diffs: ${diffInfo.binaryFiles.map((p) => escapeAnsi(p)).join(", ")}`,
      );
    }
    if (diffInfo.symlinks.length > 0) {
      console.warn(
        `Warning: patch includes symlinks: ${diffInfo.symlinks.map((p) => escapeAnsi(p)).join(", ")}`,
      );
    }
    console.log(`Inspect full diff: tb diff ${escapeAnsi(params.taskId)}`);
    console.log(`Apply locally:     tb apply ${escapeAnsi(params.taskId)}`);
  } else {
    console.log("Patch diff: (no workspace changes)");
  }

  console.log(`Follow up: tb followup ${escapeAnsi(params.taskId)} "<next prompt>"`);
  console.log(`Close:     tb close ${escapeAnsi(params.taskId)}`);
}

export function assertLocalTurnSucceededOrThrow(
  terminalStatus: string,
  turn?: TurnSummary,
): void {
  if (terminalStatus === "TURN_COMPLETED") {
    return;
  }
  const errCode = turn?.error_code ? ` (${escapeAnsi(turn.error_code)})` : "";
  throw new CliCommandError(`Turn ended with status ${terminalStatus}${errCode}.`);
}
