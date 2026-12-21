import { encryptBlobPayload, formatFingerprint } from "@token-bank/crypto";
import {
  FollowupPayloadSchema,
  RequestPayloadSchema,
  type FollowupPayload,
  type PeerInfo,
  type RequestPayload,
  type TaskMode,
} from "@token-bank/protocol";
import type { LocalTaskState, PinnedPeer } from "../core/contracts.js";
import {
  computeLocalTrackedTreeSha256,
  escapeAnsi,
  loadLocalTaskState,
  loadPeersMap,
  packWorkspaceSnapshot,
  requireVerifiedPeer,
  saveLocalTaskState,
} from "../core/index.js";
import { formatBytesCompact } from "../tui/tables.js";
import {
  CliCommandError,
  parseDurationMs,
  promptYesNo,
  requireLoadedClientContext,
} from "./common.js";
import {
  assertLocalTurnSucceededOrThrow,
  printTurnOutcomeSummary,
  syncTaskResultsOffline,
  waitForTurnResult,
} from "./task-ops.js";

export interface FollowupCommandOptions {
  confirmReroute?: string;
  resync?: boolean;
  allowDivergedResume?: boolean;
  detach?: boolean;
  wait?: string;
}

function buildPriorTurnsSummary(localState: LocalTaskState | null): string {
  if (!localState) {
    return "";
  }
  const turns = Object.values(localState.turns).sort((a, b) => a.turnIndex - b.turnIndex);
  const parts: string[] = [];
  for (const t of turns.slice(-3)) {
    const snippet = (t.assistantMessage ?? "").trim().slice(0, 600);
    const files = t.changedFiles?.slice(0, 15).join(", ") ?? "";
    parts.push(
      `Turn ${t.turnIndex} (${t.status}): ${snippet}${files ? ` [changed: ${files}]` : ""}`,
    );
  }
  return parts.join("\n");
}

async function dispatchRerouteSnapshot(params: {
  taskId?: string;
  prompt: string;
  priorSummary: string;
  mode: TaskMode;
  targetPeer: PinnedPeer;
  waitMs: number;
  detach: boolean;
  titlePrefix: string;
}): Promise<void> {
  const { paths, config, identity, client } = requireLoadedClientContext();

  const packed = await packWorkspaceSnapshot({ cwd: process.cwd() });
  if (packed.secretWarnings.length > 0) {
    console.error(`Pre-flight secret scan blocked dispatch (${packed.secretWarnings.length} finding(s)):`);
    for (const w of packed.secretWarnings) {
      const lineSuffix = w.line !== undefined ? `:${w.line}` : "";
      console.error(`  ! [${escapeAnsi(w.rule)}] ${escapeAnsi(w.path)}${lineSuffix}`);
    }
    throw new CliCommandError("Remove or exclude sensitive files before sending.");
  }

  const combinedPrompt = params.priorSummary
    ? `${params.titlePrefix}\n\nPrior session summary:\n${params.priorSummary}\n\nNext request:\n${params.prompt}`
    : params.prompt;

  let leasedTaskId: string;
  let leasedTurnIndex: number;
  let leasedEpoch: number;
  let leasedMode: TaskMode;
  let leasedLender: PeerInfo;

  if (params.taskId) {
    const res = await client.requestFollowup(params.taskId, {
      target_peer: params.targetPeer.peerId,
      estimated_bytes: packed.archiveBytes,
    });
    if (res.status !== "LEASED") {
      throw new CliCommandError(
        `Reroute to @${escapeAnsi(params.targetPeer.handle)} could not lease (${res.reason}).`,
      );
    }
    leasedTaskId = res.task_id;
    leasedTurnIndex = res.turn_index;
    leasedEpoch = res.lease_epoch;
    leasedMode = res.mode;
    leasedLender = res.lender;
  } else {
    const lease = await client.leaseTask({
      mode: params.mode,
      target_peer: params.targetPeer.peerId,
      estimated_bytes: packed.archiveBytes,
      wait_ms: params.waitMs,
    });
    leasedTaskId = lease.task_id;
    leasedTurnIndex = lease.turn_index;
    leasedEpoch = lease.lease_epoch;
    leasedMode = lease.mode;
    leasedLender = lease.lender;
  }

  if (leasedLender.peer_id !== params.targetPeer.peerId || leasedMode !== params.mode) {
    await client.cancelTask(leasedTaskId).catch(() => undefined);
    throw new CliCommandError(
      `Lease mismatch on targeted dispatch (expected ${params.targetPeer.peerId} / ${params.mode}, got ${leasedLender.peer_id} / ${leasedMode}).`,
    );
  }

  const verifiedLender = requireVerifiedPeer(paths, leasedLender.peer_id, {
    coordinatorPeers: [leasedLender],
  });

  const reqPayload: RequestPayload = RequestPayloadSchema.parse({
    v: 1,
    task_id: leasedTaskId,
    turn_index: leasedTurnIndex,
    mode: params.mode,
    prompt: combinedPrompt,
    manifest: packed.manifest,
    archive_tar_gz_b64: packed.archiveTarGz.toString("base64"),
  });

  const frame = encryptBlobPayload({
    plaintext: Buffer.from(JSON.stringify(reqPayload), "utf8"),
    taskId: leasedTaskId,
    turnIndex: leasedTurnIndex,
    leaseEpoch: leasedEpoch,
    direction: "request",
    mode: params.mode,
    sender: identity,
    recipient: {
      peerId: verifiedLender.peerId,
      encPub: verifiedLender.encPub,
    },
  });

  const prevState = loadLocalTaskState(paths, leasedTaskId);
  const turnRecord = {
    turnIndex: leasedTurnIndex,
    leaseEpoch: leasedEpoch,
    status: "LEASED",
    baseTreeSha256: packed.treeSha256,
    savedAt: Date.now(),
  };
  saveLocalTaskState(paths, {
    taskId: leasedTaskId,
    mode: params.mode,
    lenderPeerId: verifiedLender.peerId,
    lenderHandle: verifiedLender.handle,
    currentTurn: leasedTurnIndex,
    turns: {
      ...(prevState?.turns ?? {}),
      [String(leasedTurnIndex)]: turnRecord,
    },
  });

  await client.uploadRequestBlob(leasedTaskId, leasedTurnIndex, leasedEpoch, frame);

  saveLocalTaskState(paths, {
    taskId: leasedTaskId,
    mode: params.mode,
    lenderPeerId: verifiedLender.peerId,
    lenderHandle: verifiedLender.handle,
    currentTurn: leasedTurnIndex,
    turns: {
      ...(prevState?.turns ?? {}),
      [String(leasedTurnIndex)]: {
        ...turnRecord,
        status: "UPLOADED",
      },
    },
  });

  console.log(
    `Dispatched full snapshot turn ${leasedTurnIndex} for task ${escapeAnsi(leasedTaskId)} to verified peer @${escapeAnsi(verifiedLender.handle)} (${formatBytesCompact(packed.archiveBytes)})`,
  );

  if (params.detach) {
    console.log(`Detached. Check progress with: tb status ${escapeAnsi(leasedTaskId)}`);
    return;
  }

  const outcome = await waitForTurnResult({
    client,
    paths,
    config,
    identity,
    taskId: leasedTaskId,
    turnIndex: leasedTurnIndex,
    leaseEpoch: leasedEpoch,
    mode: params.mode,
    lender: {
      peer_id: verifiedLender.peerId,
      handle: verifiedLender.handle,
      sign_pub: verifiedLender.signPub,
    },
  });

  if (outcome.result) {
    printTurnOutcomeSummary({
      taskId: leasedTaskId,
      result: outcome.result,
      ledgerCheck: outcome.ledgerCheck,
    });
    if (outcome.result.status !== "succeeded") {
      process.exitCode = 1;
    }
    return;
  }

  assertLocalTurnSucceededOrThrow(outcome.terminalStatus, outcome.turn);
}

function resolveVerifiedRerouteCandidate(params: {
  candidates: PeerInfo[];
  pinnedMap: Record<string, PinnedPeer>;
  explicitTarget?: string;
}): PinnedPeer {
  const { paths } = requireLoadedClientContext();

  if (params.explicitTarget) {
    const verified = requireVerifiedPeer(paths, params.explicitTarget, {
      coordinatorPeers: params.candidates,
    });
    const inCandidates = params.candidates.some((c) => c.peer_id === verified.peerId);
    if (!inCandidates) {
      throw new CliCommandError(
        `Specified reroute target @${escapeAnsi(verified.handle)} does not currently have a compatible open gate in reroute candidates.`,
      );
    }
    return verified;
  }

  for (const cand of params.candidates) {
    const pinned = params.pinnedMap[cand.peer_id];
    if (
      pinned?.verified &&
      pinned.signPub === cand.sign_pub &&
      pinned.encPub === cand.enc_pub
    ) {
      return pinned;
    }
  }

  throw new CliCommandError(
    "No locally verified peer exists among available reroute candidates. Verify a peer out-of-band with 'tb peers verify @handle <fingerprint>' first.",
  );
}

export async function runFollowupCommand(
  taskId: string,
  prompt: string,
  options: FollowupCommandOptions,
): Promise<void> {
  if (prompt.trim().length === 0) {
    throw new CliCommandError("Follow-up prompt must not be empty.");
  }

  const { paths, config, identity, client } = requireLoadedClientContext();
  await syncTaskResultsOffline({ client, paths, identity, taskId }).catch(() => undefined);

  const detail = await client.getTask(taskId);
  let localState = loadLocalTaskState(paths, taskId);
  const mode = localState?.mode ?? detail.task.mode;
  const origLenderId = localState?.lenderPeerId ?? detail.task.lender_id;
  const origLenderHandle =
    localState?.lenderHandle ?? detail.task.lender_handle ?? detail.task.lender_id;

  const latestLocalTurn = localState
    ? localState.turns[String(localState.currentTurn)]
    : undefined;

  const localTreeSha256 = computeLocalTrackedTreeSha256(process.cwd());
  if (
    latestLocalTurn?.resultTreeSha256 &&
    localTreeSha256 !== latestLocalTurn.resultTreeSha256 &&
    !options.resync &&
    !options.allowDivergedResume
  ) {
    throw new CliCommandError(
      `Local working tree (${localTreeSha256.slice(0, 12)}) diverged from Turn ${latestLocalTurn.turnIndex} result (${latestLocalTurn.resultTreeSha256.slice(0, 12)}). ` +
        `Same-lender follow-ups do not automatically sync local edits. Pass --resync to send a fresh snapshot or --allow-diverged-resume to continue on the remote workspace as-is.`,
    );
  }

  const waitMs = options.wait ? parseDurationMs(options.wait) : 30_000;
  if (waitMs > 300_000) {
    throw new CliCommandError("--wait cannot exceed 300s (5m).");
  }

  const priorSummary = buildPriorTurnsSummary(localState);

  if (options.resync) {
    const target = options.confirmReroute
      ? requireVerifiedPeer(paths, options.confirmReroute)
      : requireVerifiedPeer(paths, origLenderId, {
          coordinatorPeers: detail.lender ? [detail.lender] : undefined,
        });

    await dispatchRerouteSnapshot({
      prompt,
      priorSummary,
      mode,
      targetPeer: target,
      waitMs,
      detach: Boolean(options.detach),
      titlePrefix: `[Resynced follow-up from task ${taskId}]`,
    });
    return;
  }

  const explicitTarget = options.confirmReroute
    ? requireVerifiedPeer(paths, options.confirmReroute)
    : undefined;

  if (explicitTarget && explicitTarget.peerId !== origLenderId) {
    await dispatchRerouteSnapshot({
      taskId,
      prompt,
      priorSummary,
      mode,
      targetPeer: explicitTarget,
      waitMs,
      detach: Boolean(options.detach),
      titlePrefix: `[Rerouted follow-up from task ${taskId} after @${origLenderHandle}]`,
    });
    return;
  }

  const estimatedFollowupPayload: FollowupPayload = FollowupPayloadSchema.parse({
    v: 1,
    task_id: taskId,
    turn_index: Math.max(2, detail.task.current_turn + 1),
    mode,
    prompt,
    ...(latestLocalTurn?.resultTreeSha256
      ? { expected_base_tree_sha256: latestLocalTurn.resultTreeSha256 }
      : {}),
  });
  const estimatedBytes = Buffer.byteLength(JSON.stringify(estimatedFollowupPayload), "utf8") + 512;

  const followupRes = await client.requestFollowup(taskId, {
    ...(explicitTarget ? { target_peer: explicitTarget.peerId } : {}),
    estimated_bytes: estimatedBytes,
  });

  if (followupRes.status === "REROUTE_CONFIRM_REQUIRED") {
    const pinnedMap = loadPeersMap(paths);
    console.warn(
      `Original lender @${escapeAnsi(origLenderHandle)} is unavailable (${escapeAnsi(followupRes.reason)}).`,
    );

    if (followupRes.candidates.length === 0) {
      throw new CliCommandError(
        "No compatible online lenders are currently available for reroute.",
      );
    }

    console.log("Available reroute candidates:");
    for (const cand of followupRes.candidates) {
      const pinned = pinnedMap[cand.peer_id];
      const statusLabel = pinned?.verified
        ? `verified, fp: ${formatFingerprint(pinned.fingerprint)}`
        : "UNVERIFIED - run 'tb peers verify' before trusting";
      console.log(`  - @${escapeAnsi(cand.handle)} (${cand.peer_id}) [${statusLabel}]`);
    }

    const chosen = resolveVerifiedRerouteCandidate({
      candidates: followupRes.candidates,
      pinnedMap,
      explicitTarget: options.confirmReroute,
    });

    if (!options.confirmReroute) {
      if (!process.stdin.isTTY) {
        throw new CliCommandError(
          `Reroute confirmation required in interactive TTY or via --confirm-reroute @${escapeAnsi(chosen.handle)}. No ciphertext left this host.`,
        );
      }

      const confirmed = await promptYesNo(
        `Original lender @${escapeAnsi(origLenderHandle)} is offline. Re-encrypt fresh local snapshot + summary and dispatch specifically to verified peer @${escapeAnsi(chosen.handle)} (fp: ${formatFingerprint(chosen.fingerprint)})? [y/N] `,
        false,
      );
      if (!confirmed) {
        throw new CliCommandError("Reroute declined by user. No ciphertext sent.");
      }
    }

    await dispatchRerouteSnapshot({
      taskId,
      prompt,
      priorSummary,
      mode,
      targetPeer: chosen,
      waitMs,
      detach: Boolean(options.detach),
      titlePrefix: `[Rerouted follow-up from task ${taskId} after @${origLenderHandle} went offline]`,
    });
    return;
  }

  // Same-lender resume leased
  if (followupRes.lender.peer_id !== origLenderId && !explicitTarget) {
    await client.cancelTask(taskId).catch(() => undefined);
    throw new CliCommandError(
      `Refusing unexpected silent lender switch from ${origLenderId} to ${followupRes.lender.peer_id}.`,
    );
  }

  const verifiedLender = requireVerifiedPeer(paths, followupRes.lender.peer_id, {
    coordinatorPeers: [followupRes.lender],
  });

  const payload: FollowupPayload = FollowupPayloadSchema.parse({
    v: 1,
    task_id: followupRes.task_id,
    turn_index: followupRes.turn_index,
    mode: followupRes.mode,
    prompt,
    ...(latestLocalTurn?.resultTreeSha256
      ? { expected_base_tree_sha256: latestLocalTurn.resultTreeSha256 }
      : {}),
  });

  const frame = encryptBlobPayload({
    plaintext: Buffer.from(JSON.stringify(payload), "utf8"),
    taskId: followupRes.task_id,
    turnIndex: followupRes.turn_index,
    leaseEpoch: followupRes.lease_epoch,
    direction: "request",
    mode: followupRes.mode,
    sender: identity,
    recipient: {
      peerId: verifiedLender.peerId,
      encPub: verifiedLender.encPub,
    },
  });

  const turnRecord = {
    turnIndex: followupRes.turn_index,
    leaseEpoch: followupRes.lease_epoch,
    status: "LEASED",
    baseTreeSha256: latestLocalTurn?.resultTreeSha256,
    savedAt: Date.now(),
  };
  localState = {
    taskId: followupRes.task_id,
    mode: followupRes.mode,
    lenderPeerId: verifiedLender.peerId,
    lenderHandle: verifiedLender.handle,
    currentTurn: followupRes.turn_index,
    turns: {
      ...(localState?.turns ?? {}),
      [String(followupRes.turn_index)]: turnRecord,
    },
  };
  saveLocalTaskState(paths, localState);

  await client.uploadRequestBlob(
    followupRes.task_id,
    followupRes.turn_index,
    followupRes.lease_epoch,
    frame,
  );

  localState.turns[String(followupRes.turn_index)] = {
    ...turnRecord,
    status: "UPLOADED",
  };
  saveLocalTaskState(paths, localState);

  console.log(
    `Dispatched follow-up turn ${followupRes.turn_index} (epoch ${followupRes.lease_epoch}) for task ${escapeAnsi(followupRes.task_id)} to @${escapeAnsi(verifiedLender.handle)}`,
  );

  if (options.detach) {
    console.log(
      `Detached. Check progress with: tb status ${escapeAnsi(followupRes.task_id)}`,
    );
    return;
  }

  console.log("Waiting for lender owner review and execution...");
  const outcome = await waitForTurnResult({
    client,
    paths,
    config,
    identity,
    taskId: followupRes.task_id,
    turnIndex: followupRes.turn_index,
    leaseEpoch: followupRes.lease_epoch,
    mode: followupRes.mode,
    lender: {
      peer_id: verifiedLender.peerId,
      handle: verifiedLender.handle,
      sign_pub: verifiedLender.signPub,
    },
  });

  if (outcome.result) {
    printTurnOutcomeSummary({
      taskId: followupRes.task_id,
      result: outcome.result,
      ledgerCheck: outcome.ledgerCheck,
    });
    if (outcome.result.status !== "succeeded") {
      process.exitCode = 1;
    }
    return;
  }

  assertLocalTurnSucceededOrThrow(outcome.terminalStatus, outcome.turn);
}
