import { formatFingerprint, encryptBlobPayload } from "@token-bank/crypto";
import {
  PROTOCOL_LIMITS,
  RequestPayloadSchema,
  type RequestPayload,
  type TaskMode,
} from "@token-bank/protocol";
import type { PinnedPeer } from "../core/contracts.js";
import {
  escapeAnsi,
  packWorkspaceSnapshot,
  requireVerifiedPeer,
  saveLocalTaskState,
} from "../core/index.js";
import { formatBytesCompact } from "../tui/tables.js";
import {
  CliCommandError,
  parseDurationMs,
  requireLoadedClientContext,
} from "./common.js";
import {
  assertLocalTurnSucceededOrThrow,
  printTurnOutcomeSummary,
  waitForTurnResult,
} from "./task-ops.js";

export interface RunCommandOptions {
  write?: boolean;
  to?: string;
  model?: string;
  includeUntracked?: boolean;
  include?: string[];
  trustOnFirstUse?: boolean;
  dryRun?: boolean;
  wait?: string;
  detach?: boolean;
}

export async function runRunCommand(prompt: string, options: RunCommandOptions): Promise<void> {
  if (prompt.trim().length === 0) {
    throw new CliCommandError("Task prompt must not be empty.");
  }

  const mode: TaskMode = options.write ? "workspace-write" : "read-only";
  const packed = await packWorkspaceSnapshot({
    cwd: process.cwd(),
    includeUntracked: Boolean(options.includeUntracked),
    includePaths: options.include,
    allowSuspectMatch: Boolean(options.dryRun),
  });

  if (options.dryRun) {
    console.log(`Dry Run Preview (no lease requested, no data sent):`);
    console.log(`  Mode:              ${mode}`);
    console.log(`  Files Packed:      ${packed.fileCount}`);
    console.log(`  Uncompressed Size: ${formatBytesCompact(packed.uncompressedBytes)}`);
    console.log(`  Compressed Size:   ${formatBytesCompact(packed.archiveBytes)}`);
    console.log(`  Tree SHA-256:      ${packed.treeSha256}`);
    console.log("Files:");
    for (const entry of packed.manifest) {
      console.log(`  - ${escapeAnsi(entry.path)} (${formatBytesCompact(entry.size)})`);
    }
    if (packed.secretWarnings.length > 0) {
      console.warn(`Secret Warnings (${packed.secretWarnings.length}):`);
      for (const w of packed.secretWarnings) {
        const lineSuffix = w.line !== undefined ? `:${w.line}` : "";
        console.warn(`  ! [${escapeAnsi(w.rule)}] ${escapeAnsi(w.path)}${lineSuffix}`);
      }
    } else {
      console.log("Secret Scan: clean");
    }
    return;
  }

  if (packed.secretWarnings.length > 0) {
    console.error(`Pre-flight secret scan blocked dispatch (${packed.secretWarnings.length} finding(s)):`);
    for (const w of packed.secretWarnings) {
      const lineSuffix = w.line !== undefined ? `:${w.line}` : "";
      console.error(`  ! [${escapeAnsi(w.rule)}] ${escapeAnsi(w.path)}${lineSuffix}`);
    }
    throw new CliCommandError(
      "Remove or exclude sensitive files before sending (preview with --dry-run).",
    );
  }

  const { paths, config, identity, client } = requireLoadedClientContext();
  const peersRes = await client.getPeers();

  let preVerifiedTarget: PinnedPeer | undefined;
  if (options.to) {
    preVerifiedTarget = requireVerifiedPeer(paths, options.to, {
      allowTofu: Boolean(options.trustOnFirstUse),
      coordinatorPeers: peersRes.peers,
    });
    if (!preVerifiedTarget.verified) {
      console.warn(
        `WARNING: Using --trust-on-first-use for @${escapeAnsi(preVerifiedTarget.handle)} (fp: ${formatFingerprint(preVerifiedTarget.fingerprint)}). Verify out-of-band with 'tb peers verify'.`,
      );
    }
  }

  const waitMs = options.wait ? parseDurationMs(options.wait) : 30_000;
  if (waitMs > 300_000) {
    throw new CliCommandError("--wait cannot exceed 300s (5m).");
  }

  const lease = await client.leaseTask({
    mode,
    ...(preVerifiedTarget ? { target_peer: preVerifiedTarget.peerId } : {}),
    estimated_bytes: packed.archiveBytes,
    wait_ms: waitMs,
  });

  let verifiedLender: PinnedPeer;
  try {
    if (lease.mode !== mode) {
      throw new CliCommandError(
        `Coordinator returned mismatched lease mode "${lease.mode}" (expected "${mode}").`,
      );
    }
    if (preVerifiedTarget && lease.lender.peer_id !== preVerifiedTarget.peerId) {
      throw new CliCommandError(
        `Coordinator returned lender ${lease.lender.peer_id} instead of requested peer ${preVerifiedTarget.peerId}.`,
      );
    }
    verifiedLender = requireVerifiedPeer(paths, lease.lender.peer_id, {
      allowTofu: Boolean(options.trustOnFirstUse),
      coordinatorPeers: [lease.lender],
    });
    if (!verifiedLender.verified && !preVerifiedTarget) {
      console.warn(
        `WARNING: Using --trust-on-first-use for matched lender @${escapeAnsi(verifiedLender.handle)} (fp: ${formatFingerprint(verifiedLender.fingerprint)}). Verify out-of-band with 'tb peers verify'.`,
      );
    }
  } catch (err) {
    await client.cancelTask(lease.task_id).catch(() => undefined);
    throw err;
  }

  const payload: RequestPayload = RequestPayloadSchema.parse({
    v: 1,
    task_id: lease.task_id,
    turn_index: lease.turn_index,
    mode,
    prompt,
    ...(options.model ? { model_hint: options.model } : {}),
    manifest: packed.manifest,
    archive_tar_gz_b64: packed.archiveTarGz.toString("base64"),
  });

  const frame = encryptBlobPayload({
    plaintext: Buffer.from(JSON.stringify(payload), "utf8"),
    taskId: lease.task_id,
    turnIndex: lease.turn_index,
    leaseEpoch: lease.lease_epoch,
    direction: "request",
    mode,
    sender: identity,
    recipient: {
      peerId: verifiedLender.peerId,
      encPub: verifiedLender.encPub,
    },
  });

  if (frame.byteLength > PROTOCOL_LIMITS.maxCompressedArchiveBytes + 2 * 1024 * 1024) {
    await client.cancelTask(lease.task_id).catch(() => undefined);
    throw new CliCommandError("Encrypted payload frame exceeds maximum upload limit.");
  }

  saveLocalTaskState(paths, {
    taskId: lease.task_id,
    mode,
    lenderPeerId: verifiedLender.peerId,
    lenderHandle: verifiedLender.handle,
    currentTurn: lease.turn_index,
    turns: {
      [String(lease.turn_index)]: {
        turnIndex: lease.turn_index,
        leaseEpoch: lease.lease_epoch,
        status: "LEASED",
        baseTreeSha256: packed.treeSha256,
        savedAt: Date.now(),
      },
    },
  });

  await client.uploadRequestBlob(lease.task_id, lease.turn_index, lease.lease_epoch, frame);

  saveLocalTaskState(paths, {
    taskId: lease.task_id,
    mode,
    lenderPeerId: verifiedLender.peerId,
    lenderHandle: verifiedLender.handle,
    currentTurn: lease.turn_index,
    turns: {
      [String(lease.turn_index)]: {
        turnIndex: lease.turn_index,
        leaseEpoch: lease.lease_epoch,
        status: "UPLOADED",
        baseTreeSha256: packed.treeSha256,
        savedAt: Date.now(),
      },
    },
  });

  console.log(
    `Dispatched task ${escapeAnsi(lease.task_id)} (turn ${lease.turn_index}, epoch ${lease.lease_epoch}) to @${escapeAnsi(verifiedLender.handle)} (${mode}, ${packed.fileCount} files, ${formatBytesCompact(packed.archiveBytes)})`,
  );

  if (options.detach) {
    console.log(`Detached. Check progress and fetch results with: tb status ${escapeAnsi(lease.task_id)}`);
    return;
  }

  console.log("Waiting for lender owner review and execution...");
  const outcome = await waitForTurnResult({
    client,
    paths,
    config,
    identity,
    taskId: lease.task_id,
    turnIndex: lease.turn_index,
    leaseEpoch: lease.lease_epoch,
    mode,
    lender: {
      peer_id: verifiedLender.peerId,
      handle: verifiedLender.handle,
      sign_pub: verifiedLender.signPub,
    },
  });

  if (outcome.result) {
    printTurnOutcomeSummary({
      taskId: lease.task_id,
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
