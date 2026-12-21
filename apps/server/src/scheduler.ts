import { randomBytes } from "node:crypto";
import type { DatabaseSync } from "node:sqlite";
import {
  DecisionRequestSchema,
  FollowupRequestSchema,
  GateCloseRequestSchema,
  GateOpenRequestSchema,
  isTerminalTaskStatus,
  isTerminalTurnStatus,
  LeaseRequestSchema,
  normalizeHandle,
  PeerIdSchema,
  PROTOCOL_LIMITS,
  TurnResultUploadMetaSchema,
  type BlobAckResponse,
  type BlobUploadResponse,
  type CloseTaskResponse,
  type DecisionRequest,
  type DecisionResponse,
  type FollowupRequest,
  type FollowupResponse,
  type GateCloseRequest,
  type GateCloseResponse,
  type GateOpenRequest,
  type GateOpenResponse,
  type LeaseRequest,
  type LeaseResponse,
  type PeerInfo,
  type PoolEntry,
  type PoolResponse,
  type TaskCancelResponse,
  type TaskDetailResponse,
  type TurnResultUploadResponse,
  type WsServerFrame,
} from "@token-bank/protocol";
import { z } from "zod";
import { readBlob, unlinkBlob, writeBlob } from "./blobs.js";
import {
  getBlobById,
  getGateByPeerId,
  getLedgerEntryByTurn,
  getMemberByHandle,
  getMemberByPeerId,
  getTaskById,
  getTurn,
  insertLedgerEntry,
  listTurnsForTask,
  memberRowToPeerInfo,
  nextLeaseEpoch,
  runImmediateTx,
  turnRowToSummary,
  type GateRow,
  type MemberRow,
  type TaskRow,
  type TurnRow,
} from "./db.js";
import { HttpError } from "./errors.js";

export const MAX_ENCRYPTED_BLOB_BYTES = 25 * 1024 * 1024;
const ACK_RETENTION_GRACE_MS = 60_000;

export const PendingReviewBodySchema = z.object({
  lease_epoch: z.number().int().positive(),
  review_expires_at: z.number().int().nonnegative().optional(),
});
export type PendingReviewBody = z.infer<typeof PendingReviewBodySchema>;

export const ResultUploadBodySchema = TurnResultUploadMetaSchema.extend({
  encrypted_blob_b64: z.string().min(1).optional(),
});
export type ResultUploadBody = z.infer<typeof ResultUploadBodySchema>;

export interface SchedulerNotifier {
  sendToPeer(peerId: string, frame: WsServerFrame): number;
  isPeerConnected(peerId: string): boolean;
  hasPeerDisconnectedSince?(peerId: string, sinceMs: number): boolean;
  onGateAvailable?(): void;
}

export interface SchedulerConfig {
  leaseWindowMs: number;
  uploadedClaimTimeoutMs: number;
  reviewTimeoutMs: number;
  heartbeatMissTimeoutMs: number;
  requestBlobTtlMs: number;
  resultBlobTtlMs: number;
  maxRequestBytes: number;
}

export const DEFAULT_SCHEDULER_CONFIG: SchedulerConfig = {
  leaseWindowMs: PROTOCOL_LIMITS.leaseWindowSec * 1000,
  uploadedClaimTimeoutMs: 60_000,
  reviewTimeoutMs: PROTOCOL_LIMITS.reviewTimeoutSec * 1000,
  heartbeatMissTimeoutMs: PROTOCOL_LIMITS.heartbeatMissTimeoutSec * 1000,
  requestBlobTtlMs: PROTOCOL_LIMITS.requestBlobTtlSec * 1000,
  resultBlobTtlMs: PROTOCOL_LIMITS.resultBlobTtlSec * 1000,
  maxRequestBytes: MAX_ENCRYPTED_BLOB_BYTES,
};

export interface SchedulerContext {
  db: DatabaseSync;
  blobDir: string;
  notifier?: SchedulerNotifier;
  config?: Partial<SchedulerConfig>;
  now?: () => number;
}

function getConfig(ctx: SchedulerContext): SchedulerConfig {
  return { ...DEFAULT_SCHEDULER_CONFIG, ...ctx.config };
}

function currentTime(ctx: SchedulerContext, overrideNow?: number): number {
  return overrideNow ?? (ctx.now ? ctx.now() : Date.now());
}

function resolveTargetMember(db: DatabaseSync, targetPeer: string): MemberRow | undefined {
  const trimmed = targetPeer.trim();
  if (PeerIdSchema.safeParse(trimmed).success) {
    const byId = getMemberByPeerId(db, trimmed);
    if (byId) {
      return byId;
    }
  }
  try {
    const handle = normalizeHandle(trimmed);
    return getMemberByHandle(db, handle);
  } catch {
    return undefined;
  }
}

function isLenderOnline(
  notifier: SchedulerNotifier | undefined,
  gate: GateRow,
  now: number,
  heartbeatMissTimeoutMs: number,
): boolean {
  if (gate.status !== "OPEN" || gate.expires_at <= now) {
    return false;
  }
  if (notifier) {
    if (notifier.isPeerConnected(gate.peer_id)) {
      return true;
    }
    if (notifier.hasPeerDisconnectedSince?.(gate.peer_id, gate.opened_at)) {
      return false;
    }
  }
  return now - gate.last_heartbeat <= heartbeatMissTimeoutMs;
}

function releaseGateSlotSql(db: DatabaseSync, peerId: string, taskId: string, now: number): void {
  db.prepare(
    `UPDATE gates
     SET active_task_id = NULL,
         status = CASE WHEN status = 'DRAINING' THEN 'CLOSED' ELSE status END,
         last_heartbeat = ?
     WHERE peer_id = ? AND active_task_id = ?`,
  ).run(now, peerId, taskId);
}

export function openGate(
  ctx: SchedulerContext,
  peerId: string,
  rawBody: unknown,
): GateOpenResponse {
  const parsed = GateOpenRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid gate open request");
  }
  const req: GateOpenRequest = parsed.data;
  const now = currentTime(ctx);

  if (req.expires_at <= now) {
    throw new HttpError(400, "INVALID_EXPIRY", "Gate expires_at must be in the future");
  }

  const response = runImmediateTx(ctx.db, () => {
    const member = getMemberByPeerId(ctx.db, peerId);
    if (!member) {
      throw new HttpError(401, "UNKNOWN_PEER", "Unknown peer_id");
    }
    if (member.status !== "active") {
      throw new HttpError(403, "MEMBER_REVOKED", "Member access has been revoked");
    }

    const existing = getGateByPeerId(ctx.db, peerId);
    const allowWriteInt = req.allow_write ? 1 : 0;

    if (existing && existing.active_task_id !== null) {
      const activeTask = getTaskById(ctx.db, existing.active_task_id);
      if (activeTask && activeTask.mode === "workspace-write" && !req.allow_write) {
        throw new HttpError(
          409,
          "GATE_BUSY",
          "Cannot disable allow_write while a workspace-write task is active",
        );
      }
      ctx.db
        .prepare(
          `UPDATE gates
           SET status = 'OPEN',
               allow_write = ?,
               max_tasks = ?,
               max_tokens = ?,
               expires_at = ?,
               last_heartbeat = ?
           WHERE peer_id = ?`,
        )
        .run(allowWriteInt, req.max_tasks, req.max_tokens, req.expires_at, now, peerId);
    } else {
      ctx.db
        .prepare(
          `INSERT INTO gates (
            peer_id, status, allow_write, max_tasks, tasks_used,
            max_tokens, tokens_used, active_task_id, opened_at, expires_at, last_heartbeat
          ) VALUES (?, 'OPEN', ?, ?, 0, ?, 0, NULL, ?, ?, ?)
          ON CONFLICT(peer_id) DO UPDATE SET
            status = 'OPEN',
            allow_write = excluded.allow_write,
            max_tasks = excluded.max_tasks,
            tasks_used = 0,
            max_tokens = excluded.max_tokens,
            tokens_used = 0,
            active_task_id = NULL,
            opened_at = excluded.opened_at,
            expires_at = excluded.expires_at,
            last_heartbeat = excluded.last_heartbeat`,
        )
        .run(peerId, allowWriteInt, req.max_tasks, req.max_tokens, now, req.expires_at, now);
    }

    const gate = getGateByPeerId(ctx.db, peerId)!;
    return {
      peer_id: gate.peer_id,
      status: gate.status,
      allow_write: gate.allow_write === 1,
      max_tasks: gate.max_tasks,
      tasks_used: gate.tasks_used,
      max_tokens: gate.max_tokens,
      tokens_used: gate.tokens_used,
      active_task_id: gate.active_task_id,
      opened_at: gate.opened_at,
      expires_at: gate.expires_at,
      last_heartbeat: gate.last_heartbeat,
    };
  });

  ctx.notifier?.onGateAvailable?.();
  return response;
}

export function closeGate(
  ctx: SchedulerContext,
  peerId: string,
  rawBody: unknown,
): GateCloseResponse {
  const parsed = GateCloseRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid gate close request");
  }
  const req: GateCloseRequest = parsed.data;
  const now = currentTime(ctx);

  let notifyCancel: { borrowerId: string; frame: WsServerFrame } | null = null;

  const response = runImmediateTx(ctx.db, () => {
    const gate = getGateByPeerId(ctx.db, peerId);
    if (!gate) {
      return {
        peer_id: peerId,
        status: "CLOSED" as const,
        active_task_id: null,
      };
    }

    if (req.mode === "drain") {
      const nextStatus = gate.active_task_id ? "DRAINING" : "CLOSED";
      ctx.db
        .prepare("UPDATE gates SET status = ? WHERE peer_id = ?")
        .run(nextStatus, peerId);
      return {
        peer_id: peerId,
        status: nextStatus as GateCloseResponse["status"],
        active_task_id: gate.active_task_id,
      };
    }

    if (gate.active_task_id) {
      const task = getTaskById(ctx.db, gate.active_task_id);
      if (task && task.status === "ACTIVE") {
        const turn = getTurn(ctx.db, task.task_id, task.current_turn);
        if (turn && !isTerminalTurnStatus(turn.status)) {
          ctx.db
            .prepare(
              `UPDATE turns
               SET status = 'CANCELLED', error_code = 'LENDER_KILLED', completed_at = ?
               WHERE task_id = ? AND turn_index = ?`,
            )
            .run(now, task.task_id, task.current_turn);
          notifyCancel = {
            borrowerId: task.borrower_id,
            frame: {
              type: "TASK_CANCELLED",
              task_id: task.task_id,
              turn_index: turn.turn_index,
              lease_epoch: turn.lease_epoch,
              reason: "Lender closed gate with kill",
            },
          };
        }
        ctx.db
          .prepare(
            `UPDATE tasks
             SET status = 'CANCELLED', updated_at = ?, closed_at = COALESCE(closed_at, ?)
             WHERE task_id = ? AND status = 'ACTIVE'`,
          )
          .run(now, now, task.task_id);
      }
    }

    ctx.db
      .prepare("UPDATE gates SET status = 'CLOSED', active_task_id = NULL WHERE peer_id = ?")
      .run(peerId);

    return {
      peer_id: peerId,
      status: "CLOSED" as const,
      active_task_id: null,
    };
  });

  if (notifyCancel !== null) {
    const notice = notifyCancel as { borrowerId: string; frame: WsServerFrame };
    ctx.notifier?.sendToPeer(notice.borrowerId, notice.frame);
  }

  return response;
}

export function listPool(db: DatabaseSync, now: number = Date.now()): PoolResponse {
  const rows = db
    .prepare(
      `SELECT g.*, m.handle
       FROM gates g
       JOIN members m ON m.peer_id = g.peer_id
       WHERE g.status = 'OPEN' AND g.expires_at > ? AND m.status = 'active'
       ORDER BY (g.active_task_id IS NULL) DESC, g.opened_at ASC`,
    )
    .all(now) as unknown as Array<GateRow & { handle: string }>;

  const gates: PoolEntry[] = rows.map((row) => ({
    peer_id: row.peer_id,
    handle: row.handle,
    status: row.status,
    allow_write: row.allow_write === 1,
    max_tasks: row.max_tasks,
    tasks_used: row.tasks_used,
    max_tokens: row.max_tokens,
    tokens_used: row.tokens_used,
    busy: row.active_task_id !== null,
    opened_at: row.opened_at,
    expires_at: row.expires_at,
    last_heartbeat: row.last_heartbeat,
  }));

  return { gates };
}

export function leaseGate(
  ctx: SchedulerContext,
  borrowerId: string,
  rawBody: unknown,
): LeaseResponse {
  const parsed = LeaseRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid lease request");
  }
  const req: LeaseRequest = parsed.data;
  const cfg = getConfig(ctx);
  const now = currentTime(ctx);

  if (req.estimated_bytes > cfg.maxRequestBytes) {
    throw new HttpError(
      413,
      "PAYLOAD_TOO_LARGE",
      `estimated_bytes exceeds max allowed payload (${cfg.maxRequestBytes} bytes)`,
    );
  }

  return runImmediateTx(ctx.db, () => {
    const borrower = getMemberByPeerId(ctx.db, borrowerId);
    if (!borrower) {
      throw new HttpError(401, "UNKNOWN_PEER", "Unknown borrower peer_id");
    }
    if (borrower.status !== "active") {
      throw new HttpError(403, "MEMBER_REVOKED", "Member access has been revoked");
    }

    let matchedLender: MemberRow | undefined;

    if (req.target_peer !== undefined) {
      const target = resolveTargetMember(ctx.db, req.target_peer);
      if (!target) {
        throw new HttpError(404, "PEER_NOT_FOUND", `Target peer "${req.target_peer}" not found`);
      }
      if (target.peer_id === borrowerId) {
        throw new HttpError(409, "SELF_LEASE_FORBIDDEN", "Cannot lease a task to yourself");
      }
      if (target.status !== "active") {
        throw new HttpError(403, "MEMBER_REVOKED", "Target peer has been revoked");
      }
      const gate = getGateByPeerId(ctx.db, target.peer_id);
      if (!gate || gate.status !== "OPEN" || gate.expires_at <= now) {
        throw new HttpError(409, "GATE_UNAVAILABLE", "Target peer gate is not open");
      }
      if (!isLenderOnline(ctx.notifier, gate, now, cfg.heartbeatMissTimeoutMs)) {
        throw new HttpError(
          409,
          "GATE_UNAVAILABLE",
          "Target peer lender is offline or missed heartbeats",
        );
      }
      if (req.mode === "workspace-write" && gate.allow_write !== 1) {
        throw new HttpError(
          409,
          "WRITE_NOT_ALLOWED",
          "Target peer gate does not allow workspace-write mode",
        );
      }
      if (gate.active_task_id !== null) {
        throw new HttpError(409, "LENDER_BUSY", "Target peer gate is already running a task");
      }
      if (gate.tasks_used >= gate.max_tasks || gate.tokens_used >= gate.max_tokens) {
        throw new HttpError(409, "QUOTA_EXHAUSTED", "Target peer gate quota has been reached");
      }
      matchedLender = target;
    } else {
      const cutoff = now - cfg.heartbeatMissTimeoutMs;
      const candidateRows = ctx.db
        .prepare(
          `SELECT m.*
           FROM gates g
           JOIN members m ON m.peer_id = g.peer_id
           WHERE m.status = 'active'
             AND g.peer_id != ?
             AND g.status = 'OPEN'
             AND g.expires_at > ?
             AND g.last_heartbeat > ?
             AND g.active_task_id IS NULL
             AND g.tasks_used < g.max_tasks
             AND g.tokens_used < g.max_tokens
             AND (? != 'workspace-write' OR g.allow_write = 1)
           ORDER BY (g.max_tasks - g.tasks_used) DESC, g.last_heartbeat DESC, g.opened_at ASC`,
        )
        .all(borrowerId, now, cutoff, req.mode) as unknown as MemberRow[];

      const selected = candidateRows.find((candidate) => {
        const g = getGateByPeerId(ctx.db, candidate.peer_id);
        return g ? isLenderOnline(ctx.notifier, g, now, cfg.heartbeatMissTimeoutMs) : false;
      });
      if (!selected) {
        throw new HttpError(503, "NO_AVAILABLE_GATE", "No compatible open gate is currently available");
      }
      matchedLender = selected;
    }

    const taskId = `t_${randomBytes(8).toString("hex")}`;
    const leaseEpoch = nextLeaseEpoch(ctx.db);
    const leaseExpires = now + cfg.leaseWindowMs;
    const title = req.title?.trim() ? req.title.trim() : null;

    ctx.db
      .prepare(
        `INSERT INTO tasks (
          task_id, borrower_id, lender_id, mode, status, current_turn, title, created_at, updated_at
        ) VALUES (?, ?, ?, ?, 'ACTIVE', 1, ?, ?, ?)`,
      )
      .run(taskId, borrowerId, matchedLender.peer_id, req.mode, title, now, now);

    ctx.db
      .prepare(
        `INSERT INTO turns (
          task_id, turn_index, lease_epoch, lender_id, status, lease_expires, last_heartbeat, created_at
        ) VALUES (?, 1, ?, ?, 'LEASED', ?, ?, ?)`,
      )
      .run(taskId, leaseEpoch, matchedLender.peer_id, leaseExpires, now, now);

    const lockRes = ctx.db
      .prepare(
        `UPDATE gates
         SET active_task_id = ?
         WHERE peer_id = ? AND active_task_id IS NULL AND status = 'OPEN' AND expires_at > ?`,
      )
      .run(taskId, matchedLender.peer_id, now);
    if (lockRes.changes !== 1) {
      throw new HttpError(409, "LENDER_BUSY", "Failed to acquire lender gate slot");
    }

    return {
      task_id: taskId,
      turn_index: 1,
      lease_epoch: leaseEpoch,
      lease_expires_at: leaseExpires,
      mode: req.mode,
      lender: memberRowToPeerInfo(matchedLender),
    };
  });
}

export async function uploadTurnRequest(
  ctx: SchedulerContext,
  borrowerId: string,
  taskId: string,
  turnIndex: number,
  leaseEpochHeader: string | null,
  bytes: Uint8Array,
): Promise<BlobUploadResponse> {
  const cfg = getConfig(ctx);
  if (bytes.byteLength === 0) {
    throw new HttpError(400, "EMPTY_PAYLOAD", "Request blob cannot be empty");
  }
  if (bytes.byteLength > cfg.maxRequestBytes) {
    throw new HttpError(
      413,
      "PAYLOAD_TOO_LARGE",
      `Request blob exceeds max size (${cfg.maxRequestBytes} bytes)`,
    );
  }
  if (!leaseEpochHeader || !/^\d+$/.test(leaseEpochHeader)) {
    throw new HttpError(400, "INVALID_LEASE_EPOCH", "Missing or invalid x-tb-lease-epoch header");
  }
  const leaseEpoch = Number(leaseEpochHeader);
  if (!Number.isSafeInteger(leaseEpoch) || leaseEpoch <= 0) {
    throw new HttpError(400, "INVALID_LEASE_EPOCH", "Invalid x-tb-lease-epoch header");
  }

  const now = currentTime(ctx);
  const preTask = getTaskById(ctx.db, taskId);
  if (!preTask) {
    throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
  }
  if (preTask.borrower_id !== borrowerId) {
    throw new HttpError(403, "FORBIDDEN", "Only the task borrower may upload a request blob");
  }
  if (preTask.status !== "ACTIVE") {
    throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${preTask.status}`);
  }
  const preTurn = getTurn(ctx.db, taskId, turnIndex);
  if (!preTurn) {
    throw new HttpError(404, "TURN_NOT_FOUND", `Turn ${turnIndex} not found for task "${taskId}"`);
  }
  if (preTurn.lease_epoch !== leaseEpoch) {
    throw new HttpError(409, "STALE_EPOCH", "Supplied lease_epoch does not match active turn");
  }
  if (preTurn.status !== "LEASED") {
    throw new HttpError(409, "INVALID_STATE", `Turn ${turnIndex} is ${preTurn.status}, expected LEASED`);
  }
  if (preTurn.lease_expires <= now) {
    throw new HttpError(409, "LEASE_EXPIRED", "Lease upload window has expired");
  }

  const blobId = `b_${randomBytes(12).toString("hex")}`;
  const stored = await writeBlob(ctx.blobDir, blobId, bytes);
  const commitNow = currentTime(ctx);
  const expiresAt = commitNow + cfg.requestBlobTtlMs;

  let assignedNotice: { lenderId: string; frame: WsServerFrame } | null = null;

  try {
    runImmediateTx(ctx.db, () => {
      const task = getTaskById(ctx.db, taskId);
      if (!task) {
        throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
      }
      if (task.borrower_id !== borrowerId) {
        throw new HttpError(403, "FORBIDDEN", "Only the task borrower may upload a request blob");
      }
      if (task.status !== "ACTIVE") {
        throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${task.status}`);
      }
      const turn = getTurn(ctx.db, taskId, turnIndex);
      if (!turn) {
        throw new HttpError(404, "TURN_NOT_FOUND", `Turn ${turnIndex} not found`);
      }
      if (turn.lease_epoch !== leaseEpoch) {
        throw new HttpError(409, "STALE_EPOCH", "Supplied lease_epoch does not match active turn");
      }
      if (turn.status !== "LEASED") {
        throw new HttpError(409, "INVALID_STATE", `Turn ${turnIndex} is ${turn.status}, expected LEASED`);
      }
      if (turn.lease_expires <= commitNow) {
        throw new HttpError(409, "LEASE_EXPIRED", "Lease upload window has expired");
      }

      const borrower = getMemberByPeerId(ctx.db, borrowerId);
      if (!borrower || borrower.status !== "active") {
        throw new HttpError(403, "MEMBER_REVOKED", "Borrower membership is not active");
      }

      ctx.db
        .prepare(
          `INSERT INTO blobs (
            blob_id, task_id, turn_index, lease_epoch, sender_id, recipient_id,
            kind, size_bytes, storage_path, acked_at, expires_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, 'request', ?, ?, NULL, ?, ?)`,
        )
        .run(
          blobId,
          taskId,
          turnIndex,
          leaseEpoch,
          borrowerId,
          turn.lender_id,
          stored.sizeBytes,
          stored.storagePath,
          expiresAt,
          commitNow,
        );

      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'UPLOADED', request_blob = ?, last_heartbeat = ?
           WHERE task_id = ? AND turn_index = ?`,
        )
        .run(blobId, commitNow, taskId, turnIndex);

      ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(commitNow, taskId);

      assignedNotice = {
        lenderId: turn.lender_id,
        frame: {
          type: "TASK_ASSIGNED",
          task_id: taskId,
          turn_index: turnIndex,
          lease_epoch: leaseEpoch,
          mode: task.mode,
          blob_id: blobId,
          borrower_id: borrower.peer_id,
          borrower_handle: borrower.handle,
          lease_expires_at: turn.lease_expires,
        },
      };
    });
  } catch (err) {
    await unlinkBlob(ctx.blobDir, stored.storagePath).catch(() => {
      // Ignore cleanup errors
    });
    throw err;
  }

  if (assignedNotice !== null) {
    const notice = assignedNotice as { lenderId: string; frame: WsServerFrame };
    ctx.notifier?.sendToPeer(notice.lenderId, notice.frame);
  }

  return {
    blob_id: blobId,
    expires_at: expiresAt,
  };
}

export async function downloadBlob(
  ctx: SchedulerContext,
  peerId: string,
  blobId: string,
): Promise<Buffer> {
  const now = currentTime(ctx);
  const blob = getBlobById(ctx.db, blobId);
  if (!blob) {
    throw new HttpError(404, "BLOB_NOT_FOUND", `Blob "${blobId}" not found`);
  }
  if (blob.sender_id !== peerId && blob.recipient_id !== peerId) {
    throw new HttpError(403, "FORBIDDEN", "Not authorized to download this blob");
  }
  if (blob.acked_at !== null || blob.expires_at <= now) {
    throw new HttpError(404, "BLOB_NOT_FOUND", `Blob "${blobId}" has already been burned or expired`);
  }

  const data = await readBlob(ctx.blobDir, blob.storage_path);
  if (!data) {
    throw new HttpError(404, "BLOB_NOT_FOUND", `Blob "${blobId}" is no longer on disk`);
  }
  return data;
}

export async function ackBlob(
  ctx: SchedulerContext,
  peerId: string,
  blobId: string,
): Promise<BlobAckResponse> {
  const now = currentTime(ctx);

  const result = runImmediateTx(ctx.db, () => {
    const blob = getBlobById(ctx.db, blobId);
    if (!blob) {
      throw new HttpError(404, "BLOB_NOT_FOUND", `Blob "${blobId}" not found`);
    }
    if (blob.recipient_id !== peerId) {
      throw new HttpError(403, "FORBIDDEN", "Only the blob recipient may ACK and burn it");
    }
    if (blob.acked_at !== null) {
      return {
        storagePath: blob.storage_path,
        expired: false,
      };
    }
    if (blob.expires_at <= now) {
      return {
        storagePath: blob.storage_path,
        expired: true,
      };
    }

    ctx.db.prepare("UPDATE blobs SET acked_at = ? WHERE blob_id = ?").run(now, blobId);

    if (blob.kind === "result") {
      const turn = getTurn(ctx.db, blob.task_id, blob.turn_index);
      if (turn && turn.status === "RESULT_READY" && turn.lease_epoch === blob.lease_epoch) {
        ctx.db
          .prepare("UPDATE turns SET status = 'TURN_COMPLETED' WHERE task_id = ? AND turn_index = ?")
          .run(blob.task_id, blob.turn_index);
        ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, blob.task_id);
      }
    }

    return {
      storagePath: blob.storage_path,
      expired: false,
    };
  });

  await unlinkBlob(ctx.blobDir, result.storagePath);

  if (result.expired) {
    throw new HttpError(404, "BLOB_NOT_FOUND", `Blob "${blobId}" has expired`);
  }

  return { acked: true, burned: true };
}

export function markTurnPendingReview(
  ctx: SchedulerContext,
  lenderId: string,
  taskId: string,
  turnIndex: number,
  rawBody: unknown,
): { task_id: string; turn_index: number; lease_epoch: number; review_expires_at: number } {
  const parsed = PendingReviewBodySchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid pending-review body");
  }
  const body = parsed.data;
  const cfg = getConfig(ctx);
  const now = currentTime(ctx);

  let notifyBorrower: { borrowerId: string; frame: WsServerFrame } | null = null;

  const out = runImmediateTx(ctx.db, () => {
    const task = getTaskById(ctx.db, taskId);
    if (!task) {
      throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
    }
    if (task.status !== "ACTIVE") {
      throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${task.status}`);
    }
    const turn = getTurn(ctx.db, taskId, turnIndex);
    if (!turn) {
      throw new HttpError(404, "TURN_NOT_FOUND", `Turn ${turnIndex} not found`);
    }
    if (turn.lender_id !== lenderId) {
      throw new HttpError(403, "FORBIDDEN", "Only the assigned lender can mark turn pending review");
    }
    if (turn.lease_epoch !== body.lease_epoch) {
      throw new HttpError(409, "STALE_EPOCH", "Supplied lease_epoch does not match active turn");
    }

    const maxExpiresAt = now + cfg.reviewTimeoutMs;
    const reviewExpiresAt =
      body.review_expires_at !== undefined
        ? Math.min(body.review_expires_at, maxExpiresAt)
        : maxExpiresAt;

    if (reviewExpiresAt <= now) {
      throw new HttpError(400, "INVALID_EXPIRY", "review_expires_at must be in the future");
    }

    if (turn.status === "PENDING_REVIEW") {
      return {
        task_id: taskId,
        turn_index: turnIndex,
        lease_epoch: turn.lease_epoch,
        review_expires_at: turn.review_expires ?? reviewExpiresAt,
      };
    }

    if (turn.status !== "UPLOADED") {
      throw new HttpError(
        409,
        "INVALID_STATE",
        `Turn ${turnIndex} is ${turn.status}, expected UPLOADED`,
      );
    }

    ctx.db
      .prepare(
        `UPDATE turns
         SET status = 'PENDING_REVIEW', review_expires = ?, last_heartbeat = ?
         WHERE task_id = ? AND turn_index = ?`,
      )
      .run(reviewExpiresAt, now, taskId, turnIndex);

    ctx.db.prepare("UPDATE gates SET last_heartbeat = ? WHERE peer_id = ?").run(now, lenderId);
    ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, taskId);

    notifyBorrower = {
      borrowerId: task.borrower_id,
      frame: {
        type: "TURN_PENDING_REVIEW",
        task_id: taskId,
        turn_index: turnIndex,
        lease_epoch: turn.lease_epoch,
        review_expires_at: reviewExpiresAt,
      },
    };

    return {
      task_id: taskId,
      turn_index: turnIndex,
      lease_epoch: turn.lease_epoch,
      review_expires_at: reviewExpiresAt,
    };
  });

  if (notifyBorrower !== null) {
    const notice = notifyBorrower as { borrowerId: string; frame: WsServerFrame };
    ctx.notifier?.sendToPeer(notice.borrowerId, notice.frame);
  }

  return out;
}

export function applyDecision(
  ctx: SchedulerContext,
  lenderId: string,
  taskId: string,
  turnIndex: number,
  rawBody: unknown,
): DecisionResponse {
  const parsed = DecisionRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid decision request");
  }
  const req: DecisionRequest = parsed.data;
  const now = currentTime(ctx);

  let notifyFrame: { peerId: string; frame: WsServerFrame } | null = null;
  let releaseGateEvent = false;
  let committedReviewExpiry = false;

  const outcome = runImmediateTx(ctx.db, (): DecisionResponse | null => {
    const task = getTaskById(ctx.db, taskId);
    if (!task) {
      throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
    }
    const turn = getTurn(ctx.db, taskId, turnIndex);
    if (!turn) {
      throw new HttpError(404, "TURN_NOT_FOUND", `Turn ${turnIndex} not found`);
    }
    if (turn.lender_id !== lenderId) {
      throw new HttpError(403, "FORBIDDEN", "Only the assigned lender may decide on this turn");
    }
    if (task.status !== "ACTIVE") {
      throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${task.status}`);
    }
    if (turn.lease_epoch !== req.lease_epoch) {
      throw new HttpError(409, "STALE_EPOCH", "Supplied lease_epoch does not match active turn");
    }

    if (turn.status === "REVIEW_EXPIRED") {
      throw new HttpError(409, "REVIEW_EXPIRED", "Review window has expired");
    }

    if (turn.status === "PENDING_REVIEW" && turn.review_expires !== null && turn.review_expires <= now) {
      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'REVIEW_EXPIRED', completed_at = ?
           WHERE task_id = ? AND turn_index = ?`,
        )
        .run(now, taskId, turnIndex);
      releaseGateSlotSql(ctx.db, lenderId, taskId, now);
      ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, taskId);
      committedReviewExpiry = true;
      releaseGateEvent = true;
      notifyFrame = {
        peerId: task.borrower_id,
        frame: {
          type: "TURN_REJECTED",
          task_id: taskId,
          turn_index: turnIndex,
          lease_epoch: turn.lease_epoch,
          status: "REVIEW_EXPIRED",
        },
      };
      return null;
    }

    if (
      turn.status !== "PENDING_REVIEW" &&
      !(req.decision === "reject" && turn.status === "UPLOADED")
    ) {
      throw new HttpError(
        409,
        "INVALID_STATE",
        `Turn ${turnIndex} is ${turn.status}, expected PENDING_REVIEW`,
      );
    }

    const gate = getGateByPeerId(ctx.db, lenderId);

    if (req.decision === "approve") {
      if (!gate || gate.active_task_id !== taskId) {
        throw new HttpError(409, "GATE_NOT_LOCKED", "Lender gate slot is not locked for this task");
      }

      const priorApprovedRow = ctx.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM turns
           WHERE task_id = ? AND lender_id = ? AND turn_index < ?
             AND status IN ('APPROVED', 'RUNNING', 'RESULT_READY', 'TURN_COMPLETED')`,
        )
        .get(taskId, lenderId, turnIndex) as { cnt: number };

      const tasksIncrement = turnIndex === 1 || priorApprovedRow.cnt === 0 ? 1 : 0;

      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'APPROVED', last_heartbeat = ?
           WHERE task_id = ? AND turn_index = ?`,
        )
        .run(now, taskId, turnIndex);

      ctx.db
        .prepare(
          `UPDATE gates
           SET tasks_used = tasks_used + ?, last_heartbeat = ?
           WHERE peer_id = ?`,
        )
        .run(tasksIncrement, now, lenderId);

      ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, taskId);

      return {
        task_id: taskId,
        turn_index: turnIndex,
        lease_epoch: turn.lease_epoch,
        status: "APPROVED",
        tasks_used: gate.tasks_used + tasksIncrement,
      };
    }

    ctx.db
      .prepare(
        `UPDATE turns
         SET status = 'REJECTED', error_code = ?, completed_at = ?
         WHERE task_id = ? AND turn_index = ?`,
      )
      .run(req.reason_code ?? null, now, taskId, turnIndex);

    releaseGateSlotSql(ctx.db, lenderId, taskId, now);
    ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, taskId);
    releaseGateEvent = true;

    notifyFrame = {
      peerId: task.borrower_id,
      frame: {
        type: "TURN_REJECTED",
        task_id: taskId,
        turn_index: turnIndex,
        lease_epoch: turn.lease_epoch,
        status: "REJECTED",
        ...(req.reason_code ? { reason_code: req.reason_code } : {}),
      },
    };

    return {
      task_id: taskId,
      turn_index: turnIndex,
      lease_epoch: turn.lease_epoch,
      status: "REJECTED",
      tasks_used: gate?.tasks_used ?? 0,
    };
  });

  if (notifyFrame !== null) {
    const notice = notifyFrame as { peerId: string; frame: WsServerFrame };
    ctx.notifier?.sendToPeer(notice.peerId, notice.frame);
  }
  if (releaseGateEvent) {
    ctx.notifier?.onGateAvailable?.();
  }
  if (committedReviewExpiry || outcome === null) {
    throw new HttpError(409, "REVIEW_EXPIRED", "Review window expired before approval");
  }

  return outcome;
}

export async function recordTurnResult(
  ctx: SchedulerContext,
  lenderId: string,
  taskId: string,
  turnIndex: number,
  rawBody: unknown,
): Promise<TurnResultUploadResponse> {
  const parsed = ResultUploadBodySchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid result payload");
  }
  const body = parsed.data;
  const cfg = getConfig(ctx);

  if (body.status === "succeeded" && !body.usage) {
    throw new HttpError(400, "INVALID_REQUEST", "usage is required when status is succeeded");
  }
  if (body.status === "succeeded" && body.encrypted_blob_b64 === undefined) {
    throw new HttpError(
      400,
      "INVALID_REQUEST",
      "encrypted_blob_b64 is required when status is succeeded",
    );
  }
  if (body.usage && body.usage.cached_input_tokens > body.usage.input_tokens) {
    throw new HttpError(
      400,
      "INVALID_REQUEST",
      "cached_input_tokens cannot exceed input_tokens",
    );
  }

  let blobBytes: Buffer | null = null;
  if (body.encrypted_blob_b64 !== undefined) {
    blobBytes = Buffer.from(body.encrypted_blob_b64, "base64");
    if (blobBytes.byteLength === 0) {
      throw new HttpError(400, "EMPTY_PAYLOAD", "Decoded encrypted_blob_b64 cannot be empty");
    }
    if (blobBytes.byteLength > cfg.maxRequestBytes) {
      throw new HttpError(
        413,
        "PAYLOAD_TOO_LARGE",
        `Decoded result blob exceeds max size (${cfg.maxRequestBytes} bytes)`,
      );
    }
  }

  const preTask = getTaskById(ctx.db, taskId);
  if (!preTask) {
    throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
  }
  const preTurn = getTurn(ctx.db, taskId, turnIndex);
  if (!preTurn) {
    throw new HttpError(404, "TURN_NOT_FOUND", `Turn ${turnIndex} not found`);
  }
  if (preTurn.lender_id !== lenderId) {
    throw new HttpError(403, "FORBIDDEN", "Only the assigned lender may upload turn results");
  }
  if (preTurn.lease_epoch !== body.lease_epoch) {
    throw new HttpError(409, "STALE_EPOCH", "Supplied lease_epoch does not match active turn");
  }

  const preExistingResponse = checkIdempotentResult(ctx.db, preTask, preTurn, body.status);
  if (preExistingResponse) {
    return preExistingResponse;
  }

  if (preTask.status !== "ACTIVE") {
    throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${preTask.status}`);
  }
  if (preTurn.status !== "APPROVED" && preTurn.status !== "RUNNING") {
    throw new HttpError(
      409,
      "INVALID_STATE",
      `Turn ${turnIndex} is ${preTurn.status}, expected APPROVED or RUNNING`,
    );
  }

  let storedBlob: { blobId: string; storagePath: string; sizeBytes: number } | null = null;
  if (blobBytes) {
    const blobId = `b_${randomBytes(12).toString("hex")}`;
    const written = await writeBlob(ctx.blobDir, blobId, blobBytes);
    storedBlob = {
      blobId,
      storagePath: written.storagePath,
      sizeBytes: written.sizeBytes,
    };
  }

  const now = currentTime(ctx);
  let notifyBorrower: { borrowerId: string; frame: WsServerFrame } | null = null;
  let duplicateIdempotent = false;
  let slotReleased = false;

  let response: TurnResultUploadResponse;
  try {
    response = runImmediateTx(ctx.db, () => {
      const task = getTaskById(ctx.db, taskId);
      if (!task) {
        throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
      }
      const turn = getTurn(ctx.db, taskId, turnIndex);
      if (!turn) {
        throw new HttpError(404, "TURN_NOT_FOUND", `Turn ${turnIndex} not found`);
      }
      if (turn.lender_id !== lenderId) {
        throw new HttpError(403, "FORBIDDEN", "Only the assigned lender may upload turn results");
      }
      if (turn.lease_epoch !== body.lease_epoch) {
        throw new HttpError(409, "STALE_EPOCH", "Supplied lease_epoch does not match active turn");
      }

      const existingResponse = checkIdempotentResult(ctx.db, task, turn, body.status);
      if (existingResponse) {
        duplicateIdempotent = true;
        return existingResponse;
      }

      if (task.status !== "ACTIVE") {
        throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${task.status}`);
      }
      if (turn.status !== "APPROVED" && turn.status !== "RUNNING") {
        throw new HttpError(
          409,
          "INVALID_STATE",
          `Turn ${turnIndex} is ${turn.status}, expected APPROVED or RUNNING`,
        );
      }

      const nextStatus =
        body.status === "succeeded"
          ? "RESULT_READY"
          : body.status === "failed"
            ? "FAILED"
            : "CANCELLED";

      let resultBlobId: string | null = null;
      if (storedBlob) {
        resultBlobId = storedBlob.blobId;
        ctx.db
          .prepare(
            `INSERT INTO blobs (
              blob_id, task_id, turn_index, lease_epoch, sender_id, recipient_id,
              kind, size_bytes, storage_path, acked_at, expires_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, 'result', ?, ?, NULL, ?, ?)`,
          )
          .run(
            storedBlob.blobId,
            taskId,
            turnIndex,
            turn.lease_epoch,
            lenderId,
            task.borrower_id,
            storedBlob.sizeBytes,
            storedBlob.storagePath,
            now + cfg.resultBlobTtlMs,
            now,
          );
      }

      const inputTokens = body.usage?.input_tokens ?? 0;
      const cachedTokens = body.usage?.cached_input_tokens ?? 0;
      const outputTokens = body.usage?.output_tokens ?? 0;
      const deltaTokens = body.usage ? inputTokens + outputTokens : 0;

      let pointsRecorded: number | null = null;
      if (body.status === "succeeded" && body.usage) {
        const ledgerRow = insertLedgerEntry(ctx.db, {
          entryId: `led_${randomBytes(8).toString("hex")}`,
          taskId,
          turnIndex,
          borrowerId: task.borrower_id,
          lenderId,
          mode: task.mode,
          usage: body.usage,
          durationMs: body.duration_ms,
          recordedAt: now,
        });
        pointsRecorded = ledgerRow.points;
      }

      ctx.db
        .prepare(
          `UPDATE turns
           SET status = ?,
               result_blob = ?,
               input_tokens = ?,
               cached_tokens = ?,
               output_tokens = ?,
               duration_ms = ?,
               error_code = ?,
               completed_at = ?
           WHERE task_id = ? AND turn_index = ?`,
        )
        .run(
          nextStatus,
          resultBlobId,
          inputTokens,
          cachedTokens,
          outputTokens,
          body.duration_ms,
          body.error_code ?? null,
          now,
          taskId,
          turnIndex,
        );

      ctx.db
        .prepare(
          `UPDATE gates
           SET active_task_id = CASE WHEN active_task_id = ? THEN NULL ELSE active_task_id END,
               status = CASE WHEN active_task_id = ? AND status = 'DRAINING' THEN 'CLOSED' ELSE status END,
               tokens_used = tokens_used + ?,
               last_heartbeat = ?
           WHERE peer_id = ?`,
        )
        .run(taskId, taskId, deltaTokens, now, lenderId);

      ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, taskId);
      slotReleased = true;

      if (nextStatus === "RESULT_READY" || (nextStatus === "FAILED" && resultBlobId !== null)) {
        notifyBorrower = {
          borrowerId: task.borrower_id,
          frame: {
            type: "RESULT_READY",
            task_id: taskId,
            turn_index: turnIndex,
            lease_epoch: turn.lease_epoch,
            result_blob_id: resultBlobId,
            status: body.status,
          },
        };
      }

      return {
        task_id: taskId,
        turn_index: turnIndex,
        lease_epoch: turn.lease_epoch,
        status: nextStatus,
        result_blob_id: resultBlobId,
        points_recorded: pointsRecorded,
      };
    });
  } catch (err) {
    if (storedBlob) {
      await unlinkBlob(ctx.blobDir, storedBlob.storagePath).catch(() => {
        // Ignore cleanup errors
      });
    }
    throw err;
  }

  if (duplicateIdempotent && storedBlob) {
    await unlinkBlob(ctx.blobDir, storedBlob.storagePath).catch(() => {
      // Ignore cleanup errors
    });
  }

  if (notifyBorrower !== null) {
    const notice = notifyBorrower as { borrowerId: string; frame: WsServerFrame };
    ctx.notifier?.sendToPeer(notice.borrowerId, notice.frame);
  }
  if (slotReleased) {
    ctx.notifier?.onGateAvailable?.();
  }

  return response;
}

function checkIdempotentResult(
  db: DatabaseSync,
  _task: TaskRow,
  turn: TurnRow,
  requestedStatus: "succeeded" | "failed" | "cancelled",
): TurnResultUploadResponse | null {
  const matchesSucceeded =
    requestedStatus === "succeeded" &&
    (turn.status === "RESULT_READY" || turn.status === "TURN_COMPLETED");
  const matchesFailed = requestedStatus === "failed" && turn.status === "FAILED";
  const matchesCancelled = requestedStatus === "cancelled" && turn.status === "CANCELLED";

  if (!matchesSucceeded && !matchesFailed && !matchesCancelled) {
    return null;
  }

  const ledger = matchesSucceeded
    ? getLedgerEntryByTurn(db, turn.task_id, turn.turn_index)
    : undefined;

  return {
    task_id: turn.task_id,
    turn_index: turn.turn_index,
    lease_epoch: turn.lease_epoch,
    status: turn.status,
    result_blob_id: turn.result_blob,
    points_recorded: ledger ? ledger.points : null,
  };
}

export function followupLease(
  ctx: SchedulerContext,
  borrowerId: string,
  taskId: string,
  rawBody: unknown,
): FollowupResponse {
  const parsed = FollowupRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid followup request");
  }
  const req: FollowupRequest = parsed.data;
  const cfg = getConfig(ctx);
  const now = currentTime(ctx);

  if (req.estimated_bytes > cfg.maxRequestBytes) {
    throw new HttpError(
      413,
      "PAYLOAD_TOO_LARGE",
      `estimated_bytes exceeds max allowed payload (${cfg.maxRequestBytes} bytes)`,
    );
  }

  return runImmediateTx(ctx.db, () => {
    const task = getTaskById(ctx.db, taskId);
    if (!task) {
      throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
    }
    if (task.borrower_id !== borrowerId) {
      throw new HttpError(403, "FORBIDDEN", "Only the task borrower may request a follow-up");
    }
    if (task.status !== "ACTIVE") {
      throw new HttpError(409, "TASK_NOT_ACTIVE", `Task "${taskId}" is ${task.status}`);
    }

    const currentTurn = getTurn(ctx.db, taskId, task.current_turn);
    if (!currentTurn) {
      throw new HttpError(500, "MISSING_TURN", "Current turn metadata missing");
    }
    if (
      currentTurn.status === "MATCHING" ||
      currentTurn.status === "LEASED" ||
      currentTurn.status === "UPLOADED" ||
      currentTurn.status === "PENDING_REVIEW" ||
      currentTurn.status === "APPROVED" ||
      currentTurn.status === "RUNNING"
    ) {
      throw new HttpError(
        409,
        "TURN_IN_PROGRESS",
        `Current turn ${currentTurn.turn_index} is still ${currentTurn.status}`,
      );
    }

    const findCompatibleCandidates = (excludePeerId?: string): PeerInfo[] => {
      const cutoff = now - cfg.heartbeatMissTimeoutMs;
      const rows = ctx.db
        .prepare(
          `SELECT m.*
           FROM gates g
           JOIN members m ON m.peer_id = g.peer_id
           WHERE m.status = 'active'
             AND g.peer_id != ?
             AND g.peer_id != COALESCE(?, '')
             AND g.status = 'OPEN'
             AND g.expires_at > ?
             AND g.last_heartbeat > ?
             AND g.active_task_id IS NULL
             AND g.tasks_used < g.max_tasks
             AND g.tokens_used < g.max_tokens
             AND (? != 'workspace-write' OR g.allow_write = 1)
           ORDER BY (g.max_tasks - g.tasks_used) DESC, g.opened_at ASC`,
        )
        .all(borrowerId, excludePeerId ?? null, now, cutoff, task.mode) as unknown as MemberRow[];
      return rows
        .filter((candidate) => {
          const g = getGateByPeerId(ctx.db, candidate.peer_id);
          return g ? isLenderOnline(ctx.notifier, g, now, cfg.heartbeatMissTimeoutMs) : false;
        })
        .map(memberRowToPeerInfo);
    };

    let explicitTargetMember: MemberRow | undefined;
    if (req.target_peer !== undefined) {
      explicitTargetMember = resolveTargetMember(ctx.db, req.target_peer);
      if (!explicitTargetMember) {
        throw new HttpError(404, "PEER_NOT_FOUND", `Target peer "${req.target_peer}" not found`);
      }
      if (explicitTargetMember.peer_id === borrowerId) {
        throw new HttpError(409, "SELF_LEASE_FORBIDDEN", "Cannot lease a task to yourself");
      }
      if (explicitTargetMember.status !== "active") {
        throw new HttpError(403, "MEMBER_REVOKED", "Target peer has been revoked");
      }
    }

    const wantOriginalLender =
      explicitTargetMember === undefined || explicitTargetMember.peer_id === task.lender_id;

    if (wantOriginalLender) {
      const origMember = getMemberByPeerId(ctx.db, task.lender_id);
      const origGate = getGateByPeerId(ctx.db, task.lender_id);

      let unavailabilityReason: string | null = null;
      if (!origMember || origMember.status !== "active") {
        unavailabilityReason = "Original lender is no longer active";
      } else if (currentTurn.status === "INTERRUPTED") {
        unavailabilityReason = "Previous turn was interrupted; explicit confirmation required";
      } else if (!origGate || origGate.status !== "OPEN" || origGate.expires_at <= now) {
        unavailabilityReason = "Original lender gate is closed or expired";
      } else if (origGate.active_task_id !== null) {
        unavailabilityReason = "Original lender gate is busy";
      } else if (origGate.tasks_used > origGate.max_tasks || origGate.tokens_used >= origGate.max_tokens) {
        unavailabilityReason = "Original lender gate quota exhausted";
      } else if (task.mode === "workspace-write" && origGate.allow_write !== 1) {
        unavailabilityReason = "Original lender gate does not allow workspace-write";
      } else if (!isLenderOnline(ctx.notifier, origGate, now, cfg.heartbeatMissTimeoutMs)) {
        unavailabilityReason = "Original lender is offline or missed heartbeats";
      }

      if (unavailabilityReason !== null) {
        return {
          status: "REROUTE_CONFIRM_REQUIRED",
          reason: unavailabilityReason,
          original_lender_id: task.lender_id,
          candidates: findCompatibleCandidates(task.lender_id),
        };
      }

      const nextTurnIndex = task.current_turn + 1;
      const leaseEpoch = nextLeaseEpoch(ctx.db);
      const leaseExpires = now + cfg.leaseWindowMs;

      ctx.db
        .prepare(
          `INSERT INTO turns (
            task_id, turn_index, lease_epoch, lender_id, status, lease_expires, last_heartbeat, created_at
          ) VALUES (?, ?, ?, ?, 'LEASED', ?, ?, ?)`,
        )
        .run(taskId, nextTurnIndex, leaseEpoch, origMember!.peer_id, leaseExpires, now, now);

      ctx.db
        .prepare("UPDATE tasks SET current_turn = ?, updated_at = ? WHERE task_id = ?")
        .run(nextTurnIndex, now, taskId);

      const lockRes = ctx.db
        .prepare(
          `UPDATE gates
           SET active_task_id = ?
           WHERE peer_id = ? AND active_task_id IS NULL AND status = 'OPEN' AND expires_at > ?`,
        )
        .run(taskId, origMember!.peer_id, now);
      if (lockRes.changes !== 1) {
        throw new HttpError(409, "LENDER_BUSY", "Failed to acquire original lender gate slot");
      }

      return {
        status: "LEASED",
        task_id: taskId,
        turn_index: nextTurnIndex,
        lease_epoch: leaseEpoch,
        lease_expires_at: leaseExpires,
        mode: task.mode,
        lender: memberRowToPeerInfo(origMember!),
      };
    }

    const rerouteGate = getGateByPeerId(ctx.db, explicitTargetMember!.peer_id);
    if (!rerouteGate || rerouteGate.status !== "OPEN" || rerouteGate.expires_at <= now) {
      throw new HttpError(409, "GATE_UNAVAILABLE", "Selected reroute peer gate is not open");
    }
    if (!isLenderOnline(ctx.notifier, rerouteGate, now, cfg.heartbeatMissTimeoutMs)) {
      throw new HttpError(
        409,
        "GATE_UNAVAILABLE",
        "Selected reroute peer lender is offline or missed heartbeats",
      );
    }
    if (task.mode === "workspace-write" && rerouteGate.allow_write !== 1) {
      throw new HttpError(
        409,
        "WRITE_NOT_ALLOWED",
        "Selected reroute peer gate does not allow workspace-write",
      );
    }
    if (rerouteGate.active_task_id !== null) {
      throw new HttpError(409, "LENDER_BUSY", "Selected reroute peer gate is busy");
    }
    if (rerouteGate.tasks_used >= rerouteGate.max_tasks || rerouteGate.tokens_used >= rerouteGate.max_tokens) {
      throw new HttpError(409, "QUOTA_EXHAUSTED", "Selected reroute peer gate quota exhausted");
    }

    const nextTurnIndex = task.current_turn + 1;
    const leaseEpoch = nextLeaseEpoch(ctx.db);
    const leaseExpires = now + cfg.leaseWindowMs;

    ctx.db
      .prepare(
        `INSERT INTO turns (
          task_id, turn_index, lease_epoch, lender_id, status, lease_expires, last_heartbeat, created_at
        ) VALUES (?, ?, ?, ?, 'LEASED', ?, ?, ?)`,
      )
      .run(taskId, nextTurnIndex, leaseEpoch, explicitTargetMember!.peer_id, leaseExpires, now, now);

    ctx.db
      .prepare("UPDATE tasks SET lender_id = ?, current_turn = ?, updated_at = ? WHERE task_id = ?")
      .run(explicitTargetMember!.peer_id, nextTurnIndex, now, taskId);

    const lockRes = ctx.db
      .prepare(
        `UPDATE gates
         SET active_task_id = ?
         WHERE peer_id = ? AND active_task_id IS NULL AND status = 'OPEN' AND expires_at > ?`,
      )
      .run(taskId, explicitTargetMember!.peer_id, now);
    if (lockRes.changes !== 1) {
      throw new HttpError(409, "LENDER_BUSY", "Failed to acquire reroute lender gate slot");
    }

    return {
      status: "LEASED",
      task_id: taskId,
      turn_index: nextTurnIndex,
      lease_epoch: leaseEpoch,
      lease_expires_at: leaseExpires,
      mode: task.mode,
      lender: memberRowToPeerInfo(explicitTargetMember!),
    };
  });
}

export function getTaskDetail(
  db: DatabaseSync,
  peerId: string,
  taskId: string,
): TaskDetailResponse {
  const task = getTaskById(db, taskId);
  if (!task) {
    throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
  }
  const turns = listTurnsForTask(db, taskId);
  const authorized =
    task.borrower_id === peerId ||
    task.lender_id === peerId ||
    turns.some((turn) => turn.lender_id === peerId);
  if (!authorized) {
    throw new HttpError(403, "FORBIDDEN", "Not authorized to view this task");
  }

  const borrower = getMemberByPeerId(db, task.borrower_id);
  const lender = getMemberByPeerId(db, task.lender_id);
  const latestTurn = turns.find((t) => t.turn_index === task.current_turn);

  const memberHandles = new Map<string, string>();
  if (borrower) memberHandles.set(borrower.peer_id, borrower.handle);
  if (lender) memberHandles.set(lender.peer_id, lender.handle);
  for (const turn of turns) {
    if (!memberHandles.has(turn.lender_id)) {
      const m = getMemberByPeerId(db, turn.lender_id);
      if (m) memberHandles.set(m.peer_id, m.handle);
    }
  }

  return {
    task: {
      task_id: task.task_id,
      borrower_id: task.borrower_id,
      borrower_handle: borrower?.handle,
      lender_id: task.lender_id,
      lender_handle: lender?.handle,
      mode: task.mode,
      status: task.status,
      current_turn: task.current_turn,
      current_turn_status: latestTurn?.status,
      title: task.title,
      created_at: task.created_at,
      updated_at: task.updated_at,
      closed_at: task.closed_at,
    },
    turns: turns.map((t) => turnRowToSummary(t, memberHandles.get(t.lender_id))),
    lender: lender ? memberRowToPeerInfo(lender) : undefined,
    borrower: borrower ? memberRowToPeerInfo(borrower) : undefined,
  };
}

export function cancelTask(
  ctx: SchedulerContext,
  peerId: string,
  taskId: string,
): TaskCancelResponse {
  const now = currentTime(ctx);
  const notifications: Array<{ peerId: string; frame: WsServerFrame }> = [];
  let slotReleased = false;

  const response = runImmediateTx(ctx.db, () => {
    const task = getTaskById(ctx.db, taskId);
    if (!task) {
      throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
    }
    const turn = getTurn(ctx.db, taskId, task.current_turn);
    const authorized =
      task.borrower_id === peerId ||
      task.lender_id === peerId ||
      turn?.lender_id === peerId;
    if (!authorized) {
      throw new HttpError(403, "FORBIDDEN", "Not authorized to cancel this task");
    }

    if (isTerminalTaskStatus(task.status)) {
      if (task.status === "CANCELLED") {
        return {
          task_id: task.task_id,
          status: task.status,
          cancelled_turn: turn ? turn.turn_index : null,
          turn_status: turn ? turn.status : null,
        };
      }
      throw new HttpError(409, "TASK_ALREADY_TERMINAL", `Task "${taskId}" is already ${task.status}`);
    }

    let cancelledTurn: number | null = null;
    let nextTurnStatus = turn?.status ?? null;

    if (turn && !isTerminalTurnStatus(turn.status)) {
      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'CANCELLED', error_code = 'CANCELLED', completed_at = ?
           WHERE task_id = ? AND turn_index = ?`,
        )
        .run(now, taskId, turn.turn_index);
      cancelledTurn = turn.turn_index;
      nextTurnStatus = "CANCELLED";

      const gate = getGateByPeerId(ctx.db, turn.lender_id);
      if (gate && gate.active_task_id === taskId) {
        releaseGateSlotSql(ctx.db, turn.lender_id, taskId, now);
        slotReleased = true;
      }

      const frame: WsServerFrame = {
        type: "TASK_CANCELLED",
        task_id: taskId,
        turn_index: turn.turn_index,
        lease_epoch: turn.lease_epoch,
        reason: "Cancelled by participant",
      };
      if (peerId !== task.borrower_id) {
        notifications.push({ peerId: task.borrower_id, frame });
      }
      if (peerId !== turn.lender_id) {
        notifications.push({ peerId: turn.lender_id, frame });
      }
    }

    ctx.db
      .prepare(
        `UPDATE tasks
         SET status = 'CANCELLED', updated_at = ?, closed_at = COALESCE(closed_at, ?)
         WHERE task_id = ?`,
      )
      .run(now, now, taskId);

    return {
      task_id: taskId,
      status: "CANCELLED" as const,
      cancelled_turn: cancelledTurn,
      turn_status: nextTurnStatus,
    };
  });

  for (const note of notifications) {
    ctx.notifier?.sendToPeer(note.peerId, note.frame);
  }
  if (slotReleased) {
    ctx.notifier?.onGateAvailable?.();
  }

  return response;
}

export function closeTask(
  ctx: SchedulerContext,
  peerId: string,
  taskId: string,
): CloseTaskResponse {
  const now = currentTime(ctx);
  let notifyLenders: string[] = [];

  const response = runImmediateTx(ctx.db, () => {
    const task = getTaskById(ctx.db, taskId);
    if (!task) {
      throw new HttpError(404, "TASK_NOT_FOUND", `Task "${taskId}" not found`);
    }
    if (task.borrower_id !== peerId) {
      throw new HttpError(403, "FORBIDDEN", "Only the task borrower may close a task");
    }
    if (task.status === "CLOSED") {
      return {
        task_id: taskId,
        status: "CLOSED" as const,
        closed_at: task.closed_at ?? now,
      };
    }
    if (task.status !== "ACTIVE") {
      throw new HttpError(409, "TASK_ALREADY_TERMINAL", `Task "${taskId}" is ${task.status}`);
    }

    const turn = getTurn(ctx.db, taskId, task.current_turn);
    if (
      turn &&
      (turn.status === "MATCHING" ||
        turn.status === "LEASED" ||
        turn.status === "UPLOADED" ||
        turn.status === "PENDING_REVIEW" ||
        turn.status === "APPROVED" ||
        turn.status === "RUNNING")
    ) {
      throw new HttpError(
        409,
        "TURN_IN_PROGRESS",
        `Turn ${turn.turn_index} is ${turn.status}; cancel task instead of closing`,
      );
    }

    ctx.db
      .prepare(
        `UPDATE tasks
         SET status = 'CLOSED', updated_at = ?, closed_at = ?
         WHERE task_id = ?`,
      )
      .run(now, now, taskId);

    const turns = listTurnsForTask(ctx.db, taskId);
    notifyLenders = Array.from(new Set(turns.map((t) => t.lender_id)));

    return {
      task_id: taskId,
      status: "CLOSED" as const,
      closed_at: now,
    };
  });

  for (const lenderId of notifyLenders) {
    ctx.notifier?.sendToPeer(lenderId, {
      type: "TASK_CLOSED",
      task_id: taskId,
      closed_at: response.closed_at,
    });
  }

  return response;
}

export interface ReapSummary {
  expiredLeases: number;
  expiredUploads: number;
  expiredReviews: number;
  interruptedRuns: number;
  closedGates: number;
  deletedBlobs: number;
}

/**
 * Reaps expired leases, review timeouts, missed heartbeats, expired open gates,
 * and expired/acked ciphertext blobs.
 */
export async function reapExpired(
  ctx: SchedulerContext,
  overrideNow?: number,
): Promise<ReapSummary> {
  const cfg = getConfig(ctx);
  const now = currentTime(ctx, overrideNow);
  const notifications: Array<{ peerId: string; frame: WsServerFrame }> = [];
  let slotReleased = false;
  let blobRowsToDelete: Array<{ blob_id: string; storage_path: string }> = [];

  const counts = runImmediateTx(ctx.db, () => {
    let expiredLeases = 0;
    let expiredUploads = 0;
    let expiredReviews = 0;
    let interruptedRuns = 0;
    let closedGates = 0;

    // 1. Expired LEASED turns (lease_expires <= now)
    const staleLeased = ctx.db
      .prepare(
        `SELECT tr.*, t.borrower_id
         FROM turns tr
         JOIN tasks t ON t.task_id = tr.task_id
         WHERE tr.status = 'LEASED' AND tr.lease_expires <= ?`,
      )
      .all(now) as unknown as Array<TurnRow & { borrower_id: string }>;

    for (const turn of staleLeased) {
      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'EXPIRED', error_code = 'LEASE_EXPIRED', completed_at = ?
           WHERE task_id = ? AND turn_index = ? AND status = 'LEASED'`,
        )
        .run(now, turn.task_id, turn.turn_index);
      releaseGateSlotSql(ctx.db, turn.lender_id, turn.task_id, now);
      if (turn.turn_index === 1) {
        ctx.db
          .prepare(
            `UPDATE tasks
             SET status = 'EXPIRED', updated_at = ?, closed_at = COALESCE(closed_at, ?)
             WHERE task_id = ? AND status = 'ACTIVE'`,
          )
          .run(now, now, turn.task_id);
      } else {
        ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, turn.task_id);
      }
      expiredLeases += 1;
      slotReleased = true;
    }

    // 1b. Unclaimed UPLOADED turns (lender failed to claim & mark PENDING_REVIEW in time)
    const staleUploadedCutoff = now - cfg.uploadedClaimTimeoutMs;
    const staleUploaded = ctx.db
      .prepare(
        `SELECT tr.*, t.borrower_id
         FROM turns tr
         JOIN tasks t ON t.task_id = tr.task_id
         WHERE tr.status = 'UPLOADED'
           AND COALESCE(tr.last_heartbeat, tr.created_at) <= ?`,
      )
      .all(staleUploadedCutoff) as unknown as Array<TurnRow & { borrower_id: string }>;

    for (const turn of staleUploaded) {
      const bumpedEpoch = nextLeaseEpoch(ctx.db);
      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'EXPIRED',
               lease_epoch = ?,
               error_code = 'LENDER_UNRESPONSIVE',
               completed_at = ?
           WHERE task_id = ? AND turn_index = ? AND status = 'UPLOADED'`,
        )
        .run(bumpedEpoch, now, turn.task_id, turn.turn_index);
      releaseGateSlotSql(ctx.db, turn.lender_id, turn.task_id, now);
      if (turn.turn_index === 1) {
        ctx.db
          .prepare(
            `UPDATE tasks
             SET status = 'EXPIRED', updated_at = ?, closed_at = COALESCE(closed_at, ?)
             WHERE task_id = ? AND status = 'ACTIVE'`,
          )
          .run(now, now, turn.task_id);
      } else {
        ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, turn.task_id);
      }
      const frame: WsServerFrame = {
        type: "TURN_REJECTED",
        task_id: turn.task_id,
        turn_index: turn.turn_index,
        lease_epoch: bumpedEpoch,
        status: "EXPIRED",
        reason_code: "LENDER_UNRESPONSIVE",
      };
      notifications.push({ peerId: turn.borrower_id, frame });
      notifications.push({ peerId: turn.lender_id, frame });
      expiredUploads += 1;
      slotReleased = true;
    }

    // 2. Expired PENDING_REVIEW turns (review_expires <= now)
    const staleReviews = ctx.db
      .prepare(
        `SELECT tr.*, t.borrower_id
         FROM turns tr
         JOIN tasks t ON t.task_id = tr.task_id
         WHERE tr.status = 'PENDING_REVIEW'
           AND tr.review_expires IS NOT NULL
           AND tr.review_expires <= ?`,
      )
      .all(now) as unknown as Array<TurnRow & { borrower_id: string }>;

    for (const turn of staleReviews) {
      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'REVIEW_EXPIRED', error_code = 'REVIEW_EXPIRED', completed_at = ?
           WHERE task_id = ? AND turn_index = ? AND status = 'PENDING_REVIEW'`,
        )
        .run(now, turn.task_id, turn.turn_index);
      releaseGateSlotSql(ctx.db, turn.lender_id, turn.task_id, now);
      ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, turn.task_id);

      const frame: WsServerFrame = {
        type: "TURN_REJECTED",
        task_id: turn.task_id,
        turn_index: turn.turn_index,
        lease_epoch: turn.lease_epoch,
        status: "REVIEW_EXPIRED",
      };
      notifications.push({ peerId: turn.borrower_id, frame });
      notifications.push({ peerId: turn.lender_id, frame });
      expiredReviews += 1;
      slotReleased = true;
    }

    // 3. Dropped lender heartbeats in APPROVED / RUNNING
    const staleHeartbeatCutoff = now - cfg.heartbeatMissTimeoutMs;
    const staleRuns = ctx.db
      .prepare(
        `SELECT tr.*
         FROM turns tr
         WHERE tr.status IN ('APPROVED', 'RUNNING')
           AND COALESCE(tr.last_heartbeat, tr.created_at) <= ?`,
      )
      .all(staleHeartbeatCutoff) as unknown as TurnRow[];

    for (const turn of staleRuns) {
      // Bump epoch so any late result using the prior epoch fails with 409 STALE_EPOCH
      const bumpedEpoch = nextLeaseEpoch(ctx.db);
      ctx.db
        .prepare(
          `UPDATE turns
           SET status = 'INTERRUPTED',
               lease_epoch = ?,
               error_code = 'HEARTBEAT_TIMEOUT',
               completed_at = ?
           WHERE task_id = ? AND turn_index = ? AND status IN ('APPROVED', 'RUNNING')`,
        )
        .run(bumpedEpoch, now, turn.task_id, turn.turn_index);
      releaseGateSlotSql(ctx.db, turn.lender_id, turn.task_id, now);
      ctx.db.prepare("UPDATE tasks SET updated_at = ? WHERE task_id = ?").run(now, turn.task_id);
      interruptedRuns += 1;
      slotReleased = true;
    }

    // 4. Expired OPEN (or idle DRAINING) gates
    const gateRes = ctx.db
      .prepare(
        `UPDATE gates
         SET status = 'CLOSED'
         WHERE active_task_id IS NULL
           AND ((status = 'OPEN' AND expires_at <= ?) OR status = 'DRAINING')`,
      )
      .run(now);
    closedGates = Number(gateRes.changes);

    // 5. Collect expired or acked blobs to delete
    blobRowsToDelete = ctx.db
      .prepare(
        `SELECT blob_id, storage_path
         FROM blobs
         WHERE expires_at <= ?
            OR (acked_at IS NOT NULL AND acked_at <= ?)`,
      )
      .all(now, now - ACK_RETENTION_GRACE_MS) as unknown as Array<{
      blob_id: string;
      storage_path: string;
    }>;

    if (blobRowsToDelete.length > 0) {
      const delStmt = ctx.db.prepare("DELETE FROM blobs WHERE blob_id = ?");
      for (const row of blobRowsToDelete) {
        delStmt.run(row.blob_id);
      }
    }

    return {
      expiredLeases,
      expiredUploads,
      expiredReviews,
      interruptedRuns,
      closedGates,
      deletedBlobs: blobRowsToDelete.length,
    };
  });

  for (const row of blobRowsToDelete) {
    await unlinkBlob(ctx.blobDir, row.storage_path).catch(() => {
      // Ignore unlink errors during GC
    });
  }

  for (const note of notifications) {
    ctx.notifier?.sendToPeer(note.peerId, note.frame);
  }
  if (slotReleased) {
    ctx.notifier?.onGateAvailable?.();
  }

  return counts;
}
