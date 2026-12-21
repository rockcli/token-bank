import { z } from "zod";

export const PROTOCOL_VERSION = "0.2.0" as const;

export const PROTOCOL_LIMITS = {
  leaseWindowSec: 60,
  reviewTimeoutSec: 300,
  heartbeatIntervalSec: 15,
  heartbeatMissTimeoutSec: 45,
  requestBlobTtlSec: 900,
  resultBlobTtlSec: 86_400,
  sessionIdleTtlSec: 1_800,
  maxRetainedWorkspaces: 3,
  maxSingleFileBytes: 2 * 1024 * 1024,
  maxCompressedArchiveBytes: 20 * 1024 * 1024,
  maxUncompressedArchiveBytes: 100 * 1024 * 1024,
  maxArchiveFiles: 5_000,
  httpClockSkewSec: 60,
} as const;

export const PeerIdSchema = z
  .string()
  .regex(/^[0-9a-f]{32}$/, "peer_id must be 32 lowercase hex characters");
export type PeerId = z.infer<typeof PeerIdSchema>;

export const HandleSchema = z
  .string()
  .regex(
    /^[a-z0-9][a-z0-9_-]{0,31}$/,
    "handle must be normalized without leading @ and match [a-z0-9][a-z0-9_-]{0,31}",
  );
export type Handle = z.infer<typeof HandleSchema>;

export function normalizeHandle(raw: string): Handle {
  const stripped = raw.trim().replace(/^@+/, "").toLowerCase();
  return HandleSchema.parse(stripped);
}

export const IsoTimestampSchema = z.string().datetime({ offset: true });
export type IsoTimestamp = z.infer<typeof IsoTimestampSchema>;

export const EpochMsSchema = z.number().int().nonnegative();
export type EpochMs = z.infer<typeof EpochMsSchema>;

export const TaskIdSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{1,128}$/, "task_id must be 1-128 URL/path-safe characters");
export type TaskId = z.infer<typeof TaskIdSchema>;

export const BlobIdSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]{1,128}$/, "blob_id must be 1-128 URL/path-safe characters");
export type BlobId = z.infer<typeof BlobIdSchema>;

export const Sha256HexSchema = z
  .string()
  .regex(/^[0-9a-f]{64}$/, "sha256 must be 64 lowercase hex characters");
export type Sha256Hex = z.infer<typeof Sha256HexSchema>;

export const Base64UrlSchema = z
  .string()
  .regex(/^[A-Za-z0-9_-]+$/, "value must be a non-empty unpadded base64url string");
export type Base64Url = z.infer<typeof Base64UrlSchema>;

export const TaskModeSchema = z.enum(["read-only", "workspace-write"]);
export type TaskMode = z.infer<typeof TaskModeSchema>;

export const TaskStatusSchema = z.enum([
  "ACTIVE",
  "CLOSED",
  "FAILED",
  "CANCELLED",
  "EXPIRED",
]);
export type TaskStatus = z.infer<typeof TaskStatusSchema>;

export const TurnStatusSchema = z.enum([
  "MATCHING",
  "LEASED",
  "UPLOADED",
  "PENDING_REVIEW",
  "APPROVED",
  "RUNNING",
  "RESULT_READY",
  "TURN_COMPLETED",
  "REJECTED",
  "REVIEW_EXPIRED",
  "INTERRUPTED",
  "FAILED",
  "CANCELLED",
  "EXPIRED",
]);
export type TurnStatus = z.infer<typeof TurnStatusSchema>;

export const GateStatusSchema = z.enum(["OPEN", "DRAINING", "CLOSED"]);
export type GateStatus = z.infer<typeof GateStatusSchema>;

/**
 * Strictly manual or local agent-assisted pre-screening.
 * Automatic execution without explicit owner approval ("auto") is forbidden.
 */
export const ReviewModeSchema = z.enum(["manual", "agent"]);
export type ReviewMode = z.infer<typeof ReviewModeSchema>;

/**
 * Turn statuses that atomically release `gates.active_task_id` per Section 4.2.
 * Note that `RESULT_READY` releases the execution slot before `TURN_COMPLETED`
 * so the lender can accept new work while preserving the workspace idle TTL.
 */
export const SLOT_RELEASE_TURN_STATUSES = [
  "REJECTED",
  "REVIEW_EXPIRED",
  "RESULT_READY",
  "INTERRUPTED",
  "FAILED",
  "CANCELLED",
  "EXPIRED",
] as const satisfies readonly TurnStatus[];

const SLOT_RELEASE_SET: ReadonlySet<TurnStatus> = new Set(SLOT_RELEASE_TURN_STATUSES);

export function shouldReleaseGateSlot(status: TurnStatus): boolean {
  return SLOT_RELEASE_SET.has(status);
}

export const TERMINAL_TURN_STATUSES = [
  "TURN_COMPLETED",
  "REJECTED",
  "REVIEW_EXPIRED",
  "INTERRUPTED",
  "FAILED",
  "CANCELLED",
  "EXPIRED",
] as const satisfies readonly TurnStatus[];

const TERMINAL_TURN_SET: ReadonlySet<TurnStatus> = new Set(TERMINAL_TURN_STATUSES);

export function isTerminalTurnStatus(status: TurnStatus): boolean {
  return TERMINAL_TURN_SET.has(status);
}

export const VALID_TURN_TRANSITIONS: Record<TurnStatus, readonly TurnStatus[]> = {
  MATCHING: ["LEASED", "CANCELLED", "EXPIRED"],
  LEASED: ["UPLOADED", "INTERRUPTED", "CANCELLED", "EXPIRED"],
  UPLOADED: ["PENDING_REVIEW", "REJECTED", "INTERRUPTED", "FAILED", "CANCELLED", "EXPIRED"],
  PENDING_REVIEW: [
    "APPROVED",
    "REJECTED",
    "REVIEW_EXPIRED",
    "INTERRUPTED",
    "FAILED",
    "CANCELLED",
  ],
  APPROVED: ["RUNNING", "INTERRUPTED", "FAILED", "CANCELLED"],
  RUNNING: ["RESULT_READY", "INTERRUPTED", "FAILED", "CANCELLED"],
  RESULT_READY: ["TURN_COMPLETED", "CANCELLED", "EXPIRED"],
  TURN_COMPLETED: [],
  REJECTED: [],
  REVIEW_EXPIRED: [],
  INTERRUPTED: [],
  FAILED: [],
  CANCELLED: [],
  EXPIRED: [],
};

export function canTransitionTurn(from: TurnStatus, to: TurnStatus): boolean {
  const allowed = VALID_TURN_TRANSITIONS[from];
  return allowed !== undefined && allowed.includes(to);
}

export const TERMINAL_TASK_STATUSES = [
  "CLOSED",
  "FAILED",
  "CANCELLED",
  "EXPIRED",
] as const satisfies readonly TaskStatus[];

const TERMINAL_TASK_SET: ReadonlySet<TaskStatus> = new Set(TERMINAL_TASK_STATUSES);

export function isTerminalTaskStatus(status: TaskStatus): boolean {
  return TERMINAL_TASK_SET.has(status);
}

export const VALID_TASK_TRANSITIONS: Record<TaskStatus, readonly TaskStatus[]> = {
  ACTIVE: ["CLOSED", "FAILED", "CANCELLED", "EXPIRED"],
  CLOSED: [],
  FAILED: [],
  CANCELLED: [],
  EXPIRED: [],
};

export function canTransitionTask(from: TaskStatus, to: TaskStatus): boolean {
  const allowed = VALID_TASK_TRANSITIONS[from];
  return allowed !== undefined && allowed.includes(to);
}

export function verifyModeParity(params: {
  leaseMode: TaskMode;
  payloadMode: TaskMode;
  localAllowWrite: boolean;
}): { ok: true } | { ok: false; reason: string } {
  if (params.leaseMode !== params.payloadMode) {
    return {
      ok: false,
      reason: `Mode mismatch: lease mode "${params.leaseMode}" does not match payload mode "${params.payloadMode}"`,
    };
  }
  if (params.leaseMode === "workspace-write" && params.localAllowWrite !== true) {
    return {
      ok: false,
      reason: 'Local gate does not permit "workspace-write" mode (allow_write is false)',
    };
  }
  return { ok: true };
}
