import { z } from "zod";
import { UsageStatsSchema } from "./ledger.js";
import {
  Base64UrlSchema,
  BlobIdSchema,
  EpochMsSchema,
  GateStatusSchema,
  HandleSchema,
  IsoTimestampSchema,
  PeerIdSchema,
  Sha256HexSchema,
  TaskIdSchema,
  TaskModeSchema,
  TaskStatusSchema,
  TurnStatusSchema,
} from "./state.js";

export {
  Base64UrlSchema,
  BlobIdSchema,
  EpochMsSchema,
  HandleSchema,
  IsoTimestampSchema,
  PeerIdSchema,
  Sha256HexSchema,
  TaskIdSchema,
  normalizeHandle,
} from "./state.js";
export type {
  Base64Url,
  BlobId,
  EpochMs,
  Handle,
  IsoTimestamp,
  PeerId,
  Sha256Hex,
  TaskId,
} from "./state.js";

export const TB_AUTH_HEADERS = {
  peer: "x-tb-peer",
  timestamp: "x-tb-timestamp",
  nonce: "x-tb-nonce",
  signature: "x-tb-signature",
} as const;

export const TB_LEASE_EPOCH_HEADER = "x-tb-lease-epoch" as const;

export const ErrorResponseSchema = z.object({
  error: z.object({
    code: z.string().min(1),
    message: z.string().min(1),
  }),
});
export type ErrorResponse = z.infer<typeof ErrorResponseSchema>;

// ---------------------------------------------------------------------------
// REST API Schemas (DESIGN.md §9.1)
// ---------------------------------------------------------------------------

export const HealthResponseSchema = z.object({
  ok: z.literal(true),
  version: z.string().min(1),
  protocol_version: z.string().min(1),
  server_time: EpochMsSchema,
});
export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export const JoinRequestSchema = z.object({
  invite_token: z.string().min(1),
  handle: HandleSchema,
  peer_id: PeerIdSchema,
  sign_pub: Base64UrlSchema,
  enc_pub: Base64UrlSchema,
  key_bind_sig: Base64UrlSchema,
});
export type JoinRequest = z.infer<typeof JoinRequestSchema>;

export const JoinResponseSchema = z.object({
  peer_id: PeerIdSchema,
  handle: HandleSchema,
  coordinator_version: z.string().min(1),
});
export type JoinResponse = z.infer<typeof JoinResponseSchema>;

export const PeerStatusSchema = z.enum(["active", "revoked"]);
export type PeerStatus = z.infer<typeof PeerStatusSchema>;

export const PeerInfoSchema = z.object({
  peer_id: PeerIdSchema,
  handle: HandleSchema,
  sign_pub: Base64UrlSchema,
  enc_pub: Base64UrlSchema,
  key_bind_sig: Base64UrlSchema,
  status: PeerStatusSchema.optional(),
  created_at: EpochMsSchema.optional(),
});
export type PeerInfo = z.infer<typeof PeerInfoSchema>;

export const PeersResponseSchema = z.object({
  peers: z.array(PeerInfoSchema),
});
export type PeersResponse = z.infer<typeof PeersResponseSchema>;

export const GateOpenRequestSchema = z.object({
  allow_write: z.boolean().default(false),
  max_tasks: z.number().int().positive(),
  max_tokens: z.number().int().positive(),
  expires_at: EpochMsSchema,
});
export type GateOpenRequest = z.infer<typeof GateOpenRequestSchema>;

export const GateOpenResponseSchema = z.object({
  peer_id: PeerIdSchema,
  status: GateStatusSchema,
  allow_write: z.boolean(),
  max_tasks: z.number().int().positive(),
  tasks_used: z.number().int().nonnegative(),
  max_tokens: z.number().int().positive(),
  tokens_used: z.number().int().nonnegative(),
  active_task_id: TaskIdSchema.nullable(),
  opened_at: EpochMsSchema,
  expires_at: EpochMsSchema,
  last_heartbeat: EpochMsSchema,
});
export type GateOpenResponse = z.infer<typeof GateOpenResponseSchema>;

export const GateCloseModeSchema = z.enum(["drain", "kill"]);
export type GateCloseMode = z.infer<typeof GateCloseModeSchema>;

export const GateCloseRequestSchema = z.object({
  mode: GateCloseModeSchema,
});
export type GateCloseRequest = z.infer<typeof GateCloseRequestSchema>;

export const GateCloseResponseSchema = z.object({
  peer_id: PeerIdSchema,
  status: GateStatusSchema,
  active_task_id: TaskIdSchema.nullable(),
});
export type GateCloseResponse = z.infer<typeof GateCloseResponseSchema>;

export const PoolEntrySchema = z.object({
  peer_id: PeerIdSchema,
  handle: HandleSchema,
  status: GateStatusSchema,
  allow_write: z.boolean(),
  max_tasks: z.number().int().positive(),
  tasks_used: z.number().int().nonnegative(),
  max_tokens: z.number().int().positive(),
  tokens_used: z.number().int().nonnegative(),
  busy: z.boolean(),
  opened_at: EpochMsSchema,
  expires_at: EpochMsSchema,
  last_heartbeat: EpochMsSchema,
});
export type PoolEntry = z.infer<typeof PoolEntrySchema>;

export const PoolResponseSchema = z.object({
  gates: z.array(PoolEntrySchema),
});
export type PoolResponse = z.infer<typeof PoolResponseSchema>;

export const PeerTargetSchema = z.union([PeerIdSchema, HandleSchema]);
export type PeerTarget = z.infer<typeof PeerTargetSchema>;

export const LeaseRequestSchema = z.object({
  mode: TaskModeSchema,
  target_peer: PeerTargetSchema.optional(),
  estimated_bytes: z.number().int().nonnegative(),
  title: z.string().max(200).optional(),
  wait_ms: z.number().int().nonnegative().max(300_000).optional(),
});
export type LeaseRequest = z.infer<typeof LeaseRequestSchema>;

export const LeaseResponseSchema = z.object({
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  lease_expires_at: EpochMsSchema,
  mode: TaskModeSchema,
  lender: PeerInfoSchema,
});
export type LeaseResponse = z.infer<typeof LeaseResponseSchema>;

export const TaskSummarySchema = z.object({
  task_id: TaskIdSchema,
  borrower_id: PeerIdSchema,
  borrower_handle: HandleSchema.optional(),
  lender_id: PeerIdSchema,
  lender_handle: HandleSchema.optional(),
  mode: TaskModeSchema,
  status: TaskStatusSchema,
  current_turn: z.number().int().positive(),
  current_turn_status: TurnStatusSchema.optional(),
  title: z.string().max(200).nullable().optional(),
  created_at: EpochMsSchema,
  updated_at: EpochMsSchema,
  closed_at: EpochMsSchema.nullable().optional(),
});
export type TaskSummary = z.infer<typeof TaskSummarySchema>;

export const TaskListResponseSchema = z.object({
  tasks: z.array(TaskSummarySchema),
});
export type TaskListResponse = z.infer<typeof TaskListResponseSchema>;

export const TurnSummarySchema = z.object({
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  lender_id: PeerIdSchema,
  lender_handle: HandleSchema.optional(),
  status: TurnStatusSchema,
  request_blob: BlobIdSchema.nullable(),
  result_blob: BlobIdSchema.nullable(),
  input_tokens: z.number().int().nonnegative(),
  cached_input_tokens: z.number().int().nonnegative(),
  output_tokens: z.number().int().nonnegative(),
  duration_ms: z.number().int().nonnegative(),
  error_code: z.string().nullable(),
  lease_expires_at: EpochMsSchema,
  review_expires_at: EpochMsSchema.nullable(),
  created_at: EpochMsSchema,
  completed_at: EpochMsSchema.nullable(),
});
export type TurnSummary = z.infer<typeof TurnSummarySchema>;

export const TaskDetailResponseSchema = z.object({
  task: TaskSummarySchema,
  turns: z.array(TurnSummarySchema),
  lender: PeerInfoSchema.optional(),
  borrower: PeerInfoSchema.optional(),
});
export type TaskDetailResponse = z.infer<typeof TaskDetailResponseSchema>;

export const TaskCancelResponseSchema = z.object({
  task_id: TaskIdSchema,
  status: TaskStatusSchema,
  cancelled_turn: z.number().int().positive().nullable(),
  turn_status: TurnStatusSchema.nullable(),
});
export type TaskCancelResponse = z.infer<typeof TaskCancelResponseSchema>;

export const BlobUploadResponseSchema = z.object({
  blob_id: BlobIdSchema,
  expires_at: EpochMsSchema,
});
export type BlobUploadResponse = z.infer<typeof BlobUploadResponseSchema>;

export const BlobAckResponseSchema = z.object({
  acked: z.literal(true),
  burned: z.literal(true),
});
export type BlobAckResponse = z.infer<typeof BlobAckResponseSchema>;

export const DecisionKindSchema = z.enum(["approve", "reject"]);
export type DecisionKind = z.infer<typeof DecisionKindSchema>;

export const DecisionRequestSchema = z.object({
  decision: DecisionKindSchema,
  lease_epoch: z.number().int().positive(),
  reason_code: z.string().min(1).max(128).optional(),
});
export type DecisionRequest = z.infer<typeof DecisionRequestSchema>;

export const DecisionResponseSchema = z.object({
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  status: TurnStatusSchema,
  tasks_used: z.number().int().nonnegative(),
});
export type DecisionResponse = z.infer<typeof DecisionResponseSchema>;

export const TurnOutcomeStatusSchema = z.enum(["succeeded", "failed", "cancelled"]);
export type TurnOutcomeStatus = z.infer<typeof TurnOutcomeStatusSchema>;

export const TurnResultUploadMetaSchema = z.object({
  lease_epoch: z.number().int().positive(),
  status: TurnOutcomeStatusSchema,
  usage: UsageStatsSchema.optional(),
  duration_ms: z.number().int().nonnegative(),
  error_code: z.string().min(1).max(128).optional(),
});
export type TurnResultUploadMeta = z.infer<typeof TurnResultUploadMetaSchema>;

export const TurnResultUploadResponseSchema = z.object({
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  status: TurnStatusSchema,
  result_blob_id: BlobIdSchema.nullable(),
  points_recorded: z.number().int().nonnegative().nullable(),
});
export type TurnResultUploadResponse = z.infer<typeof TurnResultUploadResponseSchema>;

export const FollowupRequestSchema = z.object({
  target_peer: PeerTargetSchema.optional(),
  estimated_bytes: z.number().int().nonnegative(),
});
export type FollowupRequest = z.infer<typeof FollowupRequestSchema>;

export const FollowupLeasedResponseSchema = z.object({
  status: z.literal("LEASED"),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  lease_expires_at: EpochMsSchema,
  mode: TaskModeSchema,
  lender: PeerInfoSchema,
});
export type FollowupLeasedResponse = z.infer<typeof FollowupLeasedResponseSchema>;

export const FollowupRerouteRequiredResponseSchema = z.object({
  status: z.literal("REROUTE_CONFIRM_REQUIRED"),
  reason: z.string().min(1),
  original_lender_id: PeerIdSchema,
  candidates: z.array(PeerInfoSchema),
});
export type FollowupRerouteRequiredResponse = z.infer<
  typeof FollowupRerouteRequiredResponseSchema
>;

export const FollowupResponseSchema = z.discriminatedUnion("status", [
  FollowupLeasedResponseSchema,
  FollowupRerouteRequiredResponseSchema,
]);
export type FollowupResponse = z.infer<typeof FollowupResponseSchema>;

export const CloseTaskResponseSchema = z.object({
  task_id: TaskIdSchema,
  status: z.literal("CLOSED"),
  closed_at: EpochMsSchema,
});
export type CloseTaskResponse = z.infer<typeof CloseTaskResponseSchema>;

// ---------------------------------------------------------------------------
// Encrypted E2EE Inner JSON Payload DTOs
// ---------------------------------------------------------------------------

function isSafeRelativeArchivePath(p: string): boolean {
  if (
    p.length === 0 ||
    p.includes("\0") ||
    p.startsWith("/") ||
    p.endsWith("/") ||
    p.includes("\\") ||
    p.includes("//")
  ) {
    return false;
  }
  const segments = p.split("/");
  if (segments[0] === ".git") {
    return false;
  }
  return !segments.some((seg) => seg === "" || seg === "." || seg === "..");
}

export const ManifestEntrySchema = z.object({
  path: z
    .string()
    .min(1)
    .max(4096)
    .refine(isSafeRelativeArchivePath, "manifest path must be a safe relative POSIX path"),
  mode: z.number().int().nonnegative(),
  size: z.number().int().nonnegative(),
  sha256: Sha256HexSchema,
});
export type ManifestEntry = z.infer<typeof ManifestEntrySchema>;

export const RequestPayloadSchema = z.object({
  v: z.literal(1),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  mode: TaskModeSchema,
  prompt: z.string().min(1),
  model_hint: z.string().min(1).max(128).optional(),
  manifest: z.array(ManifestEntrySchema),
  archive_tar_gz_b64: z.string().min(1),
});
export type RequestPayload = z.infer<typeof RequestPayloadSchema>;

export const FollowupPayloadSchema = z.object({
  v: z.literal(1),
  task_id: TaskIdSchema,
  turn_index: z.number().int().min(2),
  mode: TaskModeSchema,
  prompt: z.string().min(1),
  expected_base_tree_sha256: Sha256HexSchema.optional(),
  model_hint: z.string().min(1).max(128).optional(),
});
export type FollowupPayload = z.infer<typeof FollowupPayloadSchema>;

export const ResultPayloadSchema = z.object({
  v: z.literal(1),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  status: TurnOutcomeStatusSchema,
  assistant_message: z.string(),
  patch_diff: z.string(),
  changed_files: z.array(z.string()),
  usage: UsageStatsSchema,
  base_tree_sha256: Sha256HexSchema.optional(),
  result_tree_sha256: Sha256HexSchema.optional(),
  duration_ms: z.number().int().nonnegative(),
  error_code: z.string().min(1).max(128).optional(),
  error_message: z.string().optional(),
});
export type ResultPayload = z.infer<typeof ResultPayloadSchema>;

// ---------------------------------------------------------------------------
// Pre-Acceptance Inspection & Risk Review DTOs
// ---------------------------------------------------------------------------

export const RiskSeveritySchema = z.enum(["low", "medium", "high", "critical"]);
export type RiskSeverity = z.infer<typeof RiskSeveritySchema>;

export const StaticRiskFlagSchema = z.object({
  category: z.string().min(1),
  severity: RiskSeveritySchema,
  detail: z.string().min(1),
  file: z.string().min(1).optional(),
});
export type StaticRiskFlag = z.infer<typeof StaticRiskFlagSchema>;

export const RiskFindingSchema = z.object({
  category: z.string().min(1),
  severity: RiskSeveritySchema,
  evidence: z.string().min(1),
  file: z.string().min(1).optional(),
});
export type RiskFinding = z.infer<typeof RiskFindingSchema>;

export const RiskRecommendedActionSchema = z.enum([
  "approve",
  "review_carefully",
  "reject",
]);
export type RiskRecommendedAction = z.infer<typeof RiskRecommendedActionSchema>;

export const RiskReportSchema = z.object({
  risk_level: RiskSeveritySchema,
  summary: z.string().min(1),
  findings: z.array(RiskFindingSchema),
  recommended_action: RiskRecommendedActionSchema,
});
export type RiskReport = z.infer<typeof RiskReportSchema>;

export const InspectOutputSchema = z.object({
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  borrower_handle: HandleSchema,
  borrower_peer_id: PeerIdSchema,
  mode: TaskModeSchema,
  content_sha256: Sha256HexSchema,
  quarantine_path: z.string().min(1),
  untrusted_prompt: z.string(),
  manifest: z.array(ManifestEntrySchema),
  static_flags: z.array(StaticRiskFlagSchema),
  reviewer_report: RiskReportSchema.optional(),
  review_expires_at: EpochMsSchema,
});
export type InspectOutput = z.infer<typeof InspectOutputSchema>;

// ---------------------------------------------------------------------------
// WebSocket Control Channel Frames (DESIGN.md §9.1)
// ---------------------------------------------------------------------------

export const WsChallengeFrameSchema = z.object({
  type: z.literal("CHALLENGE"),
  nonce: z.string().min(1),
  server_time: EpochMsSchema,
});
export type WsChallengeFrame = z.infer<typeof WsChallengeFrameSchema>;

export const WsAuthFrameSchema = z.object({
  type: z.literal("AUTH"),
  peer_id: PeerIdSchema,
  nonce: z.string().min(1),
  signature: Base64UrlSchema,
});
export type WsAuthFrame = z.infer<typeof WsAuthFrameSchema>;

export const WsAuthOkFrameSchema = z.object({
  type: z.literal("AUTH_OK"),
  peer_id: PeerIdSchema,
  handle: HandleSchema,
});
export type WsAuthOkFrame = z.infer<typeof WsAuthOkFrameSchema>;

export const WsAuthErrorFrameSchema = z.object({
  type: z.literal("AUTH_ERROR"),
  code: z.string().min(1),
  message: z.string().min(1),
});
export type WsAuthErrorFrame = z.infer<typeof WsAuthErrorFrameSchema>;

export const WsHeartbeatFrameSchema = z.object({
  type: z.literal("HEARTBEAT"),
  ts: EpochMsSchema,
  task_id: TaskIdSchema.optional(),
  turn_index: z.number().int().positive().optional(),
  lease_epoch: z.number().int().positive().optional(),
  turn_status: z.enum(["PENDING_REVIEW", "APPROVED", "RUNNING"]).optional(),
});
export type WsHeartbeatFrame = z.infer<typeof WsHeartbeatFrameSchema>;

export const WsTaskAssignedFrameSchema = z.object({
  type: z.literal("TASK_ASSIGNED"),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  mode: TaskModeSchema,
  blob_id: BlobIdSchema,
  borrower_id: PeerIdSchema,
  borrower_handle: HandleSchema,
  lease_expires_at: EpochMsSchema,
});
export type WsTaskAssignedFrame = z.infer<typeof WsTaskAssignedFrameSchema>;

export const WsTurnPendingReviewFrameSchema = z.object({
  type: z.literal("TURN_PENDING_REVIEW"),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  review_expires_at: EpochMsSchema,
});
export type WsTurnPendingReviewFrame = z.infer<typeof WsTurnPendingReviewFrameSchema>;

export const WsTurnRejectedFrameSchema = z.object({
  type: z.literal("TURN_REJECTED"),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  status: z.enum(["REJECTED", "REVIEW_EXPIRED", "EXPIRED"]),
  reason_code: z.string().min(1).max(128).optional(),
});
export type WsTurnRejectedFrame = z.infer<typeof WsTurnRejectedFrameSchema>;

export const WsResultReadyFrameSchema = z.object({
  type: z.literal("RESULT_READY"),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  result_blob_id: BlobIdSchema.nullable(),
  status: TurnOutcomeStatusSchema,
});
export type WsResultReadyFrame = z.infer<typeof WsResultReadyFrameSchema>;

export const WsTaskClosedFrameSchema = z.object({
  type: z.literal("TASK_CLOSED"),
  task_id: TaskIdSchema,
  closed_at: EpochMsSchema,
});
export type WsTaskClosedFrame = z.infer<typeof WsTaskClosedFrameSchema>;

export const WsTaskCancelledFrameSchema = z.object({
  type: z.literal("TASK_CANCELLED"),
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive().optional(),
  lease_epoch: z.number().int().positive().optional(),
  reason: z.string().min(1).optional(),
});
export type WsTaskCancelledFrame = z.infer<typeof WsTaskCancelledFrameSchema>;

export const WsClientFrameSchema = z.discriminatedUnion("type", [
  WsAuthFrameSchema,
  WsHeartbeatFrameSchema,
  WsTurnPendingReviewFrameSchema,
]);
export type WsClientFrame = z.infer<typeof WsClientFrameSchema>;

export const WsServerFrameSchema = z.discriminatedUnion("type", [
  WsChallengeFrameSchema,
  WsAuthOkFrameSchema,
  WsAuthErrorFrameSchema,
  WsHeartbeatFrameSchema,
  WsTaskAssignedFrameSchema,
  WsTurnPendingReviewFrameSchema,
  WsTurnRejectedFrameSchema,
  WsResultReadyFrameSchema,
  WsTaskClosedFrameSchema,
  WsTaskCancelledFrameSchema,
]);
export type WsServerFrame = z.infer<typeof WsServerFrameSchema>;

// ---------------------------------------------------------------------------
// Local IPC Socket Protocol (share-<pid>.sock)
// ---------------------------------------------------------------------------

export const ApprovalCodeSchema = z
  .string()
  .regex(/^[A-Za-z0-9]{6}$/, "approval code must be 6 alphanumeric characters");
export type ApprovalCode = z.infer<typeof ApprovalCodeSchema>;

export const PendingReviewSummarySchema = z.object({
  task_id: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  borrower_handle: HandleSchema,
  borrower_peer_id: PeerIdSchema,
  mode: TaskModeSchema,
  content_sha256: Sha256HexSchema,
  file_count: z.number().int().nonnegative(),
  static_flag_count: z.number().int().nonnegative(),
  reviewer_report: RiskReportSchema.optional(),
  review_expires_at: EpochMsSchema,
});
export type PendingReviewSummary = z.infer<typeof PendingReviewSummarySchema>;

export const IpcInspectRequestSchema = z.object({
  type: z.literal("inspect"),
  taskId: TaskIdSchema,
});
export type IpcInspectRequest = z.infer<typeof IpcInspectRequestSchema>;

export const IpcApproveRequestSchema = z.object({
  type: z.literal("approve"),
  taskId: TaskIdSchema,
  code: ApprovalCodeSchema,
  contentSha256: Sha256HexSchema.optional(),
});
export type IpcApproveRequest = z.infer<typeof IpcApproveRequestSchema>;

export const IpcRejectRequestSchema = z.object({
  type: z.literal("reject"),
  taskId: TaskIdSchema,
  reason: z.string().min(1).max(500).optional(),
});
export type IpcRejectRequest = z.infer<typeof IpcRejectRequestSchema>;

export const IpcListPendingRequestSchema = z.object({
  type: z.literal("list_pending"),
});
export type IpcListPendingRequest = z.infer<typeof IpcListPendingRequestSchema>;

export const IpcRequestSchema = z.discriminatedUnion("type", [
  IpcInspectRequestSchema,
  IpcApproveRequestSchema,
  IpcRejectRequestSchema,
  IpcListPendingRequestSchema,
]);
export type IpcRequest = z.infer<typeof IpcRequestSchema>;

export const IpcInspectResponseSchema = z.object({
  ok: z.literal(true),
  type: z.literal("inspect"),
  inspection: InspectOutputSchema,
});
export type IpcInspectResponse = z.infer<typeof IpcInspectResponseSchema>;

export const IpcApproveResponseSchema = z.object({
  ok: z.literal(true),
  type: z.literal("approve"),
  taskId: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  status: TurnStatusSchema,
});
export type IpcApproveResponse = z.infer<typeof IpcApproveResponseSchema>;

export const IpcRejectResponseSchema = z.object({
  ok: z.literal(true),
  type: z.literal("reject"),
  taskId: TaskIdSchema,
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  status: TurnStatusSchema,
});
export type IpcRejectResponse = z.infer<typeof IpcRejectResponseSchema>;

export const IpcListPendingResponseSchema = z.object({
  ok: z.literal(true),
  type: z.literal("list_pending"),
  pending: z.array(PendingReviewSummarySchema),
});
export type IpcListPendingResponse = z.infer<typeof IpcListPendingResponseSchema>;

export const IpcErrorResponseSchema = z.object({
  ok: z.literal(false),
  type: z.literal("error"),
  code: z.string().min(1),
  message: z.string().min(1),
});
export type IpcErrorResponse = z.infer<typeof IpcErrorResponseSchema>;

export const IpcResponseSchema = z.discriminatedUnion("type", [
  IpcInspectResponseSchema,
  IpcApproveResponseSchema,
  IpcRejectResponseSchema,
  IpcListPendingResponseSchema,
  IpcErrorResponseSchema,
]);
export type IpcResponse = z.infer<typeof IpcResponseSchema>;
