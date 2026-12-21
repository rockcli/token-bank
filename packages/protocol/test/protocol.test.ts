import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  ApprovalCodeSchema,
  BlobAckResponseSchema,
  BlobUploadResponseSchema,
  CloseTaskResponseSchema,
  DEFAULT_POINT_WEIGHTS,
  DecisionRequestSchema,
  DecisionResponseSchema,
  EpochMsSchema,
  ErrorResponseSchema,
  FollowupPayloadSchema,
  FollowupRequestSchema,
  FollowupResponseSchema,
  GateCloseRequestSchema,
  GateOpenRequestSchema,
  GateStatusSchema,
  HandleSchema,
  HealthResponseSchema,
  InspectOutputSchema,
  IpcRequestSchema,
  IpcResponseSchema,
  IsoTimestampSchema,
  JoinRequestSchema,
  JoinResponseSchema,
  LeaseRequestSchema,
  LeaseResponseSchema,
  LedgerEntrySchema,
  LedgerResponseSchema,
  ManifestEntrySchema,
  PeerIdSchema,
  PeerInfoSchema,
  PeerLedgerSummarySchema,
  PeersResponseSchema,
  PoolEntrySchema,
  PoolResponseSchema,
  RequestPayloadSchema,
  ResultPayloadSchema,
  ReviewModeSchema,
  RiskReportSchema,
  SLOT_RELEASE_TURN_STATUSES,
  TERMINAL_TURN_STATUSES,
  TaskCancelResponseSchema,
  TaskDetailResponseSchema,
  TaskListResponseSchema,
  TaskModeSchema,
  TaskStatusSchema,
  TaskSummarySchema,
  TurnResultUploadMetaSchema,
  TurnResultUploadResponseSchema,
  TurnStatusSchema,
  TurnSummarySchema,
  UsageStatsSchema,
  VALID_TURN_TRANSITIONS,
  WsClientFrameSchema,
  WsServerFrameSchema,
  calculatePoints,
  canTransitionTask,
  canTransitionTurn,
  formatCompactTokens,
  isTerminalTaskStatus,
  isTerminalTurnStatus,
  normalizeHandle,
  parseTokenLimit,
  shouldReleaseGateSlot,
  verifyModeParity,
  type TurnStatus,
} from "../src/index.js";

const ALICE_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const BOB_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
const SHA256_A = "0".repeat(64);
const SHA256_B = "f".repeat(64);
const NOW_MS = 1_760_000_000_000;

const SAMPLE_PEER_ALICE = {
  peer_id: ALICE_ID,
  handle: "alice",
  sign_pub: "MCowBQYDK2VwAyEAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  enc_pub: "MCowBQYDK2VuAyEAbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  key_bind_sig: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
  status: "active" as const,
  created_at: NOW_MS,
};

const SAMPLE_PEER_BOB = {
  peer_id: BOB_ID,
  handle: "bob",
  sign_pub: "MCowBQYDK2VwAyEAddddddddddddddddddddddddddddddddddddddddddd",
  enc_pub: "MCowBQYDK2VuAyEAeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
  key_bind_sig: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
};

describe("state machine and lifecycle invariants", () => {
  it("enforces ReviewModeSchema without any auto mode", () => {
    assert.equal(ReviewModeSchema.parse("manual"), "manual");
    assert.equal(ReviewModeSchema.parse("agent"), "agent");
    assert.equal(ReviewModeSchema.safeParse("auto").success, false);
    assert.equal(ReviewModeSchema.safeParse("none").success, false);
  });

  it("validates TaskModeSchema, TaskStatusSchema, GateStatusSchema, and TurnStatusSchema", () => {
    assert.equal(TaskModeSchema.parse("read-only"), "read-only");
    assert.equal(TaskModeSchema.parse("workspace-write"), "workspace-write");
    assert.equal(TaskModeSchema.safeParse("danger-full-access").success, false);

    assert.deepEqual(TaskStatusSchema.options, [
      "ACTIVE",
      "CLOSED",
      "FAILED",
      "CANCELLED",
      "EXPIRED",
    ]);
    assert.deepEqual(GateStatusSchema.options, ["OPEN", "DRAINING", "CLOSED"]);
    assert.equal(TurnStatusSchema.options.length, 14);
  });

  it("validates gate slot release statuses per Section 4.2", () => {
    const expectedRelease = new Set<TurnStatus>([
      "REJECTED",
      "REVIEW_EXPIRED",
      "RESULT_READY",
      "INTERRUPTED",
      "FAILED",
      "CANCELLED",
      "EXPIRED",
    ]);

    assert.deepEqual(new Set(SLOT_RELEASE_TURN_STATUSES), expectedRelease);
    for (const status of TurnStatusSchema.options) {
      assert.equal(
        shouldReleaseGateSlot(status),
        expectedRelease.has(status),
        `unexpected slot release flag for ${status}`,
      );
    }
  });

  it("validates terminal turn statuses and transition table completeness", () => {
    const expectedTerminal = new Set<TurnStatus>([
      "TURN_COMPLETED",
      "REJECTED",
      "REVIEW_EXPIRED",
      "INTERRUPTED",
      "FAILED",
      "CANCELLED",
      "EXPIRED",
    ]);

    assert.deepEqual(new Set(TERMINAL_TURN_STATUSES), expectedTerminal);
    for (const status of TurnStatusSchema.options) {
      assert.equal(isTerminalTurnStatus(status), expectedTerminal.has(status));
      if (expectedTerminal.has(status)) {
        assert.equal(VALID_TURN_TRANSITIONS[status].length, 0);
      } else {
        assert.ok(VALID_TURN_TRANSITIONS[status].length > 0);
      }
    }
  });

  it("enforces Section 4.1 turn transitions and blocks illegal skips/regressions", () => {
    // Happy path
    assert.equal(canTransitionTurn("MATCHING", "LEASED"), true);
    assert.equal(canTransitionTurn("LEASED", "UPLOADED"), true);
    assert.equal(canTransitionTurn("UPLOADED", "PENDING_REVIEW"), true);
    assert.equal(canTransitionTurn("PENDING_REVIEW", "APPROVED"), true);
    assert.equal(canTransitionTurn("APPROVED", "RUNNING"), true);
    assert.equal(canTransitionTurn("RUNNING", "RESULT_READY"), true);
    assert.equal(canTransitionTurn("RESULT_READY", "TURN_COMPLETED"), true);

    // Review rejections and timeouts
    assert.equal(canTransitionTurn("PENDING_REVIEW", "REJECTED"), true);
    assert.equal(canTransitionTurn("PENDING_REVIEW", "REVIEW_EXPIRED"), true);
    assert.equal(canTransitionTurn("LEASED", "EXPIRED"), true);
    assert.equal(canTransitionTurn("RUNNING", "INTERRUPTED"), true);
    assert.equal(canTransitionTurn("RUNNING", "FAILED"), true);
    assert.equal(canTransitionTurn("RUNNING", "CANCELLED"), true);

    // Forbidden skips & backward transitions
    assert.equal(canTransitionTurn("MATCHING", "APPROVED"), false);
    assert.equal(canTransitionTurn("LEASED", "PENDING_REVIEW"), false);
    assert.equal(canTransitionTurn("UPLOADED", "APPROVED"), false);
    assert.equal(canTransitionTurn("PENDING_REVIEW", "RUNNING"), false);
    assert.equal(canTransitionTurn("APPROVED", "RESULT_READY"), false);
    assert.equal(canTransitionTurn("RUNNING", "TURN_COMPLETED"), false);
    assert.equal(canTransitionTurn("RUNNING", "PENDING_REVIEW"), false);

    // Terminal states cannot transition
    for (const from of TERMINAL_TURN_STATUSES) {
      for (const to of TurnStatusSchema.options) {
        assert.equal(canTransitionTurn(from, to), false);
      }
    }

    // Task transitions
    assert.equal(canTransitionTask("ACTIVE", "CLOSED"), true);
    assert.equal(canTransitionTask("ACTIVE", "CANCELLED"), true);
    assert.equal(canTransitionTask("CLOSED", "ACTIVE"), false);
    assert.equal(isTerminalTaskStatus("CLOSED"), true);
    assert.equal(isTerminalTaskStatus("ACTIVE"), false);
  });

  it("enforces verifyModeParity across all mode and local gate combinations", () => {
    assert.deepEqual(
      verifyModeParity({
        leaseMode: "read-only",
        payloadMode: "read-only",
        localAllowWrite: false,
      }),
      { ok: true },
    );
    assert.deepEqual(
      verifyModeParity({
        leaseMode: "read-only",
        payloadMode: "read-only",
        localAllowWrite: true,
      }),
      { ok: true },
    );
    assert.deepEqual(
      verifyModeParity({
        leaseMode: "workspace-write",
        payloadMode: "workspace-write",
        localAllowWrite: true,
      }),
      { ok: true },
    );

    const noLocalWrite = verifyModeParity({
      leaseMode: "workspace-write",
      payloadMode: "workspace-write",
      localAllowWrite: false,
    });
    assert.equal(noLocalWrite.ok, false);

    const mismatchedLeasePayload = verifyModeParity({
      leaseMode: "read-only",
      payloadMode: "workspace-write",
      localAllowWrite: true,
    });
    assert.equal(mismatchedLeasePayload.ok, false);

    const mismatchedReverse = verifyModeParity({
      leaseMode: "workspace-write",
      payloadMode: "read-only",
      localAllowWrite: true,
    });
    assert.equal(mismatchedReverse.ok, false);
  });
});

describe("ledger math, token parsing, and ledger schemas", () => {
  it("calculates points accurately using Section 7.2 weights", () => {
    assert.deepEqual(DEFAULT_POINT_WEIGHTS, {
      uncachedInput: 1.0,
      cachedInput: 0.1,
      output: 4.0,
    });

    // uncached = 10_000 - 4_000 = 6_000
    // points = round(6_000 * 1.0 + 4_000 * 0.1 + 1_500 * 4.0) = 6000 + 400 + 6000 = 12400
    assert.equal(
      calculatePoints({
        input_tokens: 10_000,
        cached_input_tokens: 4_000,
        output_tokens: 1_500,
      }),
      12_400,
    );

    // Clamps uncached input at 0 if cached exceeds total input
    assert.equal(
      calculatePoints({
        input_tokens: 100,
        cached_input_tokens: 250,
        output_tokens: 10,
      }),
      Math.round(250 * 0.1 + 10 * 4.0),
    );

    // Fractional rounding
    assert.equal(
      calculatePoints({
        input_tokens: 15,
        cached_input_tokens: 15,
        output_tokens: 0,
      }),
      2,
    );

    assert.equal(
      calculatePoints({
        input_tokens: 0,
        cached_input_tokens: 0,
        output_tokens: 0,
      }),
      0,
    );
  });

  it("formats compact tokens and parses token limits safely", () => {
    assert.equal(formatCompactTokens(0), "0");
    assert.equal(formatCompactTokens(999), "999");
    assert.equal(formatCompactTokens(1_000), "1k");
    assert.equal(formatCompactTokens(1_500), "1.5k");
    assert.equal(formatCompactTokens(48_210), "48.2k");
    assert.equal(formatCompactTokens(500_000), "500k");
    assert.equal(formatCompactTokens(999_999), "1m");
    assert.equal(formatCompactTokens(1_500_000), "1.5m");
    assert.equal(formatCompactTokens(2_000_000), "2m");
    assert.equal(formatCompactTokens(1_000_000_000), "1b");
    assert.throws(() => formatCompactTokens(-1));
    assert.throws(() => formatCompactTokens(Number.NaN));

    assert.equal(parseTokenLimit("500k"), 500_000);
    assert.equal(parseTokenLimit("500K"), 500_000);
    assert.equal(parseTokenLimit("1.5m"), 1_500_000);
    assert.equal(parseTokenLimit("2m"), 2_000_000);
    assert.equal(parseTokenLimit("1b"), 1_000_000_000);
    assert.equal(parseTokenLimit("0.5k"), 500);
    assert.equal(parseTokenLimit("1.50k"), 1_500);
    assert.equal(parseTokenLimit(" 250000 "), 250_000);

    assert.throws(() => parseTokenLimit(""));
    assert.throws(() => parseTokenLimit("0"));
    assert.throws(() => parseTokenLimit("0k"));
    assert.throws(() => parseTokenLimit("-500k"));
    assert.throws(() => parseTokenLimit("1.5"));
    assert.throws(() => parseTokenLimit("0.0001k"));
    assert.throws(() => parseTokenLimit("500g"));
    assert.throws(() => parseTokenLimit("abc"));
  });

  it("validates LedgerEntrySchema, PeerLedgerSummarySchema, and LedgerResponseSchema", () => {
    const entry = {
      entry_id: "le_01",
      task_id: "t_9c1a",
      turn_index: 1,
      borrower_id: BOB_ID,
      borrower_handle: "bob",
      lender_id: ALICE_ID,
      lender_handle: "alice",
      mode: "read-only" as const,
      input_tokens: 10_000,
      cached_input_tokens: 4_000,
      output_tokens: 1_500,
      duration_ms: 4_200,
      points: 12_400,
      recorded_at: NOW_MS,
    };
    const peerSummary = {
      peer_id: ALICE_ID,
      handle: "alice",
      lent_turns: 1,
      borrowed_turns: 2,
      lent_input_tokens: 10_000,
      lent_cached_input_tokens: 4_000,
      lent_output_tokens: 1_500,
      borrowed_input_tokens: 20_000,
      borrowed_cached_input_tokens: 0,
      borrowed_output_tokens: 3_000,
      lent_points: 12_400,
      borrowed_points: 32_000,
      net_points: -19_600,
    };
    assert.equal(UsageStatsSchema.safeParse({ input_tokens: -1, cached_input_tokens: 0, output_tokens: 0 }).success, false);
    assert.equal(LedgerEntrySchema.safeParse(entry).success, true);
    assert.equal(PeerLedgerSummarySchema.safeParse(peerSummary).success, true);
    assert.equal(
      LedgerResponseSchema.safeParse({
        since: null,
        peers: [peerSummary],
        entries: [entry],
      }).success,
      true,
    );
  });
});

describe("common primitives and REST API DTOs", () => {
  it("validates PeerIdSchema, HandleSchema, normalizeHandle, and timestamps", () => {
    assert.equal(PeerIdSchema.safeParse(ALICE_ID).success, true);
    assert.equal(PeerIdSchema.safeParse(ALICE_ID.toUpperCase()).success, false);
    assert.equal(PeerIdSchema.safeParse("abc").success, false);

    assert.equal(HandleSchema.safeParse("alice_01-dev").success, true);
    assert.equal(HandleSchema.safeParse("@alice").success, false);
    assert.equal(HandleSchema.safeParse("Alice").success, false);
    assert.equal(HandleSchema.safeParse("-alice").success, false);
    assert.equal(HandleSchema.safeParse("a".repeat(33)).success, false);

    assert.equal(normalizeHandle("  @Alice_1 "), "alice_1");
    assert.throws(() => normalizeHandle("@@@"));

    assert.equal(IsoTimestampSchema.safeParse("2026-04-01T12:00:00Z").success, true);
    assert.equal(IsoTimestampSchema.safeParse("2026-04-01T12:00:00+08:00").success, true);
    assert.equal(IsoTimestampSchema.safeParse("not-a-date").success, false);
    assert.equal(EpochMsSchema.safeParse(NOW_MS).success, true);
    assert.equal(EpochMsSchema.safeParse(-1).success, false);
  });

  it("validates REST health, join, peers, gate, and pool DTOs", () => {
    assert.equal(
      HealthResponseSchema.safeParse({
        ok: true,
        version: "0.1.0",
        protocol_version: "0.2.0",
        server_time: NOW_MS,
      }).success,
      true,
    );
    assert.equal(
      JoinRequestSchema.safeParse({
        invite_token: "inv_secret",
        handle: "alice",
        peer_id: ALICE_ID,
        sign_pub: SAMPLE_PEER_ALICE.sign_pub,
        enc_pub: SAMPLE_PEER_ALICE.enc_pub,
        key_bind_sig: SAMPLE_PEER_ALICE.key_bind_sig,
      }).success,
      true,
    );
    assert.equal(
      JoinResponseSchema.safeParse({
        peer_id: ALICE_ID,
        handle: "alice",
        coordinator_version: "0.1.0",
      }).success,
      true,
    );
    assert.equal(PeerInfoSchema.safeParse(SAMPLE_PEER_ALICE).success, true);
    assert.equal(PeersResponseSchema.safeParse({ peers: [SAMPLE_PEER_ALICE, SAMPLE_PEER_BOB] }).success, true);

    const openParsed = GateOpenRequestSchema.parse({
      max_tasks: 3,
      max_tokens: 500_000,
      expires_at: NOW_MS + 7_200_000,
    });
    assert.equal(openParsed.allow_write, false);

    assert.equal(GateCloseRequestSchema.safeParse({ mode: "drain" }).success, true);
    assert.equal(GateCloseRequestSchema.safeParse({ mode: "kill" }).success, true);
    assert.equal(GateCloseRequestSchema.safeParse({ mode: "force" }).success, false);

    const poolEntry = {
      peer_id: ALICE_ID,
      handle: "alice",
      status: "OPEN" as const,
      allow_write: false,
      max_tasks: 3,
      tasks_used: 1,
      max_tokens: 500_000,
      tokens_used: 48_210,
      busy: false,
      opened_at: NOW_MS - 60_000,
      expires_at: NOW_MS + 7_140_000,
      last_heartbeat: NOW_MS,
    };
    assert.equal(PoolEntrySchema.safeParse(poolEntry).success, true);
    assert.equal(PoolResponseSchema.safeParse({ gates: [poolEntry] }).success, true);
  });

  it("validates task lease, detail, blob, decision, result, followup, and close DTOs", () => {
    assert.equal(
      LeaseRequestSchema.safeParse({
        mode: "read-only",
        target_peer: "alice",
        estimated_bytes: 12_345,
        title: "Review auth race",
        wait_ms: 30_000,
      }).success,
      true,
    );
    assert.equal(
      LeaseResponseSchema.safeParse({
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        lease_expires_at: NOW_MS + 60_000,
        mode: "read-only",
        lender: SAMPLE_PEER_ALICE,
      }).success,
      true,
    );

    const taskSummary = {
      task_id: "t_9c1a",
      borrower_id: BOB_ID,
      borrower_handle: "bob",
      lender_id: ALICE_ID,
      lender_handle: "alice",
      mode: "read-only" as const,
      status: "ACTIVE" as const,
      current_turn: 1,
      current_turn_status: "RESULT_READY" as const,
      title: "Review auth race",
      created_at: NOW_MS,
      updated_at: NOW_MS + 10_000,
      closed_at: null,
    };
    const turnSummary = {
      task_id: "t_9c1a",
      turn_index: 1,
      lease_epoch: 4,
      lender_id: ALICE_ID,
      status: "RESULT_READY" as const,
      request_blob: "blob_req_1",
      result_blob: "blob_res_1",
      input_tokens: 1_000,
      cached_input_tokens: 200,
      output_tokens: 500,
      duration_ms: 3_500,
      error_code: null,
      lease_expires_at: NOW_MS + 60_000,
      review_expires_at: NOW_MS + 300_000,
      created_at: NOW_MS,
      completed_at: NOW_MS + 10_000,
    };
    assert.equal(TaskSummarySchema.safeParse(taskSummary).success, true);
    assert.equal(TurnSummarySchema.safeParse(turnSummary).success, true);
    assert.equal(TaskListResponseSchema.safeParse({ tasks: [taskSummary] }).success, true);
    assert.equal(
      TaskDetailResponseSchema.safeParse({
        task: taskSummary,
        turns: [turnSummary],
        lender: SAMPLE_PEER_ALICE,
        borrower: SAMPLE_PEER_BOB,
      }).success,
      true,
    );
    assert.equal(
      TaskCancelResponseSchema.safeParse({
        task_id: "t_9c1a",
        status: "CANCELLED",
        cancelled_turn: 1,
        turn_status: "CANCELLED",
      }).success,
      true,
    );

    assert.equal(
      BlobUploadResponseSchema.safeParse({
        blob_id: "blob_req_1",
        expires_at: NOW_MS + 900_000,
      }).success,
      true,
    );
    assert.equal(
      BlobAckResponseSchema.safeParse({ acked: true, burned: true }).success,
      true,
    );
    assert.equal(
      BlobAckResponseSchema.safeParse({ acked: true, burned: false }).success,
      false,
    );

    assert.equal(
      DecisionRequestSchema.safeParse({
        decision: "approve",
        lease_epoch: 4,
      }).success,
      true,
    );
    assert.equal(
      DecisionRequestSchema.safeParse({
        decision: "auto",
        lease_epoch: 4,
      }).success,
      false,
    );
    assert.equal(
      DecisionResponseSchema.safeParse({
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        status: "APPROVED",
        tasks_used: 1,
      }).success,
      true,
    );

    assert.equal(
      TurnResultUploadMetaSchema.safeParse({
        lease_epoch: 4,
        status: "succeeded",
        usage: { input_tokens: 100, cached_input_tokens: 50, output_tokens: 20 },
        duration_ms: 1_200,
      }).success,
      true,
    );
    assert.equal(
      TurnResultUploadResponseSchema.safeParse({
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        status: "RESULT_READY",
        result_blob_id: "blob_res_1",
        points_recorded: 135,
      }).success,
      true,
    );

    assert.equal(
      FollowupRequestSchema.safeParse({ estimated_bytes: 512 }).success,
      true,
    );
    assert.equal(
      FollowupResponseSchema.safeParse({
        status: "LEASED",
        task_id: "t_9c1a",
        turn_index: 2,
        lease_epoch: 5,
        lease_expires_at: NOW_MS + 60_000,
        mode: "read-only",
        lender: SAMPLE_PEER_ALICE,
      }).success,
      true,
    );
    assert.equal(
      FollowupResponseSchema.safeParse({
        status: "REROUTE_CONFIRM_REQUIRED",
        reason: "original lender offline",
        original_lender_id: ALICE_ID,
        candidates: [SAMPLE_PEER_BOB],
      }).success,
      true,
    );

    assert.equal(
      CloseTaskResponseSchema.safeParse({
        task_id: "t_9c1a",
        status: "CLOSED",
        closed_at: NOW_MS + 20_000,
      }).success,
      true,
    );
    assert.equal(
      ErrorResponseSchema.safeParse({
        error: { code: "STALE_EPOCH", message: "lease_epoch is outdated" },
      }).success,
      true,
    );
  });
});

describe("E2EE payloads, inspection, WebSocket frames, and IPC protocol", () => {
  it("validates E2EE payloads and rejects unsafe manifest paths", () => {
    assert.equal(
      ManifestEntrySchema.safeParse({
        path: "src/index.ts",
        mode: 0o644,
        size: 1024,
        sha256: SHA256_A,
      }).success,
      true,
    );

    for (const unsafePath of [
      "/etc/passwd",
      "../escape.ts",
      "a/../b.ts",
      ".git/config",
      ".git",
      "dir/",
      "a\\b.ts",
      "a//b.ts",
      "bad\0file.ts",
    ]) {
      assert.equal(
        ManifestEntrySchema.safeParse({
          path: unsafePath,
          mode: 0o644,
          size: 10,
          sha256: SHA256_A,
        }).success,
        false,
        `expected unsafe manifest path to be rejected: ${unsafePath}`,
      );
    }

    assert.equal(
      RequestPayloadSchema.safeParse({
        v: 1,
        task_id: "t_9c1a",
        turn_index: 1,
        mode: "read-only",
        prompt: "Audit src/index.ts for race conditions",
        model_hint: "gpt-5.4",
        manifest: [
          { path: "src/index.ts", mode: 0o644, size: 120, sha256: SHA256_A },
        ],
        archive_tar_gz_b64: "H4sIAAAAAAAA/w==",
      }).success,
      true,
    );

    assert.equal(
      FollowupPayloadSchema.safeParse({
        v: 1,
        task_id: "t_9c1a",
        turn_index: 2,
        mode: "workspace-write",
        prompt: "Apply fix to src/index.ts",
        expected_base_tree_sha256: SHA256_A,
      }).success,
      true,
    );
    assert.equal(
      FollowupPayloadSchema.safeParse({
        v: 1,
        task_id: "t_9c1a",
        turn_index: 1,
        mode: "read-only",
        prompt: "Cannot have turn_index 1 for followup",
      }).success,
      false,
    );

    assert.equal(
      ResultPayloadSchema.safeParse({
        v: 1,
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        status: "succeeded",
        assistant_message: "Found no issues.",
        patch_diff: "",
        changed_files: [],
        usage: { input_tokens: 500, cached_input_tokens: 100, output_tokens: 80 },
        base_tree_sha256: SHA256_A,
        result_tree_sha256: SHA256_B,
        duration_ms: 2_300,
      }).success,
      true,
    );
  });

  it("validates inspection and risk report schemas", () => {
    const report = {
      risk_level: "medium" as const,
      summary: "Contains package.json script",
      findings: [
        {
          category: "install_hook",
          severity: "medium" as const,
          evidence: "postinstall script detected",
          file: "package.json",
        },
      ],
      recommended_action: "review_carefully" as const,
    };
    assert.equal(RiskReportSchema.safeParse(report).success, true);

    assert.equal(
      InspectOutputSchema.safeParse({
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        borrower_handle: "bob",
        borrower_peer_id: BOB_ID,
        mode: "read-only",
        content_sha256: SHA256_A,
        quarantine_path: "/home/alice/.local/state/token-bank/runs/r1/quarantine",
        untrusted_prompt: "Check auth",
        manifest: [{ path: "package.json", mode: 0o644, size: 80, sha256: SHA256_B }],
        static_flags: [
          {
            category: "config_file",
            severity: "high",
            detail: "AGENTS.md present in snapshot",
            file: "AGENTS.md",
          },
        ],
        reviewer_report: report,
        review_expires_at: NOW_MS + 300_000,
      }).success,
      true,
    );
  });

  it("validates all 11 WebSocket frame types in WsClientFrameSchema and WsServerFrameSchema", () => {
    const clientFrames = [
      {
        type: "AUTH",
        peer_id: ALICE_ID,
        nonce: "00112233445566778899aabbccddeeff",
        signature: "sig_abc123",
      },
      {
        type: "HEARTBEAT",
        ts: NOW_MS,
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        turn_status: "RUNNING",
      },
      {
        type: "TURN_PENDING_REVIEW",
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        review_expires_at: NOW_MS + 300_000,
      },
    ];
    for (const frame of clientFrames) {
      assert.equal(WsClientFrameSchema.safeParse(frame).success, true);
    }

    const serverFrames = [
      { type: "CHALLENGE", nonce: "0011223344556677", server_time: NOW_MS },
      { type: "AUTH_OK", peer_id: ALICE_ID, handle: "alice" },
      { type: "AUTH_ERROR", code: "BAD_SIG", message: "Invalid signature" },
      { type: "HEARTBEAT", ts: NOW_MS },
      {
        type: "TASK_ASSIGNED",
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        mode: "read-only",
        blob_id: "blob_req_1",
        borrower_id: BOB_ID,
        borrower_handle: "bob",
        lease_expires_at: NOW_MS + 60_000,
      },
      {
        type: "TURN_PENDING_REVIEW",
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        review_expires_at: NOW_MS + 300_000,
      },
      {
        type: "TURN_REJECTED",
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        status: "REJECTED",
        reason_code: "OWNER_REJECTED",
      },
      {
        type: "RESULT_READY",
        task_id: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        result_blob_id: "blob_res_1",
        status: "succeeded",
      },
      { type: "TASK_CLOSED", task_id: "t_9c1a", closed_at: NOW_MS + 10_000 },
      { type: "TASK_CANCELLED", task_id: "t_9c1a", turn_index: 1, lease_epoch: 4 },
    ];
    for (const frame of serverFrames) {
      assert.equal(WsServerFrameSchema.safeParse(frame).success, true);
    }

    assert.equal(WsClientFrameSchema.safeParse({ type: "CHALLENGE", nonce: "x", server_time: NOW_MS }).success, false);
    assert.equal(WsServerFrameSchema.safeParse({ type: "AUTH", peer_id: ALICE_ID, nonce: "x", signature: "y" }).success, false);
  });

  it("validates local IPC socket request and response schemas", () => {
    assert.equal(ApprovalCodeSchema.safeParse("7K4P9M").success, true);
    assert.equal(ApprovalCodeSchema.safeParse("7K4P9").success, false);

    assert.equal(IpcRequestSchema.safeParse({ type: "inspect", taskId: "t_9c1a" }).success, true);
    assert.equal(
      IpcRequestSchema.safeParse({
        type: "approve",
        taskId: "t_9c1a",
        code: "7K4P9M",
        contentSha256: SHA256_A,
      }).success,
      true,
    );
    assert.equal(
      IpcRequestSchema.safeParse({
        type: "approve",
        taskId: "t_9c1a",
        code: "bad",
      }).success,
      false,
    );
    assert.equal(
      IpcRequestSchema.safeParse({
        type: "reject",
        taskId: "t_9c1a",
        reason: "Suspicious postinstall script",
      }).success,
      true,
    );
    assert.equal(IpcRequestSchema.safeParse({ type: "list_pending" }).success, true);

    assert.equal(
      IpcResponseSchema.safeParse({
        ok: true,
        type: "approve",
        taskId: "t_9c1a",
        turn_index: 1,
        lease_epoch: 4,
        status: "APPROVED",
      }).success,
      true,
    );
    assert.equal(
      IpcResponseSchema.safeParse({
        ok: true,
        type: "list_pending",
        pending: [
          {
            task_id: "t_9c1a",
            turn_index: 1,
            lease_epoch: 4,
            borrower_handle: "bob",
            borrower_peer_id: BOB_ID,
            mode: "read-only",
            content_sha256: SHA256_A,
            file_count: 14,
            static_flag_count: 0,
            review_expires_at: NOW_MS + 300_000,
          },
        ],
      }).success,
      true,
    );
    assert.equal(
      IpcResponseSchema.safeParse({
        ok: false,
        type: "error",
        code: "INVALID_CODE",
        message: "Approval code mismatch",
      }).success,
      true,
    );
  });
});
