import { mkdirSync } from "node:fs";
import path from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import {
  calculatePoints,
  type GateStatus,
  type LedgerEntry,
  type LedgerResponse,
  type PeerInfo,
  type PeerLedgerSummary,
  type PeerStatus,
  type TaskMode,
  type TaskStatus,
  type TaskSummary,
  type TurnStatus,
  type TurnSummary,
  type UsageStats,
} from "@token-bank/protocol";

export interface InviteRow {
  invite_id: string;
  token_hash: string;
  label: string | null;
  expires_at: number;
  redeemed_by: string | null;
  redeemed_at: number | null;
  revoked_at: number | null;
  created_at: number;
}

export interface MemberRow {
  peer_id: string;
  handle: string;
  sign_pub: string;
  enc_pub: string;
  key_bind_sig: string;
  status: PeerStatus;
  created_at: number;
}

export interface GateRow {
  peer_id: string;
  status: GateStatus;
  allow_write: number;
  max_tasks: number;
  tasks_used: number;
  max_tokens: number;
  tokens_used: number;
  active_task_id: string | null;
  opened_at: number;
  expires_at: number;
  last_heartbeat: number;
}

export interface TaskRow {
  task_id: string;
  borrower_id: string;
  lender_id: string;
  mode: TaskMode;
  status: TaskStatus;
  current_turn: number;
  title: string | null;
  created_at: number;
  updated_at: number;
  closed_at: number | null;
}

export interface TurnRow {
  task_id: string;
  turn_index: number;
  lease_epoch: number;
  lender_id: string;
  status: TurnStatus;
  request_blob: string | null;
  result_blob: string | null;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  duration_ms: number;
  error_code: string | null;
  lease_expires: number;
  review_expires: number | null;
  last_heartbeat: number | null;
  created_at: number;
  completed_at: number | null;
}

export type BlobKind = "request" | "result";

export interface BlobRow {
  blob_id: string;
  task_id: string;
  turn_index: number;
  lease_epoch: number;
  sender_id: string;
  recipient_id: string;
  kind: BlobKind;
  size_bytes: number;
  storage_path: string;
  acked_at: number | null;
  expires_at: number;
  created_at: number;
}

export interface LedgerEntryRow {
  entry_id: string;
  task_id: string;
  turn_index: number;
  borrower_id: string;
  lender_id: string;
  mode: TaskMode;
  input_tokens: number;
  cached_tokens: number;
  output_tokens: number;
  duration_ms: number;
  points: number;
  recorded_at: number;
}

const SCHEMA_SQL = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS sequences (
  name           TEXT PRIMARY KEY,
  value          INTEGER NOT NULL
);

INSERT OR IGNORE INTO sequences (name, value) VALUES ('lease_epoch', 0);

CREATE TABLE IF NOT EXISTS invites (
  invite_id      TEXT PRIMARY KEY,
  token_hash     TEXT NOT NULL UNIQUE,
  label          TEXT,
  expires_at     INTEGER NOT NULL,
  redeemed_by    TEXT,
  redeemed_at    INTEGER,
  revoked_at     INTEGER,
  created_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS members (
  peer_id        TEXT PRIMARY KEY,
  handle         TEXT NOT NULL UNIQUE,
  sign_pub       TEXT NOT NULL,
  enc_pub        TEXT NOT NULL,
  key_bind_sig   TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'active',
  created_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS gates (
  peer_id        TEXT PRIMARY KEY REFERENCES members(peer_id),
  status         TEXT NOT NULL,
  allow_write    INTEGER NOT NULL DEFAULT 0,
  max_tasks      INTEGER NOT NULL,
  tasks_used     INTEGER NOT NULL DEFAULT 0,
  max_tokens     INTEGER NOT NULL,
  tokens_used    INTEGER NOT NULL DEFAULT 0,
  active_task_id TEXT,
  opened_at      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  last_heartbeat INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  task_id        TEXT PRIMARY KEY,
  borrower_id    TEXT NOT NULL REFERENCES members(peer_id),
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  mode           TEXT NOT NULL,
  status         TEXT NOT NULL,
  current_turn   INTEGER NOT NULL DEFAULT 1,
  title          TEXT,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  closed_at      INTEGER
);

CREATE TABLE IF NOT EXISTS turns (
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  turn_index     INTEGER NOT NULL,
  lease_epoch    INTEGER NOT NULL,
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  status         TEXT NOT NULL,
  request_blob   TEXT,
  result_blob    TEXT,
  input_tokens   INTEGER NOT NULL DEFAULT 0,
  cached_tokens  INTEGER NOT NULL DEFAULT 0,
  output_tokens  INTEGER NOT NULL DEFAULT 0,
  duration_ms    INTEGER NOT NULL DEFAULT 0,
  error_code     TEXT,
  lease_expires  INTEGER NOT NULL,
  review_expires INTEGER,
  last_heartbeat INTEGER,
  created_at     INTEGER NOT NULL,
  completed_at   INTEGER,
  PRIMARY KEY (task_id, turn_index)
);

CREATE TABLE IF NOT EXISTS blobs (
  blob_id        TEXT PRIMARY KEY,
  task_id        TEXT NOT NULL,
  turn_index     INTEGER NOT NULL,
  lease_epoch    INTEGER NOT NULL,
  sender_id      TEXT NOT NULL,
  recipient_id   TEXT NOT NULL,
  kind           TEXT NOT NULL,
  size_bytes     INTEGER NOT NULL,
  storage_path   TEXT NOT NULL,
  acked_at       INTEGER,
  expires_at     INTEGER NOT NULL,
  created_at     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_entries (
  entry_id       TEXT PRIMARY KEY,
  task_id        TEXT NOT NULL,
  turn_index     INTEGER NOT NULL,
  borrower_id    TEXT NOT NULL REFERENCES members(peer_id),
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  mode           TEXT NOT NULL,
  input_tokens   INTEGER NOT NULL,
  cached_tokens  INTEGER NOT NULL,
  output_tokens  INTEGER NOT NULL,
  duration_ms    INTEGER NOT NULL,
  points         INTEGER NOT NULL,
  recorded_at    INTEGER NOT NULL,
  UNIQUE (task_id, turn_index)
);

CREATE INDEX IF NOT EXISTS idx_gates_status_expires ON gates (status, expires_at);
CREATE INDEX IF NOT EXISTS idx_tasks_borrower ON tasks (borrower_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_lender ON tasks (lender_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_turns_status ON turns (status);
CREATE INDEX IF NOT EXISTS idx_blobs_expires ON blobs (expires_at);
CREATE INDEX IF NOT EXISTS idx_ledger_recorded ON ledger_entries (recorded_at);
`;

export function openCoordinatorDb(dbPath: string): DatabaseSync {
  if (dbPath !== ":memory:") {
    mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(dbPath, { timeout: 5000 });
  db.exec(SCHEMA_SQL);
  ensureColumn(db, "tasks", "title", "TEXT");
  ensureColumn(db, "turns", "last_heartbeat", "INTEGER");
  return db;
}

function ensureColumn(db: DatabaseSync, table: string, column: string, definition: string): void {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!columns.some((col) => col.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
  }
}

let savepointCounter = 0;

/**
 * Executes `fn` inside an immediate SQLite write transaction (`BEGIN IMMEDIATE`).
 * Uses nested savepoints if already inside a transaction on this connection.
 */
export function runImmediateTx<T>(db: DatabaseSync, fn: () => T): T {
  if (db.isTransaction) {
    savepointCounter += 1;
    const sp = `tb_sp_${savepointCounter}`;
    db.exec(`SAVEPOINT ${sp}`);
    try {
      const result = fn();
      db.exec(`RELEASE SAVEPOINT ${sp}`);
      return result;
    } catch (err) {
      try {
        db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
        db.exec(`RELEASE SAVEPOINT ${sp}`);
      } catch {
        // Ignore rollback failure on already-aborted transaction
      }
      throw err;
    }
  }

  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (err) {
    try {
      if (db.isTransaction) {
        db.exec("ROLLBACK");
      }
    } catch {
      // Ignore rollback failure if SQLite already rolled back
    }
    throw err;
  }
}

/**
 * Allocates the next strictly monotonic `lease_epoch`.
 * Must be called inside `runImmediateTx`.
 */
export function nextLeaseEpoch(db: DatabaseSync): number {
  const maxTurnRow = db
    .prepare("SELECT COALESCE(MAX(lease_epoch), 0) AS max_epoch FROM turns")
    .get() as { max_epoch: number };
  const row = db
    .prepare(
      `UPDATE sequences
       SET value = MAX(value, ?) + 1
       WHERE name = 'lease_epoch'
       RETURNING value`,
    )
    .get(maxTurnRow.max_epoch) as { value: number } | undefined;
  if (!row) {
    throw new Error("lease_epoch sequence row missing");
  }
  return row.value;
}

export function memberRowToPeerInfo(row: MemberRow): PeerInfo {
  return {
    peer_id: row.peer_id,
    handle: row.handle,
    sign_pub: row.sign_pub,
    enc_pub: row.enc_pub,
    key_bind_sig: row.key_bind_sig,
    status: row.status,
    created_at: row.created_at,
  };
}

export function getMemberByPeerId(db: DatabaseSync, peerId: string): MemberRow | undefined {
  return db
    .prepare("SELECT * FROM members WHERE peer_id = ?")
    .get(peerId) as MemberRow | undefined;
}

export function getMemberByHandle(db: DatabaseSync, handle: string): MemberRow | undefined {
  return db
    .prepare("SELECT * FROM members WHERE handle = ?")
    .get(handle) as MemberRow | undefined;
}

export function listMembers(db: DatabaseSync, opts?: { includeRevoked?: boolean }): MemberRow[] {
  if (opts?.includeRevoked) {
    return db
      .prepare("SELECT * FROM members ORDER BY created_at ASC, handle ASC")
      .all() as unknown as MemberRow[];
  }
  return db
    .prepare("SELECT * FROM members WHERE status = 'active' ORDER BY created_at ASC, handle ASC")
    .all() as unknown as MemberRow[];
}

export interface RevokeMemberResult {
  member: MemberRow | null;
  cancelledTaskIds: string[];
}

/**
 * Revokes a member by `peer_id` or normalized `handle` and terminates any active gate/turn.
 */
export function revokeMember(
  db: DatabaseSync,
  peerOrHandle: string,
  now: number = Date.now(),
): RevokeMemberResult {
  const normalized = peerOrHandle.trim().replace(/^@+/, "").toLowerCase();
  return runImmediateTx(db, () => {
    const member = db
      .prepare("SELECT * FROM members WHERE peer_id = ? OR handle = ?")
      .get(peerOrHandle.trim(), normalized) as MemberRow | undefined;
    if (!member) {
      return { member: null, cancelledTaskIds: [] };
    }

    db.prepare("UPDATE members SET status = 'revoked' WHERE peer_id = ?").run(member.peer_id);

    const cancelledTaskIds: string[] = [];
    const gate = db
      .prepare("SELECT * FROM gates WHERE peer_id = ?")
      .get(member.peer_id) as GateRow | undefined;
    if (gate) {
      if (gate.active_task_id) {
        const task = db
          .prepare("SELECT * FROM tasks WHERE task_id = ?")
          .get(gate.active_task_id) as TaskRow | undefined;
        if (task && task.status === "ACTIVE") {
          db.prepare(
            `UPDATE turns
             SET status = 'CANCELLED', error_code = 'MEMBER_REVOKED', completed_at = COALESCE(completed_at, ?)
             WHERE task_id = ? AND turn_index = ?
               AND status NOT IN ('TURN_COMPLETED', 'REJECTED', 'REVIEW_EXPIRED', 'INTERRUPTED', 'FAILED', 'CANCELLED', 'EXPIRED')`,
          ).run(now, task.task_id, task.current_turn);
          db.prepare(
            `UPDATE tasks
             SET status = 'CANCELLED', updated_at = ?, closed_at = COALESCE(closed_at, ?)
             WHERE task_id = ? AND status = 'ACTIVE'`,
          ).run(now, now, task.task_id);
          cancelledTaskIds.push(task.task_id);
        }
      }
      db.prepare("UPDATE gates SET status = 'CLOSED', active_task_id = NULL WHERE peer_id = ?").run(
        member.peer_id,
      );
    }

    const updated = db
      .prepare("SELECT * FROM members WHERE peer_id = ?")
      .get(member.peer_id) as unknown as MemberRow;
    return { member: updated, cancelledTaskIds };
  });
}

export function getInviteById(db: DatabaseSync, inviteId: string): InviteRow | undefined {
  return db
    .prepare("SELECT * FROM invites WHERE invite_id = ?")
    .get(inviteId) as InviteRow | undefined;
}

export function getInviteByTokenHash(db: DatabaseSync, tokenHash: string): InviteRow | undefined {
  return db
    .prepare("SELECT * FROM invites WHERE token_hash = ?")
    .get(tokenHash) as InviteRow | undefined;
}

export function listInvites(
  db: DatabaseSync,
  opts?: { includeAll?: boolean; now?: number },
): InviteRow[] {
  if (opts?.includeAll) {
    return db
      .prepare("SELECT * FROM invites ORDER BY created_at DESC")
      .all() as unknown as InviteRow[];
  }
  const now = opts?.now ?? Date.now();
  return db
    .prepare(
      `SELECT * FROM invites
       WHERE redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?
       ORDER BY created_at DESC`,
    )
    .all(now) as unknown as InviteRow[];
}

export function getGateByPeerId(db: DatabaseSync, peerId: string): GateRow | undefined {
  return db
    .prepare("SELECT * FROM gates WHERE peer_id = ?")
    .get(peerId) as GateRow | undefined;
}

export function getTaskById(db: DatabaseSync, taskId: string): TaskRow | undefined {
  return db
    .prepare("SELECT * FROM tasks WHERE task_id = ?")
    .get(taskId) as TaskRow | undefined;
}

export function getTurn(db: DatabaseSync, taskId: string, turnIndex: number): TurnRow | undefined {
  return db
    .prepare("SELECT * FROM turns WHERE task_id = ? AND turn_index = ?")
    .get(taskId, turnIndex) as TurnRow | undefined;
}

export function listTurnsForTask(db: DatabaseSync, taskId: string): TurnRow[] {
  return db
    .prepare("SELECT * FROM turns WHERE task_id = ? ORDER BY turn_index ASC")
    .all(taskId) as unknown as TurnRow[];
}

export function listTasksForPeer(
  db: DatabaseSync,
  peerId: string,
  opts?: { role?: "borrower" | "lender" | "all"; status?: TaskStatus; limit?: number },
): TaskSummary[] {
  const conditions: string[] = [];
  const params: SQLInputValue[] = [];

  if (opts?.role === "borrower") {
    conditions.push("t.borrower_id = ?");
    params.push(peerId);
  } else if (opts?.role === "lender") {
    conditions.push("t.lender_id = ?");
    params.push(peerId);
  } else {
    conditions.push("(t.borrower_id = ? OR t.lender_id = ?)");
    params.push(peerId, peerId);
  }

  if (opts?.status) {
    conditions.push("t.status = ?");
    params.push(opts.status);
  }

  const limit = opts?.limit && opts.limit > 0 ? Math.min(opts.limit, 200) : 50;
  params.push(limit);

  const sql = `
    SELECT
      t.*,
      bm.handle AS borrower_handle,
      lm.handle AS lender_handle,
      ct.status AS current_turn_status
    FROM tasks t
    LEFT JOIN members bm ON bm.peer_id = t.borrower_id
    LEFT JOIN members lm ON lm.peer_id = t.lender_id
    LEFT JOIN turns ct ON ct.task_id = t.task_id AND ct.turn_index = t.current_turn
    WHERE ${conditions.join(" AND ")}
    ORDER BY t.updated_at DESC, t.created_at DESC
    LIMIT ?
  `;
  const rows = db.prepare(sql).all(...params) as unknown as Array<
    TaskRow & {
      borrower_handle: string | null;
      lender_handle: string | null;
      current_turn_status: TurnStatus | null;
    }
  >;

  return rows.map((row) => ({
    task_id: row.task_id,
    borrower_id: row.borrower_id,
    borrower_handle: row.borrower_handle ?? undefined,
    lender_id: row.lender_id,
    lender_handle: row.lender_handle ?? undefined,
    mode: row.mode,
    status: row.status,
    current_turn: row.current_turn,
    current_turn_status: row.current_turn_status ?? undefined,
    title: row.title,
    created_at: row.created_at,
    updated_at: row.updated_at,
    closed_at: row.closed_at,
  }));
}

export function turnRowToSummary(row: TurnRow, lenderHandle?: string): TurnSummary {
  return {
    task_id: row.task_id,
    turn_index: row.turn_index,
    lease_epoch: row.lease_epoch,
    lender_id: row.lender_id,
    lender_handle: lenderHandle,
    status: row.status,
    request_blob: row.request_blob,
    result_blob: row.result_blob,
    input_tokens: row.input_tokens,
    cached_input_tokens: row.cached_tokens,
    output_tokens: row.output_tokens,
    duration_ms: row.duration_ms,
    error_code: row.error_code,
    lease_expires_at: row.lease_expires,
    review_expires_at: row.review_expires,
    created_at: row.created_at,
    completed_at: row.completed_at,
  };
}

export function getBlobById(db: DatabaseSync, blobId: string): BlobRow | undefined {
  return db
    .prepare("SELECT * FROM blobs WHERE blob_id = ?")
    .get(blobId) as BlobRow | undefined;
}

export function getLedgerEntryByTurn(
  db: DatabaseSync,
  taskId: string,
  turnIndex: number,
): LedgerEntryRow | undefined {
  return db
    .prepare("SELECT * FROM ledger_entries WHERE task_id = ? AND turn_index = ?")
    .get(taskId, turnIndex) as LedgerEntryRow | undefined;
}

export function insertLedgerEntry(
  db: DatabaseSync,
  params: {
    entryId: string;
    taskId: string;
    turnIndex: number;
    borrowerId: string;
    lenderId: string;
    mode: TaskMode;
    usage: UsageStats;
    durationMs: number;
    recordedAt: number;
  },
): LedgerEntryRow {
  const points = calculatePoints(params.usage);
  db.prepare(
    `INSERT INTO ledger_entries (
      entry_id, task_id, turn_index, borrower_id, lender_id, mode,
      input_tokens, cached_tokens, output_tokens, duration_ms, points, recorded_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    params.entryId,
    params.taskId,
    params.turnIndex,
    params.borrowerId,
    params.lenderId,
    params.mode,
    params.usage.input_tokens,
    params.usage.cached_input_tokens,
    params.usage.output_tokens,
    params.durationMs,
    points,
    params.recordedAt,
  );
  return getLedgerEntryByTurn(db, params.taskId, params.turnIndex)!;
}

export function queryLedger(
  db: DatabaseSync,
  opts?: { since?: number | null; peerId?: string },
): LedgerResponse {
  const since = opts?.since ?? null;
  const conditions: string[] = [];
  const params: SQLInputValue[] = [];

  if (since !== null) {
    conditions.push("le.recorded_at >= ?");
    params.push(since);
  }
  if (opts?.peerId) {
    conditions.push("(le.borrower_id = ? OR le.lender_id = ?)");
    params.push(opts.peerId, opts.peerId);
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
  const entryRows = db
    .prepare(
      `SELECT
        le.*,
        bm.handle AS borrower_handle,
        lm.handle AS lender_handle
      FROM ledger_entries le
      LEFT JOIN members bm ON bm.peer_id = le.borrower_id
      LEFT JOIN members lm ON lm.peer_id = le.lender_id
      ${whereClause}
      ORDER BY le.recorded_at DESC, le.task_id ASC, le.turn_index ASC`,
    )
    .all(...params) as unknown as Array<
    LedgerEntryRow & { borrower_handle: string | null; lender_handle: string | null }
  >;

  const entries: LedgerEntry[] = entryRows.map((row) => ({
    entry_id: row.entry_id,
    task_id: row.task_id,
    turn_index: row.turn_index,
    borrower_id: row.borrower_id,
    borrower_handle: row.borrower_handle ?? undefined,
    lender_id: row.lender_id,
    lender_handle: row.lender_handle ?? undefined,
    mode: row.mode,
    input_tokens: row.input_tokens,
    cached_input_tokens: row.cached_tokens,
    output_tokens: row.output_tokens,
    duration_ms: row.duration_ms,
    points: row.points,
    recorded_at: row.recorded_at,
  }));

  const allMembers = listMembers(db, { includeRevoked: true });
  const peerMap = new Map<string, PeerLedgerSummary>();

  for (const member of allMembers) {
    if (opts?.peerId && member.peer_id !== opts.peerId) {
      continue;
    }
    if (!opts?.peerId && member.status !== "active") {
      continue;
    }
    peerMap.set(member.peer_id, {
      peer_id: member.peer_id,
      handle: member.handle,
      lent_turns: 0,
      borrowed_turns: 0,
      lent_input_tokens: 0,
      lent_cached_input_tokens: 0,
      lent_output_tokens: 0,
      borrowed_input_tokens: 0,
      borrowed_cached_input_tokens: 0,
      borrowed_output_tokens: 0,
      lent_points: 0,
      borrowed_points: 0,
      net_points: 0,
    });
  }

  for (const entry of entries) {
    if (!opts?.peerId || entry.lender_id === opts.peerId) {
      const lender = peerMap.get(entry.lender_id) ?? {
        peer_id: entry.lender_id,
        handle: entry.lender_handle ?? entry.lender_id.slice(0, 8),
        lent_turns: 0,
        borrowed_turns: 0,
        lent_input_tokens: 0,
        lent_cached_input_tokens: 0,
        lent_output_tokens: 0,
        borrowed_input_tokens: 0,
        borrowed_cached_input_tokens: 0,
        borrowed_output_tokens: 0,
        lent_points: 0,
        borrowed_points: 0,
        net_points: 0,
      };
      lender.lent_turns += 1;
      lender.lent_input_tokens += entry.input_tokens;
      lender.lent_cached_input_tokens += entry.cached_input_tokens;
      lender.lent_output_tokens += entry.output_tokens;
      lender.lent_points += entry.points;
      lender.net_points = lender.lent_points - lender.borrowed_points;
      peerMap.set(entry.lender_id, lender);
    }

    if (!opts?.peerId || entry.borrower_id === opts.peerId) {
      const borrower = peerMap.get(entry.borrower_id) ?? {
        peer_id: entry.borrower_id,
        handle: entry.borrower_handle ?? entry.borrower_id.slice(0, 8),
        lent_turns: 0,
        borrowed_turns: 0,
        lent_input_tokens: 0,
        lent_cached_input_tokens: 0,
        lent_output_tokens: 0,
        borrowed_input_tokens: 0,
        borrowed_cached_input_tokens: 0,
        borrowed_output_tokens: 0,
        lent_points: 0,
        borrowed_points: 0,
        net_points: 0,
      };
      borrower.borrowed_turns += 1;
      borrower.borrowed_input_tokens += entry.input_tokens;
      borrower.borrowed_cached_input_tokens += entry.cached_input_tokens;
      borrower.borrowed_output_tokens += entry.output_tokens;
      borrower.borrowed_points += entry.points;
      borrower.net_points = borrower.lent_points - borrower.borrowed_points;
      peerMap.set(entry.borrower_id, borrower);
    }
  }

  const peers = Array.from(peerMap.values()).sort((a, b) => {
    if (b.net_points !== a.net_points) {
      return b.net_points - a.net_points;
    }
    return a.handle.localeCompare(b.handle);
  });

  return {
    since,
    peers,
    entries,
  };
}
