import { formatFingerprint, type IdentityKeys } from "@token-bank/crypto";
import {
  calculatePoints,
  formatCompactTokens,
  type InspectOutput,
  type LedgerResponse,
  type PeerInfo,
  type PoolEntry,
  type TaskDetailResponse,
  type TaskSummary,
} from "@token-bank/protocol";
import type { LocalTaskState, PinnedPeer } from "../core/contracts.js";
import { escapeAnsi, formatUntrustedPromptBlock } from "../core/index.js";

export type ColumnAlign = "left" | "right";

export interface TableColumn {
  header: string;
  align?: ColumnAlign;
}

export function formatDurationCompact(ms: number): string {
  const clamped = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(clamped / 3600);
  const minutes = Math.floor((clamped % 3600) / 60);
  const seconds = clamped % 60;
  if (hours > 0) {
    return `${String(hours).padStart(2, "0")}h ${String(minutes).padStart(2, "0")}m ${String(seconds).padStart(2, "0")}s`;
  }
  return `${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
}

export function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return "0 B";
  }
  if (bytes < 1024) {
    return `${Math.round(bytes)} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatTimestampShort(epochMs: number): string {
  const d = new Date(epochMs);
  if (Number.isNaN(d.getTime())) {
    return "-";
  }
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

function padCell(text: string, width: number, align: ColumnAlign = "left"): string {
  if (text.length >= width) {
    return text;
  }
  const pad = " ".repeat(width - text.length);
  return align === "right" ? `${pad}${text}` : `${text}${pad}`;
}

export function renderBoxTable(columns: TableColumn[], rows: string[][]): string {
  const widths = columns.map((col, idx) => {
    let maxW = col.header.length;
    for (const row of rows) {
      const cell = escapeAnsi(row[idx] ?? "");
      if (cell.length > maxW) {
        maxW = cell.length;
      }
    }
    return maxW;
  });

  const makeRule = (left: string, mid: string, right: string) =>
    `${left}${widths.map((w) => "─".repeat(w + 2)).join(mid)}${right}`;

  const renderRow = (cells: string[]) => {
    const formatted = columns.map((col, idx) => {
      const clean = escapeAnsi(cells[idx] ?? "");
      return ` ${padCell(clean, widths[idx] ?? clean.length, col.align ?? "left")} `;
    });
    return `│${formatted.join("│")}│`;
  };

  const lines: string[] = [
    makeRule("┌", "┬", "┐"),
    renderRow(columns.map((c) => c.header)),
    makeRule("├", "┼", "┤"),
  ];

  if (rows.length === 0) {
    const totalInner = widths.reduce((sum, w) => sum + w + 2, 0) + Math.max(0, columns.length - 1);
    const emptyMsg = "(none)";
    const padded = emptyMsg.padEnd(Math.max(emptyMsg.length, totalInner - 1), " ");
    lines.push(`│ ${padded}│`);
  } else {
    for (const row of rows) {
      lines.push(renderRow(row));
    }
  }

  lines.push(makeRule("└", "┴", "┘"));
  return lines.join("\n");
}

export function renderPeersTable(params: {
  ownIdentity: IdentityKeys;
  pinnedPeers: Record<string, PinnedPeer>;
  coordinatorPeers?: PeerInfo[];
}): string {
  const ownHandle = escapeAnsi(params.ownIdentity.handle ?? "me");
  const header = [
    `Own Identity: @${ownHandle} (${params.ownIdentity.peerId})`,
    `Own Fingerprint: ${formatFingerprint(params.ownIdentity.fingerprint)}`,
  ].join("\n");

  const byPeerId = new Map<
    string,
    {
      handle: string;
      peerId: string;
      fingerprint: string;
      trust: string;
      dirStatus: string;
      verifiedAt: string;
    }
  >();

  for (const pinned of Object.values(params.pinnedPeers)) {
    byPeerId.set(pinned.peerId, {
      handle: `@${escapeAnsi(pinned.handle)}`,
      peerId: pinned.peerId,
      fingerprint: formatFingerprint(pinned.fingerprint),
      trust: pinned.verified ? "verified" : "tofu-unverified",
      dirStatus: "pinned-only",
      verifiedAt: pinned.verifiedAt ? formatTimestampShort(pinned.verifiedAt) : "-",
    });
  }

  if (params.coordinatorPeers) {
    for (const peer of params.coordinatorPeers) {
      if (peer.peer_id === params.ownIdentity.peerId) {
        continue;
      }
      const existing = params.pinnedPeers[peer.peer_id];
      let trust = "unverified";
      let fp = "(fetch verify)";
      let verifiedAt = "-";

      if (existing) {
        fp = formatFingerprint(existing.fingerprint);
        verifiedAt = existing.verifiedAt ? formatTimestampShort(existing.verifiedAt) : "-";
        const keysMatch =
          existing.signPub === peer.sign_pub &&
          existing.encPub === peer.enc_pub &&
          existing.handle === peer.handle;
        trust = !keysMatch
          ? "KEY_MISMATCH"
          : existing.verified
            ? "verified"
            : "tofu-unverified";
      }

      byPeerId.set(peer.peer_id, {
        handle: `@${escapeAnsi(peer.handle)}`,
        peerId: peer.peer_id,
        fingerprint: fp,
        trust,
        dirStatus: peer.status ?? "active",
        verifiedAt,
      });
    }
  }

  const rows = [...byPeerId.values()]
    .sort((a, b) => a.handle.localeCompare(b.handle))
    .map((row) => [row.handle, row.peerId, row.fingerprint, row.trust, row.dirStatus, row.verifiedAt]);

  const table = renderBoxTable(
    [
      { header: "Peer" },
      { header: "Peer ID" },
      { header: "128-bit Fingerprint" },
      { header: "Trust" },
      { header: "Directory" },
      { header: "Verified At" },
    ],
    rows,
  );

  return `${header}\n${table}`;
}

export function renderPoolTable(
  gates: PoolEntry[],
  pinnedPeers: Record<string, PinnedPeer>,
  nowMs = Date.now(),
): string {
  const rows = gates.map((g) => {
    const pinned = pinnedPeers[g.peer_id];
    const verifiedLabel = pinned?.verified ? "yes" : pinned ? "tofu" : "no";
    const remainingMs = Math.max(0, g.expires_at - nowMs);
    return [
      `@${escapeAnsi(g.handle)}`,
      verifiedLabel,
      g.status,
      g.allow_write ? "read+write" : "read-only",
      `${g.tasks_used}/${g.max_tasks}`,
      `${formatCompactTokens(g.tokens_used)}/${formatCompactTokens(g.max_tokens)}`,
      g.busy ? "busy" : "idle",
      formatDurationCompact(remainingMs),
    ];
  });

  return renderBoxTable(
    [
      { header: "Peer" },
      { header: "Verified" },
      { header: "Gate" },
      { header: "Mode" },
      { header: "Tasks", align: "right" },
      { header: "Tokens", align: "right" },
      { header: "Slot" },
      { header: "Remaining", align: "right" },
    ],
    rows,
  );
}

export function renderStatusTable(params: {
  tasks: TaskSummary[];
  ownPeerId?: string;
  detail?: TaskDetailResponse;
  localState?: LocalTaskState | null;
}): string {
  if (params.detail) {
    const t = params.detail.task;
    const borrower = t.borrower_handle ? `@${escapeAnsi(t.borrower_handle)}` : t.borrower_id;
    const lender = t.lender_handle ? `@${escapeAnsi(t.lender_handle)}` : t.lender_id;
    const metaLines = [
      `Task: ${escapeAnsi(t.task_id)}   Status: ${t.status}   Mode: ${t.mode}   Current Turn: ${t.current_turn}`,
      `Borrower: ${borrower}   Lender: ${lender}   Updated: ${formatTimestampShort(t.updated_at)}`,
      t.title ? `Title: ${escapeAnsi(t.title)}` : undefined,
    ].filter((line): line is string => Boolean(line));

    const turnRows = params.detail.turns.map((turn) => {
      const localTurn = params.localState?.turns[String(turn.turn_index)];
      const tokens = `${formatCompactTokens(turn.input_tokens)}/${formatCompactTokens(turn.cached_input_tokens)}/${formatCompactTokens(turn.output_tokens)}`;
      const localFlag = localTurn?.ackedAt
        ? "saved+acked"
        : localTurn?.savedAt
          ? "saved"
          : turn.result_blob
            ? "blob-pending"
            : "-";
      return [
        String(turn.turn_index),
        String(turn.lease_epoch),
        turn.status,
        tokens,
        `${(turn.duration_ms / 1000).toFixed(1)}s`,
        localFlag,
        escapeAnsi(turn.error_code ?? "-"),
      ];
    });

    const table = renderBoxTable(
      [
        { header: "Turn", align: "right" },
        { header: "Epoch", align: "right" },
        { header: "Status" },
        { header: "In/Cached/Out", align: "right" },
        { header: "Duration", align: "right" },
        { header: "Local Copy" },
        { header: "Error" },
      ],
      turnRows,
    );

    return `${metaLines.join("\n")}\n${table}`;
  }

  const rows = params.tasks.map((t) => {
    const role =
      params.ownPeerId === t.borrower_id
        ? `-> @${escapeAnsi(t.lender_handle ?? t.lender_id)}`
        : params.ownPeerId === t.lender_id
          ? `<- @${escapeAnsi(t.borrower_handle ?? t.borrower_id)}`
          : `${escapeAnsi(t.borrower_handle ?? t.borrower_id)} -> ${escapeAnsi(t.lender_handle ?? t.lender_id)}`;
    const titleRaw = t.title ? escapeAnsi(t.title) : "-";
    const title = titleRaw.length > 36 ? `${titleRaw.slice(0, 33)}...` : titleRaw;
    return [
      escapeAnsi(t.task_id),
      role,
      t.mode,
      t.status,
      `${t.current_turn}${t.current_turn_status ? ` (${t.current_turn_status})` : ""}`,
      formatTimestampShort(t.updated_at),
      title,
    ];
  });

  return renderBoxTable(
    [
      { header: "Task ID" },
      { header: "Peer" },
      { header: "Mode" },
      { header: "Task Status" },
      { header: "Turn" },
      { header: "Updated" },
      { header: "Title" },
    ],
    rows,
  );
}

export function renderLedgerTable(ledger: LedgerResponse): string {
  const peerRows = ledger.peers.map((p) => {
    const netSign = p.net_points > 0 ? `+${p.net_points}` : String(p.net_points);
    const lentTokens = `${formatCompactTokens(p.lent_input_tokens)}/${formatCompactTokens(p.lent_cached_input_tokens)}/${formatCompactTokens(p.lent_output_tokens)}`;
    const borrowedTokens = `${formatCompactTokens(p.borrowed_input_tokens)}/${formatCompactTokens(p.borrowed_cached_input_tokens)}/${formatCompactTokens(p.borrowed_output_tokens)}`;
    return [
      `@${escapeAnsi(p.handle)}`,
      String(p.lent_turns),
      String(p.borrowed_turns),
      lentTokens,
      borrowedTokens,
      String(p.lent_points),
      String(p.borrowed_points),
      netSign,
    ];
  });

  const summaryTable = renderBoxTable(
    [
      { header: "Peer" },
      { header: "Lent", align: "right" },
      { header: "Borrowed", align: "right" },
      { header: "Lent (In/Cache/Out)", align: "right" },
      { header: "Borr (In/Cache/Out)", align: "right" },
      { header: "+Pts", align: "right" },
      { header: "-Pts", align: "right" },
      { header: "Net Points", align: "right" },
    ],
    peerRows,
  );

  if (ledger.entries.length === 0) {
    return summaryTable;
  }

  const entryRows = ledger.entries.slice(0, 20).map((e) => {
    const computedPts = calculatePoints({
      input_tokens: e.input_tokens,
      cached_input_tokens: e.cached_input_tokens,
      output_tokens: e.output_tokens,
    });
    const ptsLabel = computedPts === e.points ? String(e.points) : `${e.points}!`;
    return [
      formatTimestampShort(e.recorded_at),
      `${escapeAnsi(e.task_id)}#${e.turn_index}`,
      `@${escapeAnsi(e.borrower_handle ?? e.borrower_id)}`,
      `@${escapeAnsi(e.lender_handle ?? e.lender_id)}`,
      e.mode,
      `${formatCompactTokens(e.input_tokens)}/${formatCompactTokens(e.cached_input_tokens)}/${formatCompactTokens(e.output_tokens)}`,
      ptsLabel,
    ];
  });

  const entriesTable = renderBoxTable(
    [
      { header: "Recorded At" },
      { header: "Task#Turn" },
      { header: "Borrower" },
      { header: "Lender" },
      { header: "Mode" },
      { header: "In/Cache/Out", align: "right" },
      { header: "Points", align: "right" },
    ],
    entryRows,
  );

  return `${summaryTable}\n\nRecent Successful Turns (${ledger.entries.length} total):\n${entriesTable}`;
}

export function renderInspectView(inspection: InspectOutput, nowMs = Date.now()): string {
  const remainingMs = Math.max(0, inspection.review_expires_at - nowMs);
  const totalBytes = inspection.manifest.reduce((sum, entry) => sum + entry.size, 0);

  const lines: string[] = [
    `Task: ${escapeAnsi(inspection.task_id)}   Turn: ${inspection.turn_index}   Epoch: ${inspection.lease_epoch}`,
    `Borrower: @${escapeAnsi(inspection.borrower_handle)} (${inspection.borrower_peer_id})`,
    `Mode: ${inspection.mode}   Review Expires In: ${formatDurationCompact(remainingMs)}`,
    `Content SHA-256: ${inspection.content_sha256}`,
    `Quarantine Path: ${escapeAnsi(inspection.quarantine_path)}`,
    "",
    formatUntrustedPromptBlock(escapeAnsi(inspection.untrusted_prompt)),
    "",
    `Manifest (${inspection.manifest.length} files, ${formatBytesCompact(totalBytes)}):`,
  ];

  const maxManifestRows = 50;
  const manifestRows = inspection.manifest.slice(0, maxManifestRows).map((m) => [
    escapeAnsi(m.path),
    formatBytesCompact(m.size),
    m.mode.toString(8),
    m.sha256.slice(0, 12),
  ]);
  lines.push(
    renderBoxTable(
      [
        { header: "Path" },
        { header: "Size", align: "right" },
        { header: "Mode", align: "right" },
        { header: "SHA-256" },
      ],
      manifestRows,
    ),
  );
  if (inspection.manifest.length > maxManifestRows) {
    lines.push(`... (${inspection.manifest.length - maxManifestRows} more files omitted)`);
  }

  lines.push("");
  lines.push(`Static Risk Flags (${inspection.static_flags.length}):`);
  if (inspection.static_flags.length === 0) {
    lines.push("  none");
  } else {
    for (const flag of inspection.static_flags) {
      const filePart = flag.file ? ` [${escapeAnsi(flag.file)}]` : "";
      lines.push(
        `  - [${flag.severity.toUpperCase()}] ${escapeAnsi(flag.category)}${filePart}: ${escapeAnsi(flag.detail)}`,
      );
    }
  }

  if (inspection.reviewer_report) {
    const rep = inspection.reviewer_report;
    lines.push("");
    lines.push(
      `Pre-Acceptance Reviewer: ${rep.risk_level.toUpperCase()} (recommended: ${rep.recommended_action})`,
    );
    lines.push(`  Summary: ${escapeAnsi(rep.summary)}`);
    for (const f of rep.findings) {
      const filePart = f.file ? ` [${escapeAnsi(f.file)}]` : "";
      lines.push(
        `  - [${f.severity.toUpperCase()}] ${escapeAnsi(f.category)}${filePart}: ${escapeAnsi(f.evidence)}`,
      );
    }
  }

  return lines.join("\n");
}
