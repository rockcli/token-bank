import { formatFingerprint } from "@token-bank/crypto";
import { formatCompactTokens, type InspectOutput, type ReviewMode } from "@token-bank/protocol";
import { escapeAnsi } from "../core/index.js";
import { formatBytesCompact, formatDurationCompact, renderInspectView } from "./tables.js";

export interface PendingReviewTuiView {
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  borrowerHandle: string;
  mode: string;
  fileCount: number;
  totalBytes: number;
  approvalCode: string;
  reviewExpiresAt: number;
  staticFlagCount: number;
  reviewerSummary?: string;
  reviewerLevel?: string;
  promptPreview: string;
  inspection: InspectOutput;
}

export interface ShareTuiState {
  handle: string;
  fingerprint: string;
  coordHost: string;
  allowWrite: boolean;
  reviewMode: ReviewMode;
  hasReviewerCmd: boolean;
  gateStatus: "OPEN" | "DRAINING" | "CLOSED";
  gateExpiresAt: number;
  tasksUsed: number;
  maxTasks: number;
  tokensUsed: number;
  maxTokens: number;
  activeConcurrency: 0 | 1;
  activeTaskLabel?: string;
  pendingReview?: PendingReviewTuiView;
  events: string[];
  inspectOverlayOpen: boolean;
}

export interface ShareTuiCallbacks {
  onApprove: (taskId: string, approvalCode: string) => void | Promise<void>;
  onReject: (taskId: string) => void | Promise<void>;
  onDrain: () => void | Promise<void>;
  onKill: () => void | Promise<void>;
  onQuit: () => void | Promise<void>;
}

const BOX_INNER_WIDTH = 79;

function padRightClip(raw: string, width: number): string {
  const clean = escapeAnsi(raw).replace(/\s+/g, " ");
  if (clean.length === width) {
    return clean;
  }
  if (clean.length > width) {
    return `${clean.slice(0, Math.max(0, width - 3))}...`;
  }
  return clean.padEnd(width, " ");
}

function boxLine(content: string): string {
  return `│ ${padRightClip(content, BOX_INNER_WIDTH - 2)} │`;
}

function sectionHeader(title: string): string {
  const prefix = `├─ ${title} `;
  const fillCount = Math.max(0, BOX_INNER_WIDTH + 1 - prefix.length);
  return `${prefix}${"─".repeat(fillCount)}┤`;
}

function topHeader(title: string): string {
  const prefix = `┌─ ${title} `;
  const fillCount = Math.max(0, BOX_INNER_WIDTH + 1 - prefix.length);
  return `${prefix}${"─".repeat(fillCount)}┐`;
}

function bottomLine(controls: string): string {
  const prefix = `└─ ${controls}`;
  if (prefix.length >= BOX_INNER_WIDTH + 1) {
    return `${prefix.slice(0, BOX_INNER_WIDTH + 1)}┘`;
  }
  return `${prefix}${"─".repeat(BOX_INNER_WIDTH + 1 - prefix.length)}┘`;
}

export class ShareTuiController {
  private readonly interactive: boolean;
  private readonly state: ShareTuiState;
  private readonly callbacks: ShareTuiCallbacks;
  private readonly stdout: NodeJS.WriteStream;
  private readonly stdin: NodeJS.ReadStream;
  private refreshTimer: NodeJS.Timeout | null = null;
  private keyListener: ((chunk: Buffer | string) => void) | null = null;
  private rawModeEnabled = false;
  private destroyed = false;
  private pendingApproveConfirmTaskId: string | null = null;

  constructor(params: {
    initialState: Omit<ShareTuiState, "events" | "inspectOverlayOpen">;
    callbacks: ShareTuiCallbacks;
    noTui?: boolean;
    stdout?: NodeJS.WriteStream;
    stdin?: NodeJS.ReadStream;
  }) {
    this.stdout = params.stdout ?? process.stdout;
    this.stdin = params.stdin ?? process.stdin;
    this.interactive = !params.noTui && Boolean(this.stdout.isTTY) && Boolean(this.stdin.isTTY);
    this.callbacks = params.callbacks;
    this.state = {
      ...params.initialState,
      events: [],
      inspectOverlayOpen: false,
    };
  }

  start(): void {
    if (this.destroyed) {
      return;
    }
    if (this.interactive) {
      try {
        this.stdin.setRawMode?.(true);
        this.rawModeEnabled = true;
      } catch {
        this.rawModeEnabled = false;
      }
      this.stdin.resume();

      this.keyListener = (chunk: Buffer | string) => {
        const key = typeof chunk === "string" ? chunk : chunk.toString("utf8");
        void this.handleKeypress(key);
      };
      this.stdin.on("data", this.keyListener);

      this.stdout.write("\x1b[?25l");
      this.refreshTimer = setInterval(() => {
        this.render();
      }, 1_000);
      this.refreshTimer.unref?.();
      this.render();
    } else {
      this.logLine(
        `Lender gate opened for @${escapeAnsi(this.state.handle)} on ${escapeAnsi(this.state.coordHost)} (${this.state.allowWrite ? "READ+WRITE" : "READ-ONLY"}, review: ${this.state.reviewMode})`,
      );
    }
  }

  private async handleKeypress(key: string): Promise<void> {
    if (this.destroyed) {
      return;
    }

    if (key === "\u0003") {
      await this.callbacks.onKill();
      return;
    }

    if (this.state.inspectOverlayOpen) {
      if (key === "i" || key === "I" || key === "\u001b" || key === "\r" || key === "\n") {
        this.state.inspectOverlayOpen = false;
        this.render();
        return;
      }
    }

    const lower = key.toLowerCase();
    if (this.pendingApproveConfirmTaskId !== null) {
      const targetId = this.pendingApproveConfirmTaskId;
      this.pendingApproveConfirmTaskId = null;
      if (lower === "y" && this.state.pendingReview?.taskId === targetId) {
        const pending = this.state.pendingReview;
        await this.callbacks.onApprove(pending.taskId, pending.approvalCode);
      } else {
        this.render();
      }
      return;
    }

    if (lower === "a") {
      if (this.state.pendingReview) {
        this.pendingApproveConfirmTaskId = this.state.pendingReview.taskId;
        this.render();
      }
    } else if (lower === "r") {
      if (this.state.pendingReview) {
        const pending = this.state.pendingReview;
        await this.callbacks.onReject(pending.taskId);
      }
    } else if (lower === "i") {
      if (this.state.pendingReview) {
        this.state.inspectOverlayOpen = !this.state.inspectOverlayOpen;
        this.render();
      }
    } else if (lower === "d") {
      await this.callbacks.onDrain();
    } else if (lower === "k") {
      await this.callbacks.onKill();
    } else if (lower === "q") {
      await this.callbacks.onQuit();
    }
  }

  logEvent(message: string): void {
    const now = new Date();
    const hhmmss = now.toTimeString().slice(0, 8);
    const line = `${hhmmss}  ${escapeAnsi(message)}`;
    this.state.events.push(line);
    if (this.state.events.length > 8) {
      this.state.events.splice(0, this.state.events.length - 8);
    }
    if (this.interactive) {
      this.render();
    } else {
      this.logLine(line);
    }
  }

  private logLine(line: string): void {
    this.stdout.write(`${line}\n`);
  }

  updateStats(patch: Partial<Pick<ShareTuiState, "gateStatus" | "gateExpiresAt" | "tasksUsed" | "maxTasks" | "tokensUsed" | "maxTokens" | "activeConcurrency" | "activeTaskLabel">>): void {
    Object.assign(this.state, patch);
    if (this.interactive) {
      this.render();
    }
  }

  setPendingReview(pending: PendingReviewTuiView | undefined): void {
    this.state.pendingReview = pending;
    this.pendingApproveConfirmTaskId = null;
    if (!pending) {
      this.state.inspectOverlayOpen = false;
    }

    if (this.interactive) {
      this.render();
    } else if (pending) {
      this.logLine(
        `[PENDING_REVIEW] task=${escapeAnsi(pending.taskId)} turn=${pending.turnIndex} epoch=${pending.leaseEpoch} from=@${escapeAnsi(pending.borrowerHandle)} mode=${pending.mode} files=${pending.fileCount} (${formatBytesCompact(pending.totalBytes)})`,
      );
      if (Boolean(this.stdout.isTTY) || process.env.TB_ALLOW_NON_TTY_CODE_STDOUT === "1") {
        // Never write the 6-char approval code to disk or IPC; display to live stdout only.
        this.logLine(`Approval Code (stdout only): ${pending.approvalCode}`);
      } else {
        this.logLine("Approval code suppressed on non-TTY stdout (run tb share in an interactive TTY).");
      }
      this.logLine(
        `Run 'tb inspect ${escapeAnsi(pending.taskId)}' and 'tb approve ${escapeAnsi(pending.taskId)} --code <6-char>' or 'tb reject ${escapeAnsi(pending.taskId)}'`,
      );
    }
  }

  render(): void {
    if (!this.interactive || this.destroyed) {
      return;
    }

    const nowMs = Date.now();
    if (this.state.inspectOverlayOpen && this.state.pendingReview) {
      const view = renderInspectView(this.state.pendingReview.inspection, nowMs);
      this.stdout.write(
        `\x1b[2J\x1b[H${view}\n\n[Press i / Enter / Esc to return to Share TUI] [a] Approve  [r] Reject\n`,
      );
      return;
    }

    const fpShort = formatFingerprint(this.state.fingerprint).slice(0, 24) + "...";
    const modeLabel = this.state.allowWrite
      ? "READ+WRITE (--allow-write on)"
      : "READ-ONLY (--allow-write off)";
    const reviewLabel =
      this.state.reviewMode === "agent"
        ? this.state.hasReviewerCmd
          ? "CUSTOM+OWNER"
          : "AGENT+OWNER"
        : "MANUAL";
    const gateRemaining = formatDurationCompact(Math.max(0, this.state.gateExpiresAt - nowMs));

    const lines: string[] = [
      topHeader("Token Bank Lender Gate"),
      boxLine(
        `Identity: @${this.state.handle} (fp: ${fpShort})  Coord: ${this.state.coordHost}`,
      ),
      boxLine(
        `Mode: ${modeLabel}  Review: ${reviewLabel}  Concurrency: ${this.state.activeConcurrency}/1`,
      ),
      boxLine(
        `Gate (${this.state.gateStatus}): ${gateRemaining} | Tasks: ${this.state.tasksUsed}/${this.state.maxTasks} | Tokens: ${formatCompactTokens(this.state.tokensUsed)}/${formatCompactTokens(this.state.maxTokens)}`,
      ),
    ];

    if (this.state.pendingReview) {
      const p = this.state.pendingReview;
      const reviewLeft = formatDurationCompact(Math.max(0, p.reviewExpiresAt - nowMs));
      const verdict = p.reviewerLevel
        ? `${p.reviewerLevel.toUpperCase()} - "${p.reviewerSummary ?? ""}"`
        : this.state.reviewMode === "manual"
          ? "manual review"
          : "unavailable";

      lines.push(sectionHeader("Pending Owner Decision"));
      lines.push(
        boxLine(
          `Task #${p.taskId} (from @${p.borrowerHandle}, Turn ${p.turnIndex}, Epoch ${p.leaseEpoch})  (${reviewLeft})`,
        ),
      );
      lines.push(
        boxLine(
          `Mode: ${p.mode}  Files: ${p.fileCount} (${formatBytesCompact(p.totalBytes)})  Approval Code (TUI only): ${p.approvalCode}`,
        ),
      );
      lines.push(
        boxLine(`Static Flags: ${p.staticFlagCount === 0 ? "none" : String(p.staticFlagCount)}  Verdict: ${verdict}`),
      );
      lines.push(boxLine(`Prompt Preview: "${p.promptPreview}"`));
      if (this.pendingApproveConfirmTaskId === p.taskId) {
        lines.push(boxLine(`CONFIRM APPROVAL: Press [y] to execute ${p.taskId}, any other key to cancel.`));
      }
    } else if (this.state.activeTaskLabel) {
      lines.push(sectionHeader("Active Execution"));
      lines.push(boxLine(this.state.activeTaskLabel));
    } else {
      lines.push(sectionHeader("Gate Status"));
      lines.push(boxLine("Waiting for incoming verified task lease..."));
    }

    lines.push(sectionHeader("Recent Events"));
    const recent = this.state.events.slice(-5);
    if (recent.length === 0) {
      lines.push(boxLine("(no events yet)"));
    } else {
      for (const ev of recent) {
        lines.push(boxLine(ev));
      }
    }

    lines.push(
      bottomLine("Controls: [a] Approve  [r] Reject  [i] Inspect  [d] Drain  [k] Kill  [q] Quit"),
    );

    this.stdout.write(`\x1b[2J\x1b[H${lines.join("\n")}\n`);
  }

  destroy(): void {
    if (this.destroyed) {
      return;
    }
    this.destroyed = true;
    if (this.refreshTimer) {
      clearInterval(this.refreshTimer);
      this.refreshTimer = null;
    }
    if (this.keyListener) {
      this.stdin.off("data", this.keyListener);
      this.keyListener = null;
    }
    if (this.rawModeEnabled) {
      try {
        this.stdin.setRawMode?.(false);
      } catch {
        // Ignore raw mode restore errors during shutdown.
      }
      this.stdin.pause();
      this.rawModeEnabled = false;
    }
    if (this.interactive) {
      this.stdout.write("\x1b[?25h\n");
    }
  }
}
