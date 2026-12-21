#!/usr/bin/env node
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Command, Option } from "commander";
import { runApplyCommand } from "./commands/apply.js";
import { runApproveCommand } from "./commands/approve.js";
import { runCancelCommand } from "./commands/cancel.js";
import { runCloseCommand } from "./commands/close.js";
import { CliCommandError } from "./commands/common.js";
import { runDiffCommand } from "./commands/diff.js";
import { runDoctorCommand } from "./commands/doctor.js";
import { runFollowupCommand } from "./commands/followup.js";
import { runInspectCommand } from "./commands/inspect.js";
import { runJoinCommand } from "./commands/join.js";
import { runLedgerCommand } from "./commands/ledger.js";
import { runPeersListCommand, runPeersVerifyCommand } from "./commands/peers.js";
import { runPoolCommand } from "./commands/pool.js";
import { runRejectCommand } from "./commands/reject.js";
import { runRunCommand } from "./commands/run.js";
import { runShareCommand } from "./commands/share.js";
import { runStatusCommand } from "./commands/status.js";
import { CoordinatorHttpError } from "./net/client.js";

function parseTurnOption(value: string): number {
  const num = Number(value);
  if (!Number.isInteger(num) || num <= 0) {
    throw new CliCommandError(`--turn must be a positive integer, got "${value}".`);
  }
  return num;
}

export function buildProgram(): Command {
  const program = new Command();

  program
    .name("tb")
    .description("Token Bank E2EE peer-to-peer Codex task exchange CLI")
    .version("0.1.0");

  program
    .command("join")
    .description("Register keys and join a coordinator")
    .argument("<url>", "Coordinator base URL (https:// or loopback http://)")
    .requiredOption("--name <handle>", "Your peer handle")
    .option("--invite-stdin", "Read one-time invite token from stdin")
    .option("--allow-insecure-http", "Explicitly allow plain http:// for non-loopback coordinator")
    .action(async (url: string, opts) => {
      await runJoinCommand(url, opts);
    });

  program
    .command("doctor")
    .description("Verify Node, Git, Codex CLI, login status, coordinator, and sandbox isolation")
    .option("--json", "Output JSON report")
    .action(async (opts) => {
      await runDoctorCommand(opts);
    });

  const peersCmd = program
    .command("peers")
    .description("Show known peers and 128-bit fingerprints, or verify a peer out-of-band")
    .action(async () => {
      await runPeersListCommand();
    });

  peersCmd
    .command("verify")
    .description("Verify and pin a peer using their out-of-band 128-bit fingerprint")
    .argument("<peer>", "Peer @handle or 32-hex peer_id")
    .argument("<fingerprint>", "32-hex-char fingerprint (colons allowed)")
    .action(async (peer: string, fingerprint: string) => {
      await runPeersVerifyCommand(peer, fingerprint);
    });

  program
    .command("share")
    .description("Run sandbox preflight probes, open a manual lender gate, and start TUI + IPC")
    .option("--hours <N>", "Gate open duration in hours", "2")
    .option("--max-tasks <N>", "Maximum approved tasks for this gate", "3")
    .option("--max-tokens <N>", "Soft token limit (e.g. 500k, 1m)", "500k")
    .option("--allow-write", "Permit workspace-write tasks (default read-only)", false)
    .addOption(
      new Option("--review <mode>", "Pre-acceptance review mode")
        .choices(["manual", "agent"])
        .default("manual"),
    )
    .option("--reviewer-cmd <cmd>", "Custom local RiskReport reviewer command (requires --review agent)")
    .option("--review-timeout <dur>", "Owner review timeout before auto-reject", "5m")
    .option("--allowed-models <list>", "Comma-separated models permitted via borrower model_hint")
    .option("--session-idle-ttl <dur>", "Idle TTL before wiping retained session workspace", "30m")
    .option("--task-timeout <dur>", "Per-turn Codex execution timeout", "15m")
    .option("--no-tui", "Disable full-screen ANSI TUI and log plain status lines")
    .action(async (opts) => {
      await runShareCommand({ ...opts, noTui: opts.tui === false });
    });

  program
    .command("inspect")
    .description("Inspect a quarantined PENDING_REVIEW turn as pure data")
    .argument("<task-id>", "Task ID")
    .option("--json", "Output InspectOutput JSON")
    .action(async (taskId: string, opts) => {
      await runInspectCommand(taskId, opts);
    });

  program
    .command("approve")
    .description("Approve a PENDING_REVIEW turn via interactive TTY and 6-char TUI code")
    .argument("<task-id>", "Task ID")
    .option("--code <6-char>", "One-time 6-character TUI approval code")
    .action(async (taskId: string, opts) => {
      await runApproveCommand(taskId, opts);
    });

  program
    .command("reject")
    .description("Reject a PENDING_REVIEW turn and wipe quarantine immediately")
    .argument("<task-id>", "Task ID")
    .option("--reason <text>", "Optional rejection reason")
    .action(async (taskId: string, opts) => {
      await runRejectCommand(taskId, opts);
    });

  program
    .command("pool")
    .description("List currently open lender gates and remaining capacity")
    .option("--json", "Output JSON")
    .action(async (opts) => {
      await runPoolCommand(opts);
    });

  program
    .command("run")
    .description("Pre-scan & pack local workspace, lease a verified peer, encrypt, and run")
    .argument("<prompt>", "Task prompt for remote Codex")
    .option("--write", "Request workspace-write mode (default read-only)", false)
    .option("--to <peer>", "Target specific peer (@handle or peer_id)")
    .option("--model <name>", "Advisory model hint for lender")
    .option("--include-untracked", "Include untracked non-ignored files", false)
    .option("--include <path...>", "Explicitly include additional paths")
    .option("--trust-on-first-use", "Explicitly allow unverified first-contact peer pinning", false)
    .option("--dry-run", "Preview packed files, sizes, and secret scan without leasing", false)
    .option("--wait <dur>", "Lease match wait timeout", "30s")
    .option("--detach", "Return immediately after uploading encrypted bundle", false)
    .action(async (prompt: string, opts) => {
      await runRunCommand(prompt, opts);
    });

  program
    .command("status")
    .description("Show active/recent tasks and fetch pending results offline")
    .argument("[task-id]", "Optional task ID for detailed turn breakdown")
    .option("--watch", "Poll and refresh until tasks finish", false)
    .action(async (taskId: string | undefined, opts) => {
      await runStatusCommand(taskId, opts);
    });

  program
    .command("diff")
    .description("Print decrypted report, usage, risk warnings, and sanitized unified diff")
    .argument("<task-id>", "Task ID")
    .option("--turn <n>", "Specific turn number", parseTurnOption)
    .action(async (taskId: string, opts) => {
      await runDiffCommand(taskId, opts);
    });

  program
    .command("apply")
    .description("Safely apply decrypted unified diff to local working tree")
    .argument("<task-id>", "Task ID")
    .option("--3way", "Pass --3way to git apply", false)
    .option("--allow-binary", "Permit applying binary patch sections", false)
    .option("--turn <n>", "Specific turn number", parseTurnOption)
    .action(async (taskId: string, opts) => {
      await runApplyCommand(taskId, {
        threeWay: Boolean(opts["3way"]),
        allowBinary: Boolean(opts.allowBinary),
        turn: opts.turn,
      });
    });

  program
    .command("followup")
    .description("Send a follow-up turn (same verified lender or explicit reroute consent)")
    .argument("<task-id>", "Task ID")
    .argument("<prompt>", "Follow-up prompt")
    .option("--confirm-reroute <peer>", "Explicitly confirm rerouting to a verified peer")
    .option("--resync", "Pack and dispatch a fresh full snapshot session", false)
    .option("--allow-diverged-resume", "Resume on lender workspace despite local edits", false)
    .option("--detach", "Return immediately after uploading encrypted follow-up", false)
    .option("--wait <dur>", "Lease wait timeout if resyncing/rerouting", "30s")
    .action(async (taskId: string, prompt: string, opts) => {
      await runFollowupCommand(taskId, prompt, opts);
    });

  program
    .command("close")
    .description("Close task and instruct lender to wipe retained sandbox")
    .argument("<task-id>", "Task ID")
    .action(async (taskId: string) => {
      await runCloseCommand(taskId);
    });

  program
    .command("cancel")
    .description("Cancel an active or matching task")
    .argument("<task-id>", "Task ID")
    .action(async (taskId: string) => {
      await runCancelCommand(taskId);
    });

  program
    .command("ledger")
    .description("Display honor-system soft ledger across peers")
    .option("--since <window>", "Filter window (e.g. 30d, 7d, all)", "all")
    .option("--me", "Show only rows involving your identity", false)
    .option("--json", "Output JSON", false)
    .action(async (opts) => {
      await runLedgerCommand(opts);
    });

  return program;
}

function isDirectCliExecution(): boolean {
  const argvEntry = process.argv[1];
  if (!argvEntry) {
    return false;
  }
  try {
    const selfPath = realpathSync(fileURLToPath(import.meta.url));
    const entryPath = realpathSync(path.resolve(argvEntry));
    return selfPath === entryPath;
  } catch {
    return false;
  }
}

if (isDirectCliExecution()) {
  const program = buildProgram();
  program.parseAsync(process.argv).catch((err: unknown) => {
    if (err instanceof CliCommandError) {
      console.error(`Error: ${err.message}`);
      process.exitCode = err.exitCode;
      return;
    }
    if (err instanceof CoordinatorHttpError) {
      console.error(`Coordinator Error (${err.status} ${err.code}): ${err.message}`);
      process.exitCode = 1;
      return;
    }
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
