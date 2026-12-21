import { calculatePoints, formatCompactTokens } from "@token-bank/protocol";
import {
  escapeAnsi,
  inspectPatchForBorrower,
  loadLocalTaskState,
} from "../core/index.js";
import { CliCommandError, requireLoadedClientContext } from "./common.js";
import { syncTaskResultsOffline } from "./task-ops.js";

export interface DiffCommandOptions {
  turn?: number;
}

export async function runDiffCommand(taskId: string, options: DiffCommandOptions): Promise<void> {
  const { paths, identity, client } = requireLoadedClientContext();

  let localState = loadLocalTaskState(paths, taskId);
  const requestedTurn = options.turn ?? localState?.currentTurn;
  const hasRequestedTurn =
    requestedTurn !== undefined && localState?.turns[String(requestedTurn)]?.assistantMessage !== undefined;

  if (!localState || !hasRequestedTurn) {
    await syncTaskResultsOffline({ client, paths, identity, taskId });
    localState = loadLocalTaskState(paths, taskId);
  }

  if (!localState) {
    throw new CliCommandError(`No local task state found for "${taskId}".`);
  }

  const turnIndex = options.turn ?? localState.currentTurn;
  const turn = localState.turns[String(turnIndex)];
  if (!turn) {
    throw new CliCommandError(`Turn ${turnIndex} has not been persisted locally for task "${taskId}".`);
  }

  console.log(
    `Task ${escapeAnsi(taskId)} | Turn ${turn.turnIndex} (epoch ${turn.leaseEpoch}) | Lender @${escapeAnsi(localState.lenderHandle)} | Mode ${localState.mode} | Status ${escapeAnsi(turn.status)}`,
  );

  if (turn.usage) {
    const pts = calculatePoints(turn.usage);
    console.log(
      `Usage: in=${formatCompactTokens(turn.usage.input_tokens)} cached=${formatCompactTokens(turn.usage.cached_input_tokens)} out=${formatCompactTokens(turn.usage.output_tokens)} | Points=${pts}`,
    );
  }

  if (turn.assistantMessage && turn.assistantMessage.trim().length > 0) {
    console.log("\n--- Assistant Report ---");
    console.log(escapeAnsi(turn.assistantMessage));
  }

  const patch = turn.patchDiff ?? "";
  if (patch.trim().length === 0) {
    console.log("\n(No patch diff for this turn.)");
    return;
  }

  const inspection = inspectPatchForBorrower(patch);
  const warnings: string[] = [];
  if (inspection.symlinks.length > 0) {
    warnings.push(`Symlinks: ${inspection.symlinks.map((p) => escapeAnsi(p)).join(", ")}`);
  }
  if (inspection.binaryFiles.length > 0) {
    warnings.push(`Binary diffs: ${inspection.binaryFiles.map((p) => escapeAnsi(p)).join(", ")}`);
  }
  if (inspection.modeChanges.length > 0) {
    warnings.push(`Mode changes: ${inspection.modeChanges.map((p) => escapeAnsi(p)).join(", ")}`);
  }
  if (inspection.deletedFiles.length > 0) {
    warnings.push(`Deletions: ${inspection.deletedFiles.map((p) => escapeAnsi(p)).join(", ")}`);
  }
  if (inspection.sensitivePaths.length > 0) {
    warnings.push(
      `Sensitive paths: ${inspection.sensitivePaths.map((p) => escapeAnsi(p)).join(", ")}`,
    );
  }

  if (warnings.length > 0) {
    console.warn("\n--- Patch Safety Warnings ---");
    for (const w of warnings) {
      console.warn(`  ! ${w}`);
    }
  }

  console.log("\n--- Unified Diff ---");
  console.log(inspection.sanitizedDiff);
}
