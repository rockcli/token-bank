import {
  applyPatchSafely,
  escapeAnsi,
  loadLocalTaskState,
} from "../core/index.js";
import { CliCommandError, promptYesNo, requireLoadedClientContext } from "./common.js";
import { syncTaskResultsOffline } from "./task-ops.js";

export interface ApplyCommandOptions {
  threeWay?: boolean;
  allowBinary?: boolean;
  turn?: number;
}

export async function runApplyCommand(
  taskId: string,
  options: ApplyCommandOptions,
): Promise<void> {
  const { paths, identity, client } = requireLoadedClientContext();

  let localState = loadLocalTaskState(paths, taskId);
  const requestedTurn = options.turn ?? localState?.currentTurn;
  const hasRequestedTurn =
    requestedTurn !== undefined && localState?.turns[String(requestedTurn)]?.patchDiff !== undefined;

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
    throw new CliCommandError(`Turn ${turnIndex} is not persisted locally for task "${taskId}".`);
  }

  const patchDiff = turn.patchDiff ?? "";
  if (patchDiff.trim().length === 0) {
    console.log(`Turn ${turnIndex} of task ${escapeAnsi(taskId)} contains no patch changes.`);
    return;
  }

  const result = await applyPatchSafely({
    cwd: process.cwd(),
    patchDiff,
    threeWay: Boolean(options.threeWay),
    allowBinary: Boolean(options.allowBinary),
    confirmSensitive: async (sensitivePaths) => {
      console.warn("Patch modifies sensitive hook/config paths:");
      for (const p of sensitivePaths) {
        console.warn(`  - ${escapeAnsi(p)}`);
      }
      if (!process.stdin.isTTY) {
        console.warn("Refusing sensitive patch application without an interactive TTY.");
        return false;
      }
      return promptYesNo("Apply changes to these sensitive paths? [y/N] ", false);
    },
  });

  if (!result.applied) {
    throw new CliCommandError("Patch was not applied.");
  }

  console.log(
    `Applied patch from task ${escapeAnsi(taskId)} turn ${turnIndex} (${result.filesChanged.length} file(s)):`,
  );
  for (const file of result.filesChanged) {
    console.log(`  - ${escapeAnsi(file)}`);
  }
}
