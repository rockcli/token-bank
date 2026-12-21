import { isTerminalTaskStatus, isTerminalTurnStatus } from "@token-bank/protocol";
import { escapeAnsi, loadLocalTaskState } from "../core/index.js";
import { renderStatusTable } from "../tui/tables.js";
import { requireLoadedClientContext, sleep } from "./common.js";
import { syncTaskResultsOffline } from "./task-ops.js";

export interface StatusCommandOptions {
  watch?: boolean;
}

export async function runStatusCommand(
  taskId: string | undefined,
  options: StatusCommandOptions,
): Promise<void> {
  const { paths, identity, client } = requireLoadedClientContext();

  let stopping = false;
  const onSigint = () => {
    stopping = true;
  };
  if (options.watch) {
    process.on("SIGINT", onSigint);
  }

  try {
    for (;;) {
      let done = true;

      if (taskId) {
        const synced = await syncTaskResultsOffline({
          client,
          paths,
          identity,
          taskId,
        });
        const localState = loadLocalTaskState(paths, taskId);
        const output = renderStatusTable({
          tasks: [synced.detail.task],
          ownPeerId: identity.peerId,
          detail: synced.detail,
          localState,
        });
        if (options.watch) {
          process.stdout.write("\x1b[2J\x1b[H");
        }
        console.log(output);
        for (const t of synced.syncedTurns) {
          console.log(`Fetched and persisted result for turn ${t}.`);
        }
        for (const w of synced.warnings) {
          console.warn(`Warning: ${escapeAnsi(w)}`);
        }

        const latestTurn = synced.detail.turns.find(
          (t) => t.turn_index === synced.detail.task.current_turn,
        );
        done =
          isTerminalTaskStatus(synced.detail.task.status) ||
          (latestTurn !== undefined &&
            (isTerminalTurnStatus(latestTurn.status) || latestTurn.status === "RESULT_READY"));
      } else {
        const listRes = await client.listTasks();
        const syncedNotices: string[] = [];

        for (const task of listRes.tasks) {
          if (
            task.borrower_id === identity.peerId &&
            (task.current_turn_status === "RESULT_READY" || task.current_turn_status === "FAILED")
          ) {
            const localState = loadLocalTaskState(paths, task.task_id);
            const localTurn = localState?.turns[String(task.current_turn)];
            if (!localTurn?.ackedAt) {
              const synced = await syncTaskResultsOffline({
                client,
                paths,
                identity,
                taskId: task.task_id,
              });
              if (synced.syncedTurns.length > 0) {
                syncedNotices.push(
                  `Fetched result for ${escapeAnsi(task.task_id)} turn(s) ${synced.syncedTurns.join(", ")}.`,
                );
              }
              for (const w of synced.warnings) {
                syncedNotices.push(`Warning (${escapeAnsi(task.task_id)}): ${escapeAnsi(w)}`);
              }
            }
          }
        }

        const finalList = syncedNotices.length > 0 ? await client.listTasks() : listRes;
        const output = renderStatusTable({
          tasks: finalList.tasks,
          ownPeerId: identity.peerId,
        });
        if (options.watch) {
          process.stdout.write("\x1b[2J\x1b[H");
        }
        console.log(output);
        for (const notice of syncedNotices) {
          console.log(notice);
        }

        done = finalList.tasks.every(
          (t) =>
            isTerminalTaskStatus(t.status) ||
            t.current_turn_status === undefined ||
            isTerminalTurnStatus(t.current_turn_status) ||
            t.current_turn_status === "RESULT_READY",
        );
      }

      if (!options.watch || done || stopping) {
        break;
      }
      await sleep(3_000);
    }
  } finally {
    if (options.watch) {
      process.off("SIGINT", onSigint);
    }
  }
}
