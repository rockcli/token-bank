import { escapeAnsi } from "../core/index.js";
import { requireLoadedClientContext } from "./common.js";

export async function runCancelCommand(taskId: string): Promise<void> {
  const { client } = requireLoadedClientContext();
  const res = await client.cancelTask(taskId);
  const turnInfo =
    res.cancelled_turn !== null
      ? ` turn=${res.cancelled_turn} (${res.turn_status ?? "CANCELLED"})`
      : "";
  console.log(`Cancelled task ${escapeAnsi(res.task_id)} status=${res.status}${turnInfo}`);
}
