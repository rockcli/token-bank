import { escapeAnsi } from "../core/index.js";
import { formatTimestampShort } from "../tui/tables.js";
import { requireLoadedClientContext } from "./common.js";

export async function runCloseCommand(taskId: string): Promise<void> {
  const { client } = requireLoadedClientContext();
  const res = await client.closeTask(taskId);
  console.log(
    `Closed task ${escapeAnsi(res.task_id)} (${res.status}) at ${formatTimestampShort(res.closed_at)}`,
  );
}
