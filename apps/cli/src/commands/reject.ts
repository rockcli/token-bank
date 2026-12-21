import { callShareIpc, escapeAnsi, resolveCliPaths } from "../core/index.js";
import { CliCommandError } from "./common.js";

export interface RejectCommandOptions {
  reason?: string;
}

export async function runRejectCommand(
  taskId: string,
  options: RejectCommandOptions,
): Promise<void> {
  const paths = resolveCliPaths();
  const res = await callShareIpc(paths, {
    type: "reject",
    taskId,
    ...(options.reason ? { reason: options.reason } : {}),
  });

  if (!res.ok || res.type !== "reject") {
    const code = res.type === "error" ? res.code : "IPC_ERROR";
    const msg = res.type === "error" ? res.message : "Unexpected IPC response";
    throw new CliCommandError(`${code}: ${msg}`);
  }

  console.log(
    `Rejected task ${escapeAnsi(res.taskId)} (turn ${res.turn_index}, epoch ${res.lease_epoch}) -> ${res.status}`,
  );
}
