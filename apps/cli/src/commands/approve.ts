import { ApprovalCodeSchema } from "@token-bank/protocol";
import { callShareIpc, escapeAnsi, resolveCliPaths } from "../core/index.js";
import { CliCommandError, promptLine } from "./common.js";

export interface ApproveCommandOptions {
  code?: string;
}

export async function runApproveCommand(
  taskId: string,
  options: ApproveCommandOptions,
): Promise<void> {
  if (process.stdin.isTTY !== true) {
    throw new CliCommandError(
      "tb approve requires an interactive TTY (process.stdin.isTTY === true). Non-interactive or agent-driven approval is forbidden.",
    );
  }

  const rawCode =
    options.code !== undefined
      ? options.code
      : await promptLine("Enter 6-character TUI approval code: ");

  const parsedCode = ApprovalCodeSchema.safeParse(rawCode.trim());
  if (!parsedCode.success) {
    throw new CliCommandError("Approval code must be exactly 6 alphanumeric characters.");
  }

  const paths = resolveCliPaths();
  const inspectRes = await callShareIpc(paths, {
    type: "inspect",
    taskId,
  });
  if (!inspectRes.ok || inspectRes.type !== "inspect") {
    const code = inspectRes.type === "error" ? inspectRes.code : "IPC_ERROR";
    const msg = inspectRes.type === "error" ? inspectRes.message : "Unexpected IPC response";
    throw new CliCommandError(`${code}: ${msg}`);
  }

  const res = await callShareIpc(paths, {
    type: "approve",
    taskId,
    code: parsedCode.data,
    contentSha256: inspectRes.inspection.content_sha256,
  });

  if (!res.ok || res.type !== "approve") {
    const code = res.type === "error" ? res.code : "IPC_ERROR";
    const msg = res.type === "error" ? res.message : "Unexpected IPC response";
    throw new CliCommandError(`${code}: ${msg}`);
  }

  console.log(
    `Approved task ${escapeAnsi(res.taskId)} (turn ${res.turn_index}, epoch ${res.lease_epoch}) -> ${res.status}`,
  );
}
