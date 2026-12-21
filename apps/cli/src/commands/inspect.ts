import { callShareIpc, resolveCliPaths } from "../core/index.js";
import { renderInspectView } from "../tui/tables.js";
import { CliCommandError } from "./common.js";

export interface InspectCommandOptions {
  json?: boolean;
}

export async function runInspectCommand(
  taskId: string,
  options: InspectCommandOptions,
): Promise<void> {
  const paths = resolveCliPaths();
  const res = await callShareIpc(paths, { type: "inspect", taskId });
  if (!res.ok || res.type !== "inspect") {
    const code = res.type === "error" ? res.code : "IPC_ERROR";
    const msg = res.type === "error" ? res.message : "Unexpected IPC response";
    throw new CliCommandError(`${code}: ${msg}`);
  }

  if (options.json) {
    console.log(JSON.stringify(res.inspection, null, 2));
    return;
  }

  console.log(renderInspectView(res.inspection));
}
