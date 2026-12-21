import { loadPeersMap } from "../core/index.js";
import { renderPoolTable } from "../tui/tables.js";
import { requireLoadedClientContext } from "./common.js";

export interface PoolCommandOptions {
  json?: boolean;
}

export async function runPoolCommand(options: PoolCommandOptions): Promise<void> {
  const { paths, client } = requireLoadedClientContext();
  const pinnedPeers = loadPeersMap(paths);
  const pool = await client.getPool();

  if (options.json) {
    console.log(JSON.stringify(pool, null, 2));
    return;
  }

  console.log(renderPoolTable(pool.gates, pinnedPeers));
}
