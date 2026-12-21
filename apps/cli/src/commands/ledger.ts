import { renderLedgerTable } from "../tui/tables.js";
import { CliCommandError, parseDurationMs, requireLoadedClientContext } from "./common.js";

export interface LedgerCommandOptions {
  since?: string;
  me?: boolean;
  json?: boolean;
}

export async function runLedgerCommand(options: LedgerCommandOptions): Promise<void> {
  const { identity, client } = requireLoadedClientContext();

  let sinceMs: number | undefined;
  if (options.since && options.since.trim().toLowerCase() !== "all") {
    const durationMs = parseDurationMs(options.since);
    sinceMs = Date.now() - durationMs;
    if (sinceMs < 0) {
      throw new CliCommandError("Invalid --since window.");
    }
  }

  const rawLedger = await client.getLedger(sinceMs);
  const ledger = options.me
    ? {
        ...rawLedger,
        peers: rawLedger.peers.filter((p) => p.peer_id === identity.peerId),
        entries: rawLedger.entries.filter(
          (e) => e.borrower_id === identity.peerId || e.lender_id === identity.peerId,
        ),
      }
    : rawLedger;

  if (options.json) {
    console.log(JSON.stringify(ledger, null, 2));
    return;
  }

  console.log(renderLedgerTable(ledger));
}
