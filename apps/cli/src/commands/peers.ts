import { formatFingerprint } from "@token-bank/crypto";
import { normalizeHandle } from "@token-bank/protocol";
import { loadPeersMap, verifyPeerOutOfBand } from "../core/index.js";
import { renderPeersTable } from "../tui/tables.js";
import { CliCommandError, requireLoadedClientContext } from "./common.js";

export async function runPeersListCommand(): Promise<void> {
  const { paths, identity, client } = requireLoadedClientContext();
  const pinnedPeers = loadPeersMap(paths);

  let coordinatorPeers;
  let fetchWarning: string | undefined;
  try {
    const res = await client.getPeers();
    coordinatorPeers = res.peers;
  } catch (err) {
    fetchWarning = `Warning: could not fetch coordinator peer directory (${err instanceof Error ? err.message : String(err)}); showing local pins only.`;
  }

  if (fetchWarning) {
    console.warn(fetchWarning);
  }
  console.log(
    renderPeersTable({
      ownIdentity: identity,
      pinnedPeers,
      coordinatorPeers,
    }),
  );
}

export async function runPeersVerifyCommand(peerArg: string, fingerprintInput: string): Promise<void> {
  const { paths, identity, client } = requireLoadedClientContext();
  const trimmed = peerArg.trim();
  const maybePeerId = trimmed.toLowerCase();
  const isPeerId = /^[0-9a-f]{32}$/.test(maybePeerId);
  const normalizedHandle = isPeerId ? undefined : normalizeHandle(trimmed);

  const { peers } = await client.getPeers();
  const matched = peers.find((p) =>
    isPeerId ? p.peer_id === maybePeerId : p.handle === normalizedHandle,
  );

  if (!matched) {
    throw new CliCommandError(`Peer "${peerArg}" was not found on the coordinator.`);
  }
  if (matched.peer_id === identity.peerId) {
    throw new CliCommandError("Cannot verify your own identity as a remote peer.");
  }
  if (matched.status === "revoked") {
    throw new CliCommandError(`Peer @${matched.handle} is revoked on the coordinator.`);
  }

  const pinned = verifyPeerOutOfBand(paths, matched, fingerprintInput);
  console.log(
    `Verified and pinned @${pinned.handle} (${pinned.peerId}) fp=${formatFingerprint(pinned.fingerprint)}`,
  );
}
