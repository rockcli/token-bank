import { existsSync } from "node:fs";
import { formatFingerprint, generateIdentity, saveIdentityFile } from "@token-bank/crypto";
import { normalizeHandle } from "@token-bank/protocol";
import { loadCliConfig, resolveCliPaths, saveCliConfig } from "../core/index.js";
import { CoordinatorClient, validateCoordinatorUrl } from "../net/client.js";
import { CliCommandError, promptHidden, readStdinAll } from "./common.js";

export interface JoinCommandOptions {
  name: string;
  inviteStdin?: boolean;
  allowInsecureHttp?: boolean;
}

export async function runJoinCommand(url: string, options: JoinCommandOptions): Promise<void> {
  const paths = resolveCliPaths();
  const existingConfig = loadCliConfig(paths);
  if (existingConfig || existsSync(paths.identityFile)) {
    throw new CliCommandError(
      `Already joined${existingConfig ? ` as @${existingConfig.handle}` : ""} (config/identity exists at ${paths.configDir}). Remove existing files explicitly before re-joining.`,
    );
  }

  const handle = normalizeHandle(options.name);
  const urlInfo = validateCoordinatorUrl(url, Boolean(options.allowInsecureHttp));

  const rawInvite = options.inviteStdin
    ? await readStdinAll()
    : await promptHidden("Enter one-time invite token: ");
  const inviteToken = rawInvite.trim();
  if (inviteToken.length === 0) {
    throw new CliCommandError("Invite token must not be empty.");
  }

  const identity = generateIdentity(handle);
  const client = new CoordinatorClient({
    baseUrl: urlInfo.baseUrl,
    identity,
    allowInsecureHttp: Boolean(options.allowInsecureHttp),
  });

  const joined = await client.join({
    invite_token: inviteToken,
    handle,
    peer_id: identity.peerId,
    sign_pub: identity.signPub,
    enc_pub: identity.encPub,
    key_bind_sig: identity.keyBindSig,
  });

  saveIdentityFile(paths.identityFile, identity);
  saveCliConfig(paths, {
    coordinatorUrl: urlInfo.baseUrl,
    allowInsecureHttp: Boolean(options.allowInsecureHttp),
    handle: joined.handle,
    peerId: joined.peer_id,
  });

  console.log(`Joined coordinator ${urlInfo.baseUrl} (v${joined.coordinator_version})`);
  console.log(`Handle:      @${joined.handle}`);
  console.log(`Peer ID:     ${joined.peer_id}`);
  console.log(`Fingerprint: ${formatFingerprint(identity.fingerprint)}`);
  console.log(`Identity saved (0600): ${paths.identityFile}`);
  console.log("Next: verify each friend's fingerprint out-of-band with 'tb peers verify @friend <fingerprint>'.");
}
