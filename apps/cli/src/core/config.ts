import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { computeFingerprint, verifyKeyBinding } from "@token-bank/crypto";
import {
  HandleSchema,
  PeerIdSchema,
  TaskIdSchema,
  TaskModeSchema,
  normalizeHandle,
  type PeerInfo,
} from "@token-bank/protocol";
import { z } from "zod";
import type { CliConfig, CliPaths, LocalTaskState, PinnedPeer } from "./contracts.js";

export class CliCoreError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(`${code}: ${message}`);
    this.name = "CliCoreError";
    this.code = code;
  }
}

const CliConfigSchema = z.object({
  coordinatorUrl: z.string().min(1),
  allowInsecureHttp: z.boolean().optional(),
  handle: HandleSchema,
  peerId: PeerIdSchema,
});

const PinnedPeerSchema = z.object({
  peerId: PeerIdSchema,
  handle: HandleSchema,
  signPub: z.string().min(1),
  encPub: z.string().min(1),
  keyBindSig: z.string().min(1),
  fingerprint: z.string().regex(/^[0-9a-f]{32}$/),
  verified: z.boolean(),
  verifiedAt: z.number().int().nonnegative().optional(),
  pinnedAt: z.number().int().nonnegative(),
});

const PeersFileSchema = z.record(PeerIdSchema, PinnedPeerSchema);

const SeenTurnsFileSchema = z.object({
  seen: z.record(z.string(), z.number().int().nonnegative()),
});

const LocalTurnRecordSchema = z.object({
  turnIndex: z.number().int().positive(),
  leaseEpoch: z.number().int().positive(),
  status: z.string().min(1),
  assistantMessage: z.string().optional(),
  patchDiff: z.string().optional(),
  changedFiles: z.array(z.string()).optional(),
  usage: z
    .object({
      input_tokens: z.number().int().nonnegative(),
      cached_input_tokens: z.number().int().nonnegative(),
      output_tokens: z.number().int().nonnegative(),
    })
    .optional(),
  baseTreeSha256: z.string().optional(),
  resultTreeSha256: z.string().optional(),
  savedAt: z.number().int().nonnegative(),
  ackedAt: z.number().int().nonnegative().optional(),
});

const LocalTaskStateSchema = z.object({
  taskId: TaskIdSchema,
  mode: TaskModeSchema,
  lenderPeerId: PeerIdSchema,
  lenderHandle: HandleSchema,
  currentTurn: z.number().int().positive(),
  turns: z.record(z.string(), LocalTurnRecordSchema),
});

function isProtectedParentDir(resolvedDir: string): boolean {
  if (resolvedDir === "/" || resolvedDir === "/tmp" || resolvedDir === "/private/tmp") {
    return true;
  }
  if (process.env.TMPDIR && path.resolve(process.env.TMPDIR) === resolvedDir) {
    return true;
  }
  const home = os.homedir();
  if (home && path.resolve(home) === resolvedDir) {
    return true;
  }
  return false;
}

export function ensureDir0700(dirPath: string): string {
  const resolved = path.resolve(dirPath);
  fs.mkdirSync(resolved, { recursive: true, mode: 0o700 });
  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink()) {
    throw new CliCoreError("UNSAFE_SYMLINK_DIR", `Refusing symlink directory: ${resolved}`);
  }
  if (!lst.isDirectory()) {
    throw new CliCoreError("NOT_A_DIRECTORY", `Expected directory at ${resolved}`);
  }
  if (process.platform !== "win32" && !isProtectedParentDir(resolved)) {
    fs.chmodSync(resolved, 0o700);
  }
  return resolved;
}

export function assertSafeRegularFile(
  filePath: string,
  options?: { requireStrict0600?: boolean },
): string {
  const resolved = path.resolve(filePath);
  const lst = fs.lstatSync(resolved);
  if (lst.isSymbolicLink()) {
    throw new CliCoreError("UNSAFE_SYMLINK_FILE", `Refusing symlink file: ${resolved}`);
  }
  if (!lst.isFile()) {
    throw new CliCoreError("NOT_A_FILE", `Expected regular file at ${resolved}`);
  }
  if (options?.requireStrict0600 && process.platform !== "win32" && (lst.mode & 0o077) !== 0) {
    const modeOctal = (lst.mode & 0o777).toString(8).padStart(3, "0");
    throw new CliCoreError(
      "INSECURE_FILE_MODE",
      `Insecure permissions (${modeOctal}) on ${resolved}; expected 0600`,
    );
  }
  return resolved;
}

export function resolveCliPaths(overrides?: { configDir?: string; stateDir?: string }): CliPaths {
  const homeDir = os.homedir();
  const envConfig = process.env.TB_CONFIG_DIR?.trim();
  const envState = process.env.TB_STATE_DIR?.trim();

  const rawConfigDir =
    overrides?.configDir && overrides.configDir.trim().length > 0
      ? overrides.configDir
      : envConfig && envConfig.length > 0
        ? envConfig
        : path.join(homeDir, ".config", "token-bank");

  const rawStateDir =
    overrides?.stateDir && overrides.stateDir.trim().length > 0
      ? overrides.stateDir
      : envState && envState.length > 0
        ? envState
        : path.join(homeDir, ".local", "state", "token-bank");

  const configDir = path.resolve(rawConfigDir);
  const stateDir = path.resolve(rawStateDir);

  return {
    configDir,
    stateDir,
    configFile: path.join(configDir, "config.json"),
    identityFile: path.join(configDir, "identity.json"),
    peersFile: path.join(configDir, "peers.json"),
    seenTurnsFile: path.join(stateDir, "seen-turns.json"),
    runsDir: path.join(stateDir, "runs"),
    runIpcDir: path.join(stateDir, "run"),
    tasksDir: path.join(stateDir, "tasks"),
  };
}

export function atomicWriteFile(filePath: string, data: Uint8Array | string, mode = 0o600): void {
  const resolved = path.resolve(filePath);
  const parentDir = ensureDir0700(path.dirname(resolved));
  const tempPath = path.join(
    parentDir,
    `.${path.basename(resolved)}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : Buffer.from(data);

  let fd: number | undefined;
  try {
    fd = fs.openSync(
      tempPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      mode,
    );
    let offset = 0;
    while (offset < bytes.length) {
      offset += fs.writeSync(fd, bytes, offset, bytes.length - offset);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;

    if (process.platform !== "win32") {
      fs.chmodSync(tempPath, mode);
    }
    fs.renameSync(tempPath, resolved);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close failure during cleanup.
      }
    }
    try {
      if (fs.existsSync(tempPath)) {
        fs.unlinkSync(tempPath);
      }
    } catch {
      // Ignore unlink failure during cleanup.
    }
    throw err;
  }
}

export function atomicWriteJson(filePath: string, data: unknown, mode = 0o600): void {
  const serialized = `${JSON.stringify(data, null, 2)}\n`;
  atomicWriteFile(filePath, serialized, mode);
}

function readJsonFileIfExists(
  filePath: string,
  options?: { requireStrict0600?: boolean },
): unknown | null {
  const resolved = path.resolve(filePath);
  let lst: fs.Stats;
  try {
    lst = fs.lstatSync(resolved);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw err;
  }
  if (lst.isSymbolicLink()) {
    throw new CliCoreError("UNSAFE_SYMLINK_FILE", `Refusing symlink file: ${resolved}`);
  }
  if (!lst.isFile()) {
    throw new CliCoreError("NOT_A_FILE", `Expected regular file at ${resolved}`);
  }
  if (options?.requireStrict0600 && process.platform !== "win32" && (lst.mode & 0o077) !== 0) {
    const modeOctal = (lst.mode & 0o777).toString(8).padStart(3, "0");
    throw new CliCoreError(
      "INSECURE_FILE_MODE",
      `Insecure permissions (${modeOctal}) on ${resolved}; expected 0600`,
    );
  }
  const raw = fs.readFileSync(resolved, "utf8");
  return JSON.parse(raw) as unknown;
}

export function loadCliConfig(paths: CliPaths): CliConfig | null {
  const raw = readJsonFileIfExists(paths.configFile, { requireStrict0600: true });
  if (raw === null) {
    return null;
  }
  return CliConfigSchema.parse(raw);
}

export function saveCliConfig(paths: CliPaths, config: CliConfig): void {
  ensureDir0700(paths.configDir);
  const validated = CliConfigSchema.parse({
    ...config,
    handle: normalizeHandle(config.handle),
  });
  atomicWriteJson(paths.configFile, validated, 0o600);
}

export function loadPeersMap(paths: CliPaths): Record<string, PinnedPeer> {
  const raw = readJsonFileIfExists(paths.peersFile, { requireStrict0600: true });
  if (raw === null) {
    return {};
  }
  const parsed = PeersFileSchema.parse(raw);
  const result: Record<string, PinnedPeer> = {};
  for (const [key, peer] of Object.entries(parsed)) {
    if (key !== peer.peerId) {
      throw new CliCoreError(
        "INVALID_PEERS_FILE",
        `Peers file key "${key}" does not match peerId "${peer.peerId}"`,
      );
    }
    result[key] = peer;
  }
  return result;
}

function assertValidPeerInfoBinding(peer: PeerInfo): { handle: string; fingerprint: string } {
  const handle = normalizeHandle(peer.handle);
  const binding = verifyKeyBinding({
    peerId: peer.peer_id,
    signPub: peer.sign_pub,
    encPub: peer.enc_pub,
    keyBindSig: peer.key_bind_sig,
  });
  if (!binding.valid) {
    throw new CliCoreError(
      "INVALID_KEY_BINDING",
      `Peer @${handle} (${peer.peer_id}) failed key binding check: ${binding.reason ?? "invalid"}`,
    );
  }
  return { handle, fingerprint: binding.fingerprint };
}

function assertMatchesPin(pinned: PinnedPeer, candidate: PeerInfo, normalizedHandle: string): void {
  if (
    pinned.peerId !== candidate.peer_id ||
    pinned.handle !== normalizedHandle ||
    pinned.signPub !== candidate.sign_pub ||
    pinned.encPub !== candidate.enc_pub ||
    pinned.keyBindSig !== candidate.key_bind_sig
  ) {
    throw new CliCoreError(
      "KEY_PIN_MISMATCH",
      `Key pin mismatch for @${normalizedHandle} (${candidate.peer_id}): pinned @${pinned.handle} (${pinned.peerId}, fp=${pinned.fingerprint})`,
    );
  }
}

export function upsertPeerPin(
  paths: CliPaths,
  peer: PeerInfo,
  opts: { verified: boolean; trustOnFirstUse?: boolean },
): PinnedPeer {
  ensureDir0700(paths.configDir);
  const { handle, fingerprint } = assertValidPeerInfoBinding(peer);
  const peersMap = loadPeersMap(paths);

  const byPeerId = peersMap[peer.peer_id];
  if (byPeerId !== undefined) {
    assertMatchesPin(byPeerId, peer, handle);
  }

  for (const existing of Object.values(peersMap)) {
    if (existing.handle === handle && existing.peerId !== peer.peer_id) {
      throw new CliCoreError(
        "KEY_PIN_MISMATCH",
        `Handle @${handle} is already pinned to peer ${existing.peerId}, cannot rebind to ${peer.peer_id}`,
      );
    }
  }

  const now = Date.now();
  const isVerified = opts.verified || byPeerId?.verified === true;
  const record: PinnedPeer = {
    peerId: peer.peer_id,
    handle,
    signPub: peer.sign_pub,
    encPub: peer.enc_pub,
    keyBindSig: peer.key_bind_sig,
    fingerprint,
    verified: isVerified,
    pinnedAt: byPeerId?.pinnedAt ?? now,
    ...(isVerified ? { verifiedAt: byPeerId?.verifiedAt ?? now } : {}),
  };

  peersMap[peer.peer_id] = record;
  atomicWriteJson(paths.peersFile, peersMap, 0o600);
  return record;
}

export function verifyPeerOutOfBand(
  paths: CliPaths,
  peer: PeerInfo,
  expectedFingerprintInput: string,
): PinnedPeer {
  const { handle, fingerprint } = assertValidPeerInfoBinding(peer);
  const normalizedInput = expectedFingerprintInput.replace(/[:\s]/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(normalizedInput)) {
    throw new CliCoreError(
      "INVALID_FINGERPRINT",
      "Expected 32 hexadecimal characters (128-bit fingerprint)",
    );
  }

  const recomputed = computeFingerprint(peer.sign_pub, peer.enc_pub);
  if (fingerprint !== recomputed || fingerprint !== normalizedInput) {
    throw new CliCoreError(
      "FINGERPRINT_MISMATCH",
      `Out-of-band fingerprint mismatch for @${handle} (${peer.peer_id}): expected ${normalizedInput}, got ${fingerprint}`,
    );
  }

  return upsertPeerPin(paths, peer, { verified: true });
}

export function requireVerifiedPeer(
  paths: CliPaths,
  target: string,
  opts?: { allowTofu?: boolean; coordinatorPeers?: PeerInfo[] },
): PinnedPeer {
  const trimmed = target.trim();
  const isPeerIdTarget = PeerIdSchema.safeParse(trimmed).success;
  const normalizedTargetHandle = isPeerIdTarget ? undefined : normalizeHandle(trimmed);

  const peersMap = loadPeersMap(paths);
  const pinnedMatch = isPeerIdTarget
    ? peersMap[trimmed]
    : Object.values(peersMap).find((p) => p.handle === normalizedTargetHandle);

  if (opts?.coordinatorPeers) {
    const coordMatch = opts.coordinatorPeers.find((p) =>
      isPeerIdTarget ? p.peer_id === trimmed : normalizeHandle(p.handle) === normalizedTargetHandle,
    );
    if (coordMatch !== undefined) {
      const { handle } = assertValidPeerInfoBinding(coordMatch);
      if (pinnedMatch !== undefined) {
        assertMatchesPin(pinnedMatch, coordMatch, handle);
      } else {
        for (const existing of Object.values(peersMap)) {
          if (existing.peerId === coordMatch.peer_id || existing.handle === handle) {
            assertMatchesPin(existing, coordMatch, handle);
          }
        }
        if (opts.allowTofu === true) {
          return upsertPeerPin(paths, coordMatch, { verified: false, trustOnFirstUse: true });
        }
      }
    }
  }

  if (pinnedMatch === undefined) {
    throw new CliCoreError(
      "PEER_NOT_VERIFIED",
      `Peer ${target} is not pinned or verified. Run "tb peers verify" first.`,
    );
  }

  const binding = verifyKeyBinding({
    peerId: pinnedMatch.peerId,
    signPub: pinnedMatch.signPub,
    encPub: pinnedMatch.encPub,
    keyBindSig: pinnedMatch.keyBindSig,
  });
  if (!binding.valid || binding.fingerprint !== pinnedMatch.fingerprint) {
    throw new CliCoreError(
      "KEY_PIN_MISMATCH",
      `Stored pin for @${pinnedMatch.handle} (${pinnedMatch.peerId}) failed integrity verification`,
    );
  }

  if (!pinnedMatch.verified && opts?.allowTofu !== true) {
    throw new CliCoreError(
      "PEER_NOT_VERIFIED",
      `Peer @${pinnedMatch.handle} (${pinnedMatch.peerId}) is pinned but not out-of-band verified. Run "tb peers verify @${pinnedMatch.handle} <fingerprint>" or pass --trust-on-first-use.`,
    );
  }

  return pinnedMatch;
}

function makeSeenTurnKey(taskId: string, turnIndex: number): string {
  const validTaskId = TaskIdSchema.parse(taskId);
  if (!Number.isSafeInteger(turnIndex) || turnIndex <= 0) {
    throw new CliCoreError("INVALID_TURN_INDEX", `Invalid turnIndex: ${String(turnIndex)}`);
  }
  return `${validTaskId}:${turnIndex}`;
}

function loadSeenTurnsRecord(paths: CliPaths): Record<string, number> {
  const raw = readJsonFileIfExists(paths.seenTurnsFile, { requireStrict0600: true });
  if (raw === null) {
    return {};
  }
  return SeenTurnsFileSchema.parse(raw).seen;
}

export function hasSeenTurn(paths: CliPaths, taskId: string, turnIndex: number): boolean {
  const key = makeSeenTurnKey(taskId, turnIndex);
  const seen = loadSeenTurnsRecord(paths);
  return Object.hasOwn(seen, key);
}

export function markSeenTurn(paths: CliPaths, taskId: string, turnIndex: number): void {
  ensureDir0700(paths.stateDir);
  const key = makeSeenTurnKey(taskId, turnIndex);
  const seen = loadSeenTurnsRecord(paths);
  if (!Object.hasOwn(seen, key)) {
    seen[key] = Date.now();
    atomicWriteJson(paths.seenTurnsFile, { seen }, 0o600);
  }
}

export function saveLocalTaskState(paths: CliPaths, state: LocalTaskState): void {
  ensureDir0700(paths.tasksDir);
  const validated = LocalTaskStateSchema.parse(state);
  const taskDir = ensureDir0700(path.join(paths.tasksDir, validated.taskId));
  atomicWriteJson(path.join(taskDir, "state.json"), validated, 0o600);
}

export function loadLocalTaskState(paths: CliPaths, taskId: string): LocalTaskState | null {
  const validTaskId = TaskIdSchema.parse(taskId);
  const stateFile = path.join(paths.tasksDir, validTaskId, "state.json");
  const raw = readJsonFileIfExists(stateFile, { requireStrict0600: true });
  if (raw === null) {
    return null;
  }
  return LocalTaskStateSchema.parse(raw);
}

export function listLocalTaskStates(paths: CliPaths): LocalTaskState[] {
  if (!fs.existsSync(paths.tasksDir)) {
    return [];
  }
  const dirLst = fs.lstatSync(paths.tasksDir);
  if (dirLst.isSymbolicLink() || !dirLst.isDirectory()) {
    throw new CliCoreError("INVALID_TASKS_DIR", `Invalid tasks directory: ${paths.tasksDir}`);
  }
  const entries = fs.readdirSync(paths.tasksDir, { withFileTypes: true });
  const states: LocalTaskState[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name.startsWith(".")) {
      continue;
    }
    const parsedId = TaskIdSchema.safeParse(entry.name);
    if (!parsedId.success) {
      continue;
    }
    const loaded = loadLocalTaskState(paths, parsedId.data);
    if (loaded !== null) {
      states.push(loaded);
    }
  }
  states.sort((a, b) => a.taskId.localeCompare(b.taskId));
  return states;
}
