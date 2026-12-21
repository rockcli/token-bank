import type { IdentityKeys } from "@token-bank/crypto";
import type {
  InspectOutput,
  IpcApproveResponse,
  IpcRejectResponse,
  IpcRequest,
  IpcResponse,
  ManifestEntry,
  PeerInfo,
  PendingReviewSummary,
  ReviewMode,
  RiskReport,
  StaticRiskFlag,
  TaskMode,
  UsageStats,
} from "@token-bank/protocol";

export interface CliPaths {
  configDir: string;
  stateDir: string;
  configFile: string;
  identityFile: string;
  peersFile: string;
  seenTurnsFile: string;
  runsDir: string;
  runIpcDir: string;
  tasksDir: string;
}

export interface CliConfig {
  coordinatorUrl: string;
  allowInsecureHttp?: boolean;
  handle: string;
  peerId: string;
}

export interface PinnedPeer {
  peerId: string;
  handle: string;
  signPub: string;
  encPub: string;
  keyBindSig: string;
  fingerprint: string;
  verified: boolean;
  verifiedAt?: number;
  pinnedAt: number;
}

export interface LocalTurnRecord {
  turnIndex: number;
  leaseEpoch: number;
  status: string;
  assistantMessage?: string;
  patchDiff?: string;
  changedFiles?: string[];
  usage?: UsageStats;
  baseTreeSha256?: string;
  resultTreeSha256?: string;
  savedAt: number;
  ackedAt?: number;
}

export interface LocalTaskState {
  taskId: string;
  mode: TaskMode;
  lenderPeerId: string;
  lenderHandle: string;
  currentTurn: number;
  turns: Record<string, LocalTurnRecord>;
}

export interface SecretMatch {
  path: string;
  rule: string;
  line?: number;
}

export interface PackOptions {
  cwd: string;
  includeUntracked?: boolean;
  includePaths?: string[];
  allowSuspectMatch?: boolean;
}

export interface PackedWorkspace {
  manifest: ManifestEntry[];
  archiveTarGz: Buffer;
  archiveBytes: number;
  uncompressedBytes: number;
  fileCount: number;
  treeSha256: string;
  secretWarnings: SecretMatch[];
}

export interface DiffInspection {
  binaryFiles: string[];
  symlinks: string[];
  modeChanges: string[];
  deletedFiles: string[];
  sensitivePaths: string[];
  sanitizedDiff: string;
}

export interface IsolatedGitContext {
  gitDir: string;
  workTree: string;
}

export interface ShareIpcHandlers {
  onInspect(taskId: string): Promise<InspectOutput>;
  onApprove(req: {
    taskId: string;
    code: string;
    contentSha256?: string;
  }): Promise<IpcApproveResponse>;
  onReject(req: { taskId: string; reason?: string }): Promise<IpcRejectResponse>;
  onListPending(): Promise<PendingReviewSummary[]>;
}

export interface ShareIpcServer {
  socketPath: string;
  tokenPath: string;
  close(): Promise<void>;
}

export interface DoctorCheckResult {
  ok: boolean;
  os: string;
  nodeVersion: string;
  gitVersion?: string;
  codexVersion?: string;
  codexLoggedIn: boolean;
  authStore: "file" | "keyring" | "unknown";
  sandboxIsolationOk: boolean;
  details: string[];
}

export interface CodexAuthSnapshot {
  sha256: string;
  accountId?: string;
}

export interface RunCodexTurnParams {
  runDir: string;
  workspaceDir: string;
  homeDir: string;
  codexHomeDir: string;
  realCodexHome: string;
  tbDataRoot: string;
  mode: TaskMode;
  prompt: string;
  threadId?: string;
  model?: string;
  authStore: "file" | "keyring";
  timeoutMs?: number;
  codexBin?: string;
  onPid?: (pid: number) => void;
}

export interface RunCodexTurnResult {
  ok: boolean;
  threadId?: string;
  assistantMessage: string;
  usage: UsageStats;
  durationMs: number;
  exitCode: number | null;
  errorCode?: string;
  errorMessage?: string;
}

export interface SecretScanGateResult {
  safe: boolean;
  reason?: string;
  matchedRule?: string;
}

export interface CliCoreApi {
  resolveCliPaths(overrides?: { configDir?: string; stateDir?: string }): CliPaths;
  atomicWriteFile(filePath: string, data: Uint8Array | string, mode?: number): void;
  atomicWriteJson(filePath: string, data: unknown, mode?: number): void;
  loadCliConfig(paths: CliPaths): CliConfig | null;
  saveCliConfig(paths: CliPaths, config: CliConfig): void;
  loadPeersMap(paths: CliPaths): Record<string, PinnedPeer>;
  upsertPeerPin(
    paths: CliPaths,
    peer: PeerInfo,
    opts: { verified: boolean; trustOnFirstUse?: boolean },
  ): PinnedPeer;
  verifyPeerOutOfBand(
    paths: CliPaths,
    peer: PeerInfo,
    expectedFingerprintInput: string,
  ): PinnedPeer;
  requireVerifiedPeer(
    paths: CliPaths,
    target: string,
    opts?: { allowTofu?: boolean; coordinatorPeers?: PeerInfo[] },
  ): PinnedPeer;
  hasSeenTurn(paths: CliPaths, taskId: string, turnIndex: number): boolean;
  markSeenTurn(paths: CliPaths, taskId: string, turnIndex: number): void;
  saveLocalTaskState(paths: CliPaths, state: LocalTaskState): void;
  loadLocalTaskState(paths: CliPaths, taskId: string): LocalTaskState | null;
  listLocalTaskStates(paths: CliPaths): LocalTaskState[];

  packWorkspaceSnapshot(opts: PackOptions): Promise<PackedWorkspace>;
  computeLocalTrackedTreeSha256(cwd: string): string;
  validateAndExtractArchive(params: {
    archiveTarGz: Buffer;
    expectedManifest: ManifestEntry[];
    quarantineDir: string;
  }): Promise<{ fileCount: number; totalBytes: number }>;
  inspectPatchForBorrower(patchDiff: string): DiffInspection;
  applyPatchSafely(params: {
    cwd: string;
    patchDiff: string;
    threeWay?: boolean;
    allowBinary?: boolean;
    confirmSensitive?: (paths: string[]) => Promise<boolean>;
  }): Promise<{ applied: boolean; filesChanged: string[] }>;
  escapeAnsi(input: string): string;

  initIsolatedBaseline(ctx: IsolatedGitContext): { baseTreeSha256: string };
  extractIncrementalTurnDiff(
    ctx: IsolatedGitContext,
    turnIndex: number,
  ): {
    patchDiff: string;
    changedFiles: string[];
    baseTreeSha256: string;
    resultTreeSha256: string;
  };
  resetWorkspaceToHead(ctx: IsolatedGitContext): void;

  scanQuarantineRisks(params: {
    prompt: string;
    mode: TaskMode;
    manifest: ManifestEntry[];
    quarantineDir: string;
  }): StaticRiskFlag[];
  computeInspectionContentSha256(params: {
    prompt: string;
    mode: TaskMode;
    manifest: ManifestEntry[];
  }): string;
  formatInspectOutput(params: {
    taskId: string;
    turnIndex: number;
    leaseEpoch: number;
    borrowerHandle: string;
    borrowerPeerId: string;
    mode: TaskMode;
    quarantineDir: string;
    prompt: string;
    manifest: ManifestEntry[];
    staticFlags: StaticRiskFlag[];
    reviewerReport?: RiskReport;
    reviewExpiresAt: number;
  }): InspectOutput;
  formatUntrustedPromptBlock(prompt: string): string;
  runPreAcceptanceReviewer(params: {
    reviewMode: ReviewMode;
    reviewerCmd?: string;
    inspection: InspectOutput;
    reviewCwd: string;
    codexHome: string;
    homeDir: string;
    realCodexHome?: string;
    tbDataRoot?: string;
    authStore: "file" | "keyring";
    codexBin?: string;
    timeoutMs?: number;
  }): Promise<{ report?: RiskReport; error?: string }>;
  generateApprovalCode(): string;
  startShareIpcServer(paths: CliPaths, handlers: ShareIpcHandlers): Promise<ShareIpcServer>;
  callShareIpc(paths: CliPaths, req: IpcRequest, pid?: number): Promise<IpcResponse>;

  detectCodexAuthStore(realCodexHome?: string): {
    store: "file" | "keyring" | "unknown";
    hasAuthJson: boolean;
  };
  runSandboxDecoyProbe(params: {
    probeBaseDir: string;
    tbDataRoot: string;
    codexBin?: string;
  }): Promise<{ ok: boolean; failures: string[] }>;
  runDoctorChecks(params: {
    paths: CliPaths;
    coordinatorUrl?: string;
    codexBin?: string;
  }): Promise<DoctorCheckResult>;
  prepareRunCodexHome(params: {
    runDir: string;
    realCodexHome: string;
    authStore: "file" | "keyring";
  }): { homeDir: string; codexHomeDir: string; initialAuthSnapshot?: CodexAuthSnapshot };
  syncRefreshedAuthBack(params: {
    runCodexHomeDir: string;
    realCodexHome: string;
    authStore: "file" | "keyring";
    initialAuthSnapshot?: CodexAuthSnapshot;
  }): void;
  runCodexTurn(params: RunCodexTurnParams): Promise<RunCodexTurnResult>;
  scanOutputsForSecrets(params: {
    outputs: Array<string | Buffer>;
    identity: IdentityKeys;
    runCodexHomeDir: string;
    authStore: "file" | "keyring";
  }): SecretScanGateResult;
  killProcessGroup(pid: number): Promise<void>;
  cleanupRunDirectory(runDir: string, threadId?: string, codexBin?: string): Promise<void>;
  cleanupOrphanedRuns(paths: CliPaths, maxAgeMs?: number): Promise<number>;
}
