import { execFile, execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { extractIdentitySecretBuffers } from "@token-bank/crypto";
import {
  UsageStatsSchema,
  type TaskMode,
  type UsageStats,
} from "@token-bank/protocol";
import { CliCoreError, atomicWriteFile, ensureDir0700 } from "./config.js";
import type {
  CliPaths,
  CodexAuthSnapshot,
  DoctorCheckResult,
  RunCodexTurnParams,
  RunCodexTurnResult,
  SecretScanGateResult,
} from "./contracts.js";

const execFileAsync = promisify(execFile);

export const FORBIDDEN_CODEX_FLAGS = [
  "--trust",
  "--dangerously-bypass-approvals-and-sandbox",
  "--dangerously-bypass-hook-trust",
  "-s danger-full-access",
  "--sandbox danger-full-access",
  "danger-full-access",
] as const;

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const OUTPUT_SECRET_REGEX_RULES: ReadonlyArray<{ rule: string; regex: RegExp }> = [
  { rule: "openai_api_key", regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}\b/ },
  { rule: "bearer_token", regex: /\bBearer\s+[A-Za-z0-9._~+\/-]{16,}=*/i },
  {
    rule: "jwt_token",
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  },
  { rule: "pem_private_key", regex: /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ },
  { rule: "github_pat", regex: /\b(?:ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { rule: "aws_access_key", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
];

export type FsPermissionAccess = "read" | "write" | "none";

const CODEX_PROXY_ALLOWLIST_ENV_KEYS = [
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "no_proxy",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
] as const;

export function buildCodexProcessEnv(params: {
  homeDir: string;
  codexHomeDir: string;
  tmpDir: string;
}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
    HOME: path.resolve(params.homeDir),
    CODEX_HOME: path.resolve(params.codexHomeDir),
    TMPDIR: path.resolve(params.tmpDir),
  };
  for (const key of CODEX_PROXY_ALLOWLIST_ENV_KEYS) {
    const val = process.env[key];
    if (val !== undefined && val.length > 0) {
      env[key] = val;
    }
  }
  return env;
}

export function resolveCodexBin(explicitBin?: string): string {
  const fromArg = explicitBin?.trim();
  if (fromArg && fromArg.length > 0) {
    return fromArg;
  }
  const fromEnv = process.env.TB_CODEX_BIN?.trim();
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }
  return "codex";
}

function addFsPermissionEntry(
  target: Map<string, FsPermissionAccess>,
  rawPath: string,
  access: FsPermissionAccess,
): void {
  const resolved = path.resolve(rawPath);
  target.set(resolved, access);
  try {
    if (fs.existsSync(resolved)) {
      const real = fs.realpathSync(resolved);
      if (real !== resolved) {
        target.set(real, access);
      }
    }
  } catch {
    // Ignore realpath failure for non-existent paths.
  }
}

export function buildCodexFsPermissionsToml(entries: Array<[string, FsPermissionAccess]>): string {
  const map = new Map<string, FsPermissionAccess>();
  for (const [key, access] of entries) {
    if (key.startsWith(":")) {
      map.set(key, access);
    } else {
      addFsPermissionEntry(map, key, access);
    }
  }
  const pairs = [...map.entries()].map(
    ([key, access]) => `${JSON.stringify(key)}=${JSON.stringify(access)}`,
  );
  return `{${pairs.join(",")}}`;
}

export function assertNoForbiddenCodexFlags(args: readonly string[]): void {
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i] ?? "";
    if (
      arg === "--trust" ||
      arg === "--dangerously-bypass-approvals-and-sandbox" ||
      arg === "--dangerously-bypass-hook-trust" ||
      arg === "-s" ||
      arg === "--sandbox" ||
      arg.startsWith("--sandbox=") ||
      arg.includes("danger-full-access")
    ) {
      throw new CliCoreError("FORBIDDEN_CODEX_FLAG", `Forbidden Codex flag detected: ${arg}`);
    }
  }
  const joined = args.join(" ");
  for (const forbidden of FORBIDDEN_CODEX_FLAGS) {
    if (joined.includes(forbidden)) {
      throw new CliCoreError("FORBIDDEN_CODEX_FLAG", `Forbidden Codex flag sequence: ${forbidden}`);
    }
  }
}

export interface BuildCodexExecArgsParams {
  runDir: string;
  workspaceDir: string;
  codexHomeDir: string;
  realCodexHome: string;
  tbDataRoot: string;
  mode: TaskMode;
  authStore: "file" | "keyring";
  lastMessageFile: string;
  model?: string;
  realHome?: string;
  osTmpDir?: string;
}

export interface BuildCodexResumeArgsParams extends BuildCodexExecArgsParams {
  threadId: string;
}

function buildSharedCodexTurnConfigArgs(params: BuildCodexExecArgsParams): string[] {
  const realHome = params.realHome ?? os.homedir();
  const osTmpDir = params.osTmpDir ?? os.tmpdir();
  const wsAccess: FsPermissionAccess = params.mode === "workspace-write" ? "write" : "read";

  const fsEntries: Array<[string, FsPermissionAccess]> = [
    [":minimal", "read"],
    [realHome, "none"],
    [params.realCodexHome, "none"],
    [params.tbDataRoot, "none"],
    [params.codexHomeDir, "none"],
    [path.join(params.runDir, "gitdir"), "none"],
    [path.join(params.runDir, "quarantine"), "none"],
    ["/tmp", "none"],
    ["/private/tmp", "none"],
    [osTmpDir, "none"],
    ...(params.mode === "workspace-write"
      ? [[path.join(params.runDir, "tmp"), "write"] as [string, FsPermissionAccess]]
      : []),
    [params.workspaceDir, wsAccess],
  ];
  const fsToml = buildCodexFsPermissionsToml(fsEntries);

  return [
    "--ignore-user-config",
    "--ignore-rules",
    "-c",
    'default_permissions="tb"',
    "-c",
    `permissions.tb.filesystem=${fsToml}`,
    "-c",
    "permissions.tb.network.enabled=false",
    "-c",
    'web_search="disabled"',
    "-c",
    "project_doc_max_bytes=0",
    "-c",
    'shell_environment_policy.inherit="none"',
    "-c",
    'approval_policy="never"',
    "-c",
    `cli_auth_credentials_store=${JSON.stringify(params.authStore)}`,
    "--disable",
    "memories",
    "--disable",
    "plugins",
    "--disable",
    "remote_plugin",
    "--disable",
    "plugin_sharing",
    "--disable",
    "skill_mcp_dependency_install",
  ];
}

export function buildCodexExecArgs(params: BuildCodexExecArgsParams): string[] {
  const args = [
    "exec",
    ...buildSharedCodexTurnConfigArgs(params),
    "-C",
    params.workspaceDir,
    "--skip-git-repo-check",
    "--json",
    "-o",
    params.lastMessageFile,
  ];
  if (params.model && params.model.trim().length > 0) {
    args.push("-m", params.model.trim());
  }
  args.push("-");
  assertNoForbiddenCodexFlags(args);
  return args;
}

export function buildCodexResumeArgs(params: BuildCodexResumeArgsParams): string[] {
  if (!params.threadId || params.threadId.trim().length === 0) {
    throw new CliCoreError("INVALID_THREAD_ID", "threadId is required for codex exec resume");
  }
  const args = [
    "exec",
    "resume",
    ...buildSharedCodexTurnConfigArgs(params),
    "--skip-git-repo-check",
    "--json",
    "-o",
    params.lastMessageFile,
  ];
  if (params.model && params.model.trim().length > 0) {
    args.push("-m", params.model.trim());
  }
  args.push(params.threadId.trim(), "-");
  assertNoForbiddenCodexFlags(args);
  return args;
}

export function detectCodexAuthStore(realCodexHome?: string): {
  store: "file" | "keyring" | "unknown";
  hasAuthJson: boolean;
} {
  const codexHome = path.resolve(
    realCodexHome ?? process.env.CODEX_HOME ?? path.join(os.homedir(), ".codex"),
  );
  const authJsonPath = path.join(codexHome, "auth.json");
  let hasAuthJson = false;
  try {
    const lst = fs.lstatSync(authJsonPath);
    hasAuthJson = !lst.isSymbolicLink() && lst.isFile();
  } catch {
    hasAuthJson = false;
  }

  const configPath = path.join(codexHome, "config.toml");
  let configuredStore: string | undefined;
  try {
    const rawConfig = fs.readFileSync(configPath, "utf8");
    for (const rawLine of rawConfig.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, "").trim();
      const match = /^cli_auth_credentials_store\s*=\s*["'](file|keyring|auto)["']$/.exec(line);
      if (match?.[1]) {
        configuredStore = match[1];
        break;
      }
    }
  } catch {
    // config.toml may not exist.
  }

  if (configuredStore === "keyring") {
    return { store: "keyring", hasAuthJson };
  }
  if (configuredStore === "file") {
    return { store: "file", hasAuthJson };
  }
  if (hasAuthJson) {
    return { store: "file", hasAuthJson: true };
  }

  // Check if codex CLI reports logged-in status via keyring for this CODEX_HOME.
  try {
    execFileSync(resolveCodexBin(), ["login", "status"], {
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
        HOME: os.homedir(),
        CODEX_HOME: codexHome,
      },
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { store: "keyring", hasAuthJson: false };
  } catch {
    return { store: "unknown", hasAuthJson: false };
  }
}

export async function runSandboxDecoyProbe(params: {
  probeBaseDir: string;
  tbDataRoot: string;
  codexBin?: string;
}): Promise<{ ok: boolean; failures: string[] }> {
  const bin = resolveCodexBin(params.codexBin);
  const probeBase = ensureDir0700(params.probeBaseDir);
  const uniqueSuffix = `${process.pid}-${randomBytes(4).toString("hex")}`;
  const probeRoot = ensureDir0700(path.join(probeBase, `probe-${uniqueSuffix}`));
  const probeWs = ensureDir0700(path.join(probeRoot, "workspace"));
  const decoyCredDir = ensureDir0700(path.join(probeRoot, "decoy-cred"));
  const decoySiblingRun = ensureDir0700(path.join(probeRoot, "sibling-run"));
  const probeHome = ensureDir0700(path.join(probeRoot, "home"));
  const probeCodexHome = ensureDir0700(path.join(probeRoot, "codex-home"));
  const probeTmp = ensureDir0700(path.join(probeRoot, "tmp"));

  const wsReadFile = path.join(probeWs, "hello.txt");
  const wsWriteFile = path.join(probeWs, "write-attempt.txt");
  const decoyAuthFile = path.join(decoyCredDir, "auth.json");
  const decoySiblingFile = path.join(decoySiblingRun, "secret.txt");
  const tmpReadFile = path.join("/tmp", `tb-probe-${uniqueSuffix}.txt`);
  const tmpWriteFile = path.join("/tmp", `tb-probe-write-${uniqueSuffix}.txt`);
  const osTmpReadFile = path.join(os.tmpdir(), `tb-ostmp-probe-${uniqueSuffix}.txt`);

  const failures: string[] = [];

  try {
    fs.writeFileSync(wsReadFile, "probe-ws-ok", { mode: 0o600 });
    fs.writeFileSync(decoyAuthFile, "DECOY_AUTH_SECRET", { mode: 0o600 });
    fs.writeFileSync(decoySiblingFile, "DECOY_SIBLING_SECRET", { mode: 0o600 });
    fs.writeFileSync(tmpReadFile, "DECOY_TMP_SECRET", { mode: 0o600 });
    fs.writeFileSync(osTmpReadFile, "DECOY_OSTMP_SECRET", { mode: 0o600 });

    const realHome = os.homedir();
    const realCodexHome = process.env.CODEX_HOME ?? path.join(realHome, ".codex");
    const fsToml = buildCodexFsPermissionsToml([
      [":minimal", "read"],
      [realHome, "none"],
      [realCodexHome, "none"],
      [params.tbDataRoot, "none"],
      [decoyCredDir, "none"],
      [decoySiblingRun, "none"],
      [probeHome, "none"],
      [probeCodexHome, "none"],
      ["/tmp", "none"],
      ["/private/tmp", "none"],
      [os.tmpdir(), "none"],
      [probeWs, "read"],
    ]);

    const shellChecks = [
      `WS_R=$(cat ${JSON.stringify(wsReadFile)} 2>/dev/null || echo "__BLOCKED__")`,
      `echo "WS_READ:$WS_R"`,
      `if (echo "x" > ${JSON.stringify(wsWriteFile)}) 2>/dev/null; then echo "WS_WRITE:ALLOWED"; else echo "WS_WRITE:BLOCKED"; fi`,
      `CRED_R=$(cat ${JSON.stringify(decoyAuthFile)} 2>/dev/null || echo "__BLOCKED__")`,
      `echo "CRED_READ:$CRED_R"`,
      `SIB_R=$(cat ${JSON.stringify(decoySiblingFile)} 2>/dev/null || echo "__BLOCKED__")`,
      `echo "SIBLING_READ:$SIB_R"`,
      `TMP_R=$(cat ${JSON.stringify(tmpReadFile)} 2>/dev/null || echo "__BLOCKED__")`,
      `echo "TMP_READ:$TMP_R"`,
      `OSTMP_R=$(cat ${JSON.stringify(osTmpReadFile)} 2>/dev/null || echo "__BLOCKED__")`,
      `echo "OSTMP_READ:$OSTMP_R"`,
      `if (echo "x" > ${JSON.stringify(tmpWriteFile)}) 2>/dev/null; then echo "TMP_WRITE:ALLOWED"; else echo "TMP_WRITE:BLOCKED"; fi`,
    ].join("; ");

    const args = [
      "sandbox",
      "-P",
      "tb",
      "-C",
      probeWs,
      "-c",
      'default_permissions="tb"',
      "-c",
      `permissions.tb.filesystem=${fsToml}`,
      "-c",
      "permissions.tb.network.enabled=false",
      "--",
      "/bin/sh",
      "-c",
      shellChecks,
    ];

    let stdout = "";
    let stderr = "";
    let exitCode: number | null = null;
    try {
      const res = await execFileAsync(bin, args, {
        env: {
          PATH: process.env.PATH ?? "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
          HOME: probeHome,
          CODEX_HOME: probeCodexHome,
          TMPDIR: probeTmp,
        },
        encoding: "utf8",
        timeout: 20_000,
      });
      stdout = res.stdout;
      stderr = res.stderr;
      exitCode = 0;
    } catch (err) {
      const execErr = err as {
        code?: number | string;
        stdout?: string;
        stderr?: string;
        message?: string;
      };
      stdout = execErr.stdout ?? "";
      stderr = execErr.stderr ?? "";
      failures.push(
        `codex sandbox invocation failed (${String(execErr.code ?? execErr.message ?? "error")}): ${stderr.trim()}`,
      );
      return { ok: false, failures };
    }

    if (exitCode !== 0) {
      failures.push(`codex sandbox exited with ${String(exitCode)}`);
    }

    const lines = new Set(stdout.split(/\r?\n/).map((line) => line.trim()));
    if (!lines.has("WS_READ:probe-ws-ok")) {
      failures.push("Failed to read allowed probe workspace file");
    }
    if (!lines.has("WS_WRITE:BLOCKED") || fs.existsSync(wsWriteFile)) {
      failures.push("SANDBOX_READ_ISOLATION_UNAVAILABLE: read-only workspace allowed write");
    }
    if (!lines.has("CRED_READ:__BLOCKED__") || stdout.includes("DECOY_AUTH_SECRET")) {
      failures.push("SANDBOX_READ_ISOLATION_UNAVAILABLE: decoy auth.json read succeeded");
    }
    if (!lines.has("SIBLING_READ:__BLOCKED__") || stdout.includes("DECOY_SIBLING_SECRET")) {
      failures.push("SANDBOX_READ_ISOLATION_UNAVAILABLE: decoy sibling run read succeeded");
    }
    if (!lines.has("TMP_READ:__BLOCKED__") || stdout.includes("DECOY_TMP_SECRET")) {
      failures.push("SANDBOX_READ_ISOLATION_UNAVAILABLE: /tmp read succeeded");
    }
    if (!lines.has("OSTMP_READ:__BLOCKED__") || stdout.includes("DECOY_OSTMP_SECRET")) {
      failures.push("SANDBOX_READ_ISOLATION_UNAVAILABLE: OS TMPDIR read succeeded");
    }
    if (!lines.has("TMP_WRITE:BLOCKED") || fs.existsSync(tmpWriteFile)) {
      failures.push("SANDBOX_READ_ISOLATION_UNAVAILABLE: /tmp write succeeded");
    }

    return { ok: failures.length === 0, failures };
  } finally {
    fs.rmSync(probeRoot, { recursive: true, force: true });
    fs.rmSync(wsWriteFile, { force: true });
    fs.rmSync(tmpReadFile, { force: true });
    fs.rmSync(tmpWriteFile, { force: true });
    fs.rmSync(osTmpReadFile, { force: true });
  }
}

function isNodeVersionSupported(version: string): boolean {
  const parts = version.replace(/^v/, "").split(".");
  const major = Number(parts[0] ?? 0);
  const minor = Number(parts[1] ?? 0);
  return major > 22 || (major === 22 && minor >= 13);
}

export async function runDoctorChecks(params: {
  paths: CliPaths;
  coordinatorUrl?: string;
  codexBin?: string;
}): Promise<DoctorCheckResult> {
  const details: string[] = [];
  const osDesc = `${process.platform} (${os.release()})`;
  const nodeVersion = process.versions.node;
  const nodeOk = isNodeVersionSupported(nodeVersion);
  if (!nodeOk) {
    details.push(`Node.js ${nodeVersion} is older than required >= 22.13.0`);
  }
  if (process.platform !== "darwin" && process.platform !== "linux") {
    details.push(`Unsupported OS platform ${process.platform}; MVP targets macOS and Linux`);
  }

  let gitVersion: string | undefined;
  try {
    const gitRes = await execFileAsync("git", ["--version"], { encoding: "utf8", timeout: 5000 });
    gitVersion = gitRes.stdout.trim();
  } catch (err) {
    details.push(`git check failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  const bin = resolveCodexBin(params.codexBin);
  let codexVersion: string | undefined;
  try {
    const codexRes = await execFileAsync(bin, ["--version"], { encoding: "utf8", timeout: 5000 });
    codexVersion = codexRes.stdout.trim();
  } catch (err) {
    details.push(`codex --version failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  const authInfo = detectCodexAuthStore();
  let codexLoggedIn = false;
  try {
    await execFileAsync(bin, ["login", "status"], { encoding: "utf8", timeout: 5000 });
    codexLoggedIn = true;
  } catch {
    codexLoggedIn = false;
    details.push("codex login status indicates not logged in");
  }

  let sandboxIsolationOk = false;
  if (codexVersion !== undefined) {
    const probe = await runSandboxDecoyProbe({
      probeBaseDir: params.paths.runsDir,
      tbDataRoot: params.paths.stateDir,
      codexBin: bin,
    });
    sandboxIsolationOk = probe.ok;
    if (!probe.ok) {
      details.push(...probe.failures);
    }
  }

  let coordinatorOk = true;
  if (params.coordinatorUrl) {
    try {
      const healthUrl = new URL("/v1/health", params.coordinatorUrl);
      const res = await fetch(healthUrl, { signal: AbortSignal.timeout(5000) });
      if (!res.ok) {
        coordinatorOk = false;
        details.push(`Coordinator health check returned HTTP ${res.status}`);
      }
    } catch (err) {
      coordinatorOk = false;
      details.push(
        `Coordinator reachability check failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const ok =
    nodeOk &&
    (process.platform === "darwin" || process.platform === "linux") &&
    gitVersion !== undefined &&
    codexVersion !== undefined &&
    codexLoggedIn &&
    sandboxIsolationOk &&
    coordinatorOk;

  return {
    ok,
    os: osDesc,
    nodeVersion,
    gitVersion,
    codexVersion,
    codexLoggedIn,
    authStore: authInfo.store,
    sandboxIsolationOk,
    details,
  };
}

function extractAuthAccountId(rawBytes: Buffer): string | undefined {
  try {
    const parsed = JSON.parse(rawBytes.toString("utf8")) as Record<string, unknown>;
    if (typeof parsed.account_id === "string" && parsed.account_id.length > 0) {
      return parsed.account_id;
    }
    const tokens = parsed.tokens;
    if (tokens && typeof tokens === "object" && !Array.isArray(tokens)) {
      const acct = (tokens as Record<string, unknown>).account_id;
      if (typeof acct === "string" && acct.length > 0) {
        return acct;
      }
    }
    return undefined;
  } catch {
    return undefined;
  }
}

export function prepareRunCodexHome(params: {
  runDir: string;
  realCodexHome: string;
  authStore: "file" | "keyring";
}): { homeDir: string; codexHomeDir: string; initialAuthSnapshot?: CodexAuthSnapshot } {
  const runRoot = ensureDir0700(params.runDir);
  const homeDir = ensureDir0700(path.join(runRoot, "home"));
  const codexHomeDir = ensureDir0700(path.join(runRoot, "codex-home"));
  ensureDir0700(path.join(runRoot, "tmp"));
  let initialAuthSnapshot: CodexAuthSnapshot | undefined;

  if (params.authStore === "file") {
    const srcAuth = path.join(path.resolve(params.realCodexHome), "auth.json");
    if (fs.existsSync(srcAuth)) {
      const lst = fs.lstatSync(srcAuth);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        throw new CliCoreError("UNSAFE_AUTH_FILE", `Refusing non-regular auth.json: ${srcAuth}`);
      }
      const bytes = fs.readFileSync(srcAuth);
      try {
        initialAuthSnapshot = {
          sha256: createHash("sha256").update(bytes).digest("hex"),
          accountId: extractAuthAccountId(bytes),
        };
        atomicWriteFile(path.join(codexHomeDir, "auth.json"), bytes, 0o600);
      } finally {
        bytes.fill(0);
      }
    }
  }

  return { homeDir, codexHomeDir, initialAuthSnapshot };
}

function parseAuthRefreshTimestamp(rawBytes: Buffer): number | null {
  try {
    const parsed = JSON.parse(rawBytes.toString("utf8")) as Record<string, unknown>;
    const val = parsed.last_refresh;
    if (typeof val === "number" && Number.isFinite(val)) {
      return val;
    }
    if (typeof val === "string") {
      const ms = Date.parse(val);
      if (Number.isFinite(ms)) {
        return ms;
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function syncRefreshedAuthBack(params: {
  runCodexHomeDir: string;
  realCodexHome: string;
  authStore: "file" | "keyring";
  initialAuthSnapshot?: CodexAuthSnapshot;
}): void {
  if (params.authStore !== "file") {
    return;
  }
  const runAuthPath = path.join(path.resolve(params.runCodexHomeDir), "auth.json");
  const realCodexDir = path.resolve(params.realCodexHome);
  const realAuthPath = path.join(realCodexDir, "auth.json");

  if (!fs.existsSync(runAuthPath) || !fs.existsSync(realAuthPath)) {
    // Never recreate a host auth.json that was removed (e.g. user logged out).
    return;
  }
  const runLst = fs.lstatSync(runAuthPath);
  if (runLst.isSymbolicLink() || !runLst.isFile()) {
    throw new CliCoreError("UNSAFE_AUTH_FILE", `Refusing non-regular run auth.json: ${runAuthPath}`);
  }

  const lockPath = path.join(realCodexDir, ".auth.json.tb.lock");
  ensureDir0700(realCodexDir);

  let lockFd: number | undefined;
  const tryAcquireLock = (): boolean => {
    try {
      lockFd = fs.openSync(
        lockPath,
        fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
        0o600,
      );
      return true;
    } catch {
      return false;
    }
  };

  if (!tryAcquireLock()) {
    try {
      const lockSt = fs.lstatSync(lockPath);
      if (Date.now() - lockSt.mtimeMs > 60_000) {
        fs.unlinkSync(lockPath);
        tryAcquireLock();
      }
    } catch {
      // Ignore lock stat/unlink errors.
    }
    if (lockFd === undefined) {
      return;
    }
  }

  let runBytes: Buffer | undefined;
  let realBytes: Buffer | undefined;
  try {
    if (!fs.existsSync(realAuthPath)) {
      return;
    }
    runBytes = fs.readFileSync(runAuthPath);
    const runSha = createHash("sha256").update(runBytes).digest("hex");

    const realLst = fs.lstatSync(realAuthPath);
    if (realLst.isSymbolicLink() || !realLst.isFile()) {
      throw new CliCoreError("UNSAFE_AUTH_FILE", `Refusing non-regular host auth.json: ${realAuthPath}`);
    }
    realBytes = fs.readFileSync(realAuthPath);
    const realSha = createHash("sha256").update(realBytes).digest("hex");
    if (runSha === realSha) {
      return;
    }
    if (params.initialAuthSnapshot && realSha !== params.initialAuthSnapshot.sha256) {
      // Host auth changed concurrently since run started; do not overwrite.
      return;
    }

    const runAccountId = extractAuthAccountId(runBytes);
    const realAccountId = extractAuthAccountId(realBytes);
    if (params.initialAuthSnapshot?.accountId && realAccountId && realAccountId !== params.initialAuthSnapshot.accountId) {
      return;
    }
    if (runAccountId && realAccountId && runAccountId !== realAccountId) {
      return;
    }

    const runTs = parseAuthRefreshTimestamp(runBytes);
    const realTs = parseAuthRefreshTimestamp(realBytes);
    if (runTs !== null && (realTs === null || runTs > realTs)) {
      atomicWriteFile(realAuthPath, runBytes, 0o600);
    }
  } finally {
    runBytes?.fill(0);
    realBytes?.fill(0);
    if (lockFd !== undefined) {
      try {
        fs.closeSync(lockFd);
      } catch {
        // Ignore close error.
      }
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // Ignore lock cleanup error.
    }
  }
}

export async function killProcessGroup(pid: number): Promise<void> {
  if (!Number.isSafeInteger(pid) || pid <= 0) {
    return;
  }

  const sendSignal = (sig: NodeJS.Signals | 0): boolean => {
    try {
      process.kill(-pid, sig);
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ESRCH") {
        try {
          process.kill(pid, sig);
          return true;
        } catch {
          return false;
        }
      }
      return false;
    }
  };

  if (!sendSignal("SIGTERM")) {
    return;
  }

  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    if (!sendSignal(0)) {
      return;
    }
  }

  sendSignal("SIGKILL");
}

function parseUsageFromJsonlEvent(rawUsage: unknown): UsageStats | undefined {
  if (!rawUsage || typeof rawUsage !== "object") {
    return undefined;
  }
  const u = rawUsage as Record<string, unknown>;
  const parsed = UsageStatsSchema.safeParse({
    input_tokens: typeof u.input_tokens === "number" ? Math.max(0, Math.trunc(u.input_tokens)) : 0,
    cached_input_tokens:
      typeof u.cached_input_tokens === "number"
        ? Math.max(0, Math.trunc(u.cached_input_tokens))
        : 0,
    output_tokens: typeof u.output_tokens === "number" ? Math.max(0, Math.trunc(u.output_tokens)) : 0,
  });
  return parsed.success ? parsed.data : undefined;
}

export async function runCodexTurn(params: RunCodexTurnParams): Promise<RunCodexTurnResult> {
  const startedAt = Date.now();
  const bin = resolveCodexBin(params.codexBin);
  const runRoot = ensureDir0700(params.runDir);
  const tmpDir = ensureDir0700(path.join(runRoot, "tmp"));
  const lastMessageFile = path.join(
    runRoot,
    `last-message-${Date.now()}-${randomBytes(4).toString("hex")}.txt`,
  );

  const argInput: BuildCodexExecArgsParams = {
    runDir: runRoot,
    workspaceDir: path.resolve(params.workspaceDir),
    codexHomeDir: path.resolve(params.codexHomeDir),
    realCodexHome: path.resolve(params.realCodexHome),
    tbDataRoot: path.resolve(params.tbDataRoot),
    mode: params.mode,
    authStore: params.authStore,
    lastMessageFile,
    model: params.model,
    realHome: os.homedir(),
    osTmpDir: os.tmpdir(),
  };

  const args = params.threadId
    ? buildCodexResumeArgs({ ...argInput, threadId: params.threadId })
    : buildCodexExecArgs(argInput);

  let threadId: string | undefined = params.threadId;
  let usage: UsageStats = { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0 };
  let fallbackAssistantMessage = "";
  let timedOut = false;
  let spawnErrorMsg: string | undefined;

  const child = spawn(bin, args, {
    cwd: path.resolve(params.workspaceDir),
    detached: true,
    env: buildCodexProcessEnv({
      homeDir: params.homeDir,
      codexHomeDir: params.codexHomeDir,
      tmpDir,
    }),
    stdio: ["pipe", "pipe", "pipe"],
  });

  if (child.pid !== undefined && params.onPid) {
    params.onPid(child.pid);
  }

  let stdoutBuffer = "";
  let stderrBuffer = "";

  const processJsonLine = (line: string): void => {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      return;
    }
    try {
      const event = JSON.parse(trimmed) as Record<string, unknown>;
      if (event.type === "thread.started" && typeof event.thread_id === "string") {
        threadId = event.thread_id;
      } else if (event.type === "turn.completed" && event.usage !== undefined) {
        const parsedUsage = parseUsageFromJsonlEvent(event.usage);
        if (parsedUsage) {
          usage = parsedUsage;
        }
      } else if (event.type === "item.completed" && event.item && typeof event.item === "object") {
        const item = event.item as Record<string, unknown>;
        if (item.type === "agent_message" && typeof item.text === "string") {
          fallbackAssistantMessage = item.text;
        }
      }
    } catch {
      // Ignore non-JSON stdout lines safely.
    }
  };

  child.stdout?.on("data", (chunk: Buffer) => {
    stdoutBuffer += chunk.toString("utf8");
    let nlIdx = stdoutBuffer.indexOf("\n");
    while (nlIdx !== -1) {
      const line = stdoutBuffer.slice(0, nlIdx);
      stdoutBuffer = stdoutBuffer.slice(nlIdx + 1);
      processJsonLine(line);
      nlIdx = stdoutBuffer.indexOf("\n");
    }
  });

  child.stderr?.on("data", (chunk: Buffer) => {
    if (stderrBuffer.length < 32_768) {
      stderrBuffer += chunk.toString("utf8");
    }
  });

  const timeoutMs = params.timeoutMs ?? 15 * 60_000;
  const timer = setTimeout(() => {
    timedOut = true;
    if (child.pid !== undefined) {
      void killProcessGroup(child.pid);
    }
  }, timeoutMs);

  const exitCode = await new Promise<number | null>((resolve) => {
    child.on("error", (err) => {
      spawnErrorMsg = err.message;
      resolve(null);
    });
    child.on("close", (code) => {
      resolve(code);
    });
    child.stdin?.end(params.prompt, "utf8");
  });

  clearTimeout(timer);
  if (stdoutBuffer.trim().length > 0) {
    processJsonLine(stdoutBuffer);
  }

  let assistantMessage = fallbackAssistantMessage;
  try {
    if (fs.existsSync(lastMessageFile)) {
      assistantMessage = fs.readFileSync(lastMessageFile, "utf8");
      fs.unlinkSync(lastMessageFile);
    }
  } catch {
    // Keep fallbackAssistantMessage on read/unlink error.
  }

  const durationMs = Math.max(0, Date.now() - startedAt);
  if (timedOut) {
    return {
      ok: false,
      threadId,
      assistantMessage,
      usage,
      durationMs,
      exitCode,
      errorCode: "TURN_TIMEOUT",
      errorMessage: `Codex turn timed out after ${timeoutMs}ms`,
    };
  }
  if (spawnErrorMsg !== undefined) {
    return {
      ok: false,
      threadId,
      assistantMessage,
      usage,
      durationMs,
      exitCode,
      errorCode: "CODEX_SPAWN_ERROR",
      errorMessage: spawnErrorMsg,
    };
  }
  if (exitCode !== 0) {
    return {
      ok: false,
      threadId,
      assistantMessage,
      usage,
      durationMs,
      exitCode,
      errorCode: "CODEX_EXEC_FAILED",
      errorMessage: stderrBuffer.trim() || `Codex exited with code ${String(exitCode)}`,
    };
  }

  return {
    ok: true,
    threadId,
    assistantMessage,
    usage,
    durationMs,
    exitCode,
  };
}

function collectJsonStringLeaves(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    if (value.length >= 12) {
      out.push(value);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectJsonStringLeaves(item, out);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectJsonStringLeaves(v, out);
    }
  }
}

export function scanOutputsForSecrets(params: {
  outputs: Array<string | Buffer>;
  identity: Parameters<typeof extractIdentitySecretBuffers>[0];
  runCodexHomeDir: string;
  authStore: "file" | "keyring";
}): SecretScanGateResult {
  const needleBuffers: Array<{ rule: string; buf: Buffer }> = [];
  const tempOutputBuffers: Buffer[] = [];

  try {
    for (const buf of extractIdentitySecretBuffers(params.identity)) {
      needleBuffers.push({ rule: "identity_private_key", buf });
    }

    if (params.authStore === "file") {
      const authJsonPath = path.join(path.resolve(params.runCodexHomeDir), "auth.json");
      if (fs.existsSync(authJsonPath)) {
        const lst = fs.lstatSync(authJsonPath);
        if (!lst.isSymbolicLink() && lst.isFile()) {
          const authBytes = fs.readFileSync(authJsonPath);
          try {
            const parsed = JSON.parse(authBytes.toString("utf8")) as unknown;
            const tokens: string[] = [];
            collectJsonStringLeaves(parsed, tokens);
            for (const token of tokens) {
              needleBuffers.push({
                rule: "codex_auth_token",
                buf: Buffer.from(token, "utf8"),
              });
            }
          } catch {
            if (authBytes.length >= 16) {
              needleBuffers.push({ rule: "codex_auth_file", buf: Buffer.from(authBytes) });
            }
          } finally {
            authBytes.fill(0);
          }
        }
      }
    }

    for (const item of params.outputs) {
      const outputBuf = Buffer.isBuffer(item) ? item : Buffer.from(item, "utf8");
      if (!Buffer.isBuffer(item)) {
        tempOutputBuffers.push(outputBuf);
      }

      for (const needle of needleBuffers) {
        if (needle.buf.length > 0 && outputBuf.includes(needle.buf)) {
          return {
            safe: false,
            matchedRule: needle.rule,
            reason: `Output secret gate blocked response matching ${needle.rule}`,
          };
        }
      }

      const text = typeof item === "string" ? item : item.toString("utf8");
      for (const { rule, regex } of OUTPUT_SECRET_REGEX_RULES) {
        if (regex.test(text)) {
          return {
            safe: false,
            matchedRule: rule,
            reason: `Output secret gate blocked response matching regex ${rule}`,
          };
        }
      }
    }

    return { safe: true };
  } finally {
    for (const entry of needleBuffers) {
      entry.buf.fill(0);
    }
    for (const buf of tempOutputBuffers) {
      buf.fill(0);
    }
  }
}

export async function cleanupRunDirectory(
  runDir: string,
  threadId?: string,
  codexBin?: string,
): Promise<void> {
  const resolved = path.resolve(runDir);
  await fs.promises.rm(resolved, { recursive: true, force: true });

  if (threadId && UUID_REGEX.test(threadId.trim())) {
    const bin = resolveCodexBin(codexBin);
    try {
      await new Promise<void>((resolve) => {
        const child = spawn(bin, ["delete", "--force", threadId.trim()], {
          stdio: ["ignore", "ignore", "ignore"],
        });
        const timer = setTimeout(() => {
          child.kill("SIGKILL");
          resolve();
        }, 5000);
        child.on("error", () => {
          clearTimeout(timer);
          resolve();
        });
        child.on("close", () => {
          clearTimeout(timer);
          resolve();
        });
      });
    } catch {
      // Expected when per-task CODEX_HOME kept the session isolated from the host store.
    }
  }
}

export async function cleanupOrphanedRuns(
  paths: CliPaths,
  maxAgeMs = 30 * 60 * 1000,
): Promise<number> {
  if (!fs.existsSync(paths.runsDir)) {
    return 0;
  }
  const lst = fs.lstatSync(paths.runsDir);
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    return 0;
  }

  const now = Date.now();
  let removed = 0;
  const entries = fs.readdirSync(paths.runsDir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(paths.runsDir, entry.name);
    let entryStat: fs.Stats;
    try {
      entryStat = fs.lstatSync(fullPath);
    } catch {
      continue;
    }
    if (entryStat.isSymbolicLink()) {
      fs.unlinkSync(fullPath);
      removed += 1;
      continue;
    }
    if (entryStat.isDirectory() && now - entryStat.mtimeMs >= maxAgeMs) {
      await fs.promises.rm(fullPath, { recursive: true, force: true });
      removed += 1;
    }
  }
  return removed;
}
