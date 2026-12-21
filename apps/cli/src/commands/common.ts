import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline/promises";
import { loadIdentityFile, type IdentityKeys } from "@token-bank/crypto";
import type { CliConfig, CliPaths } from "../core/contracts.js";
import { loadCliConfig, resolveCliPaths } from "../core/index.js";
import { CoordinatorClient } from "../net/client.js";

export class CliCommandError extends Error {
  readonly exitCode: number;

  constructor(message: string, exitCode = 1) {
    super(message);
    this.name = "CliCommandError";
    this.exitCode = exitCode;
  }
}

export interface LoadedClientContext {
  paths: CliPaths;
  config: CliConfig;
  identity: IdentityKeys;
  client: CoordinatorClient;
}

export function resolveRealCodexHome(): string {
  const envHome = process.env.CODEX_HOME?.trim();
  if (envHome && envHome.length > 0) {
    return path.resolve(envHome);
  }
  return path.join(os.homedir(), ".codex");
}

export function requireLoadedClientContext(): LoadedClientContext {
  const paths = resolveCliPaths();
  const config = loadCliConfig(paths);
  if (!config) {
    throw new CliCommandError(
      "Not joined to a coordinator yet. Run 'tb join <url> --name <handle>' first.",
    );
  }
  if (!existsSync(paths.identityFile)) {
    throw new CliCommandError(
      `Identity file missing at ${paths.identityFile}. Re-run 'tb join <url> --name <handle>' to register.`,
    );
  }
  const identity = loadIdentityFile(paths.identityFile);
  const client = new CoordinatorClient({
    baseUrl: config.coordinatorUrl,
    identity,
    allowInsecureHttp: config.allowInsecureHttp,
  });
  return { paths, config, identity, client };
}

const DURATION_PATTERN = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)$/i;
const UNIT_MULTIPLIERS: Readonly<Record<string, number>> = {
  ms: 1,
  s: 1_000,
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
};

export function parseDurationMs(input: string): number {
  const trimmed = input.trim();
  const match = DURATION_PATTERN.exec(trimmed);
  if (!match) {
    throw new CliCommandError(
      `Invalid duration "${input}". Expected format like 30s, 5m, 2h, or 7d.`,
    );
  }
  const valueStr = match[1];
  const unitStr = match[2]?.toLowerCase();
  if (!valueStr || !unitStr) {
    throw new CliCommandError(`Invalid duration "${input}".`);
  }
  const multiplier = UNIT_MULTIPLIERS[unitStr];
  if (!multiplier) {
    throw new CliCommandError(`Unsupported duration unit in "${input}".`);
  }
  const ms = Math.round(Number(valueStr) * multiplier);
  if (!Number.isSafeInteger(ms) || ms <= 0) {
    throw new CliCommandError(`Duration must resolve to a positive integer ms: "${input}"`);
  }
  return ms;
}

export async function readStdinAll(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function promptLine(question: string): Promise<string> {
  if (!process.stdin.isTTY) {
    throw new CliCommandError("Interactive TTY input required.");
  }
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });
  try {
    return await rl.question(question);
  } finally {
    rl.close();
  }
}

export async function promptYesNo(question: string, defaultYes = false): Promise<boolean> {
  if (!process.stdin.isTTY) {
    return false;
  }
  const answer = (await promptLine(question)).trim().toLowerCase();
  if (answer.length === 0) {
    return defaultYes;
  }
  return answer === "y" || answer === "yes";
}

export async function promptHidden(question: string): Promise<string> {
  if (!process.stdin.isTTY) {
    throw new CliCommandError("Interactive TTY required for hidden input; pass --invite-stdin instead.");
  }

  return new Promise<string>((resolve, reject) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    stdout.write(question);

    const wasRaw = Boolean(stdin.isRaw);
    try {
      stdin.setRawMode?.(true);
    } catch {
      // Proceed even if setRawMode is unavailable in a pseudo-TTY.
    }
    stdin.resume();

    let value = "";
    const cleanup = () => {
      stdin.off("data", onData);
      try {
        stdin.setRawMode?.(wasRaw);
      } catch {
        // Ignore raw mode restore errors.
      }
      stdin.pause();
    };

    const onData = (chunk: Buffer | string) => {
      const text = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      for (const ch of text) {
        if (ch === "\u0003") {
          stdout.write("\n");
          cleanup();
          reject(new CliCommandError("Input cancelled by user.", 130));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          stdout.write("\n");
          cleanup();
          resolve(value);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) {
            value = value.slice(0, -1);
          }
          continue;
        }
        if (ch >= " ") {
          value += ch;
        }
      }
    };

    stdin.on("data", onData);
  });
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}
