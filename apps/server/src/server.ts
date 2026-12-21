import { EventEmitter } from "node:events";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { PROTOCOL_LIMITS } from "@token-bank/protocol";
import { NonceReplayCache, type HttpAuthContext } from "./auth.js";
import { ensureBlobDir } from "./blobs.js";
import { openCoordinatorDb } from "./db.js";
import { createHttpHandler } from "./routes.js";
import {
  DEFAULT_SCHEDULER_CONFIG,
  reapExpired,
  type ReapSummary,
  type SchedulerConfig,
  type SchedulerContext,
} from "./scheduler.js";
import { WsHub } from "./ws.js";

export * from "./auth.js";
export * from "./blobs.js";
export * from "./db.js";
export * from "./errors.js";
export * from "./routes.js";
export * from "./scheduler.js";
export * from "./ws.js";

export interface CoordinatorServerOptions {
  addr?: string;
  host?: string;
  port?: number;
  dbPath?: string;
  blobDir?: string;
  blobTtlSec?: number;
  resultTtlSec?: number;
  publicOrigin?: string;
  leaseWindowMs?: number;
  uploadedClaimTimeoutMs?: number;
  reviewTimeoutMs?: number;
  heartbeatMissTimeoutMs?: number;
  reapIntervalMs?: number;
  version?: string;
  now?: () => number;
}

export interface StartedCoordinatorServer {
  url: string;
  host: string;
  port: number;
  close(): Promise<void>;
}

export interface CoordinatorServerInstance {
  db: DatabaseSync;
  blobDir: string;
  wsHub: WsHub;
  schedulerContext: SchedulerContext;
  nonceCache: NonceReplayCache;
  httpServer: http.Server;
  start(): Promise<StartedCoordinatorServer>;
  close(): Promise<void>;
  reapNow(now?: number): Promise<ReapSummary>;
}

export function parseListenAddr(addr: string): { host: string; port: number } {
  const trimmed = addr.trim();
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx === -1) {
      throw new Error(`Invalid IPv6 listen address: "${addr}"`);
    }
    const host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (!rest.startsWith(":")) {
      throw new Error(`Listen address must include :port: "${addr}"`);
    }
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`Invalid port in address: "${addr}"`);
    }
    return { host, port };
  }

  const colonIdx = trimmed.lastIndexOf(":");
  if (colonIdx === -1) {
    const port = Number(trimmed);
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw new Error(`Invalid listen address: "${addr}"`);
    }
    return { host: "127.0.0.1", port };
  }

  const host = trimmed.slice(0, colonIdx) || "0.0.0.0";
  const port = Number(trimmed.slice(colonIdx + 1));
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid port in address: "${addr}"`);
  }
  return { host, port };
}

export function createCoordinatorServer(
  opts: CoordinatorServerOptions = {},
): CoordinatorServerInstance {
  const parsedAddr = parseListenAddr(opts.addr ?? "127.0.0.1:8443");
  const listenHost = opts.host ?? parsedAddr.host;
  const listenPort = opts.port ?? parsedAddr.port;
  const dbPath = opts.dbPath ?? "./token-bank.db";
  const blobDir = path.resolve(opts.blobDir ?? "./blobs");
  const version = opts.version ?? "0.1.0";
  const getNow = opts.now ?? (() => Date.now());
  const reapIntervalMs = opts.reapIntervalMs ?? 5000;

  const db = openCoordinatorDb(dbPath);
  const nonceCache = new NonceReplayCache();
  const gateEvents = new EventEmitter();
  gateEvents.setMaxListeners(0);

  const schedulerConfig: SchedulerConfig = {
    ...DEFAULT_SCHEDULER_CONFIG,
    ...(opts.leaseWindowMs !== undefined ? { leaseWindowMs: opts.leaseWindowMs } : {}),
    ...(opts.uploadedClaimTimeoutMs !== undefined
      ? { uploadedClaimTimeoutMs: opts.uploadedClaimTimeoutMs }
      : {}),
    ...(opts.reviewTimeoutMs !== undefined ? { reviewTimeoutMs: opts.reviewTimeoutMs } : {}),
    ...(opts.heartbeatMissTimeoutMs !== undefined
      ? { heartbeatMissTimeoutMs: opts.heartbeatMissTimeoutMs }
      : {}),
    requestBlobTtlMs: (opts.blobTtlSec ?? PROTOCOL_LIMITS.requestBlobTtlSec) * 1000,
    resultBlobTtlMs: (opts.resultTtlSec ?? PROTOCOL_LIMITS.resultBlobTtlSec) * 1000,
  };

  let schedulerContext!: SchedulerContext;

  const wsHub = new WsHub({
    db,
    getSchedulerContext: () => schedulerContext,
    onGateAvailable: () => {
      gateEvents.emit("available");
    },
    now: getNow,
  });

  schedulerContext = {
    db,
    blobDir,
    notifier: wsHub,
    config: schedulerConfig,
    now: getNow,
  };

  const authContext: HttpAuthContext = {
    db,
    nonceCache,
    publicOrigin: opts.publicOrigin ?? null,
    now: getNow,
  };

  const waitForGateAvailable = (timeoutMs: number, signal?: AbortSignal): Promise<boolean> => {
    if (signal?.aborted) {
      return Promise.resolve(false);
    }
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const done = (value: boolean): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        gateEvents.off("available", onAvailable);
        signal?.removeEventListener("abort", onAbort);
        resolve(value);
      };
      const onAvailable = (): void => done(true);
      const onAbort = (): void => done(false);
      const timer = setTimeout(() => done(false), timeoutMs);
      timer.unref();
      gateEvents.once("available", onAvailable);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  };

  const httpHandler = createHttpHandler({
    db,
    auth: authContext,
    scheduler: schedulerContext,
    version,
    waitForGateAvailable,
    now: getNow,
  });

  const httpServer = http.createServer((req, res) => {
    void httpHandler(req, res);
  });

  httpServer.on("upgrade", (req, socket, head) => {
    try {
      const url = new URL(req.url ?? "/", "http://localhost");
      if (url.pathname !== "/ws") {
        socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
        socket.destroy();
        return;
      }
      wsHub.handleUpgrade(req, socket, head);
    } catch {
      socket.destroy();
    }
  });

  let reapTimer: NodeJS.Timeout | null = null;
  let reapInFlight = false;
  let closed = false;

  const reapNow = async (overrideNow?: number): Promise<ReapSummary> => {
    nonceCache.prune(overrideNow ?? getNow());
    return reapExpired(schedulerContext, overrideNow);
  };

  const close = async (): Promise<void> => {
    if (closed) {
      return;
    }
    closed = true;
    if (reapTimer) {
      clearInterval(reapTimer);
      reapTimer = null;
    }
    await wsHub.closeAll();
    if (httpServer.listening) {
      await new Promise<void>((resolve, reject) => {
        httpServer.close((err) => {
          if (err) reject(err);
          else resolve();
        });
      });
    }
    if (db.isOpen) {
      db.close();
    }
  };

  const start = async (): Promise<StartedCoordinatorServer> => {
    await ensureBlobDir(blobDir);
    if (!httpServer.listening) {
      await new Promise<void>((resolve, reject) => {
        const onError = (err: Error): void => {
          httpServer.off("listening", onListening);
          reject(err);
        };
        const onListening = (): void => {
          httpServer.off("error", onError);
          resolve();
        };
        httpServer.once("error", onError);
        httpServer.once("listening", onListening);
        httpServer.listen(listenPort, listenHost);
      });
    }

    if (reapIntervalMs > 0 && !reapTimer) {
      reapTimer = setInterval(() => {
        if (reapInFlight || closed) return;
        reapInFlight = true;
        void reapNow()
          .catch(() => {
            // Keep background reaper alive across transient errors
          })
          .finally(() => {
            reapInFlight = false;
          });
      }, reapIntervalMs);
      reapTimer.unref();
    }

    const address = httpServer.address() as AddressInfo;
    const formattedHost = address.address.includes(":")
      ? `[${address.address}]`
      : address.address;
    const url = `http://${formattedHost}:${address.port}`;

    return {
      url,
      host: address.address,
      port: address.port,
      close,
    };
  };

  return {
    db,
    blobDir,
    wsHub,
    schedulerContext,
    nonceCache,
    httpServer,
    start,
    close,
    reapNow,
  };
}
