import { randomBytes } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import type { DatabaseSync } from "node:sqlite";
import {
  WsClientFrameSchema,
  type WsHeartbeatFrame,
  type WsServerFrame,
} from "@token-bank/protocol";
import { WebSocket, WebSocketServer } from "ws";
import { authenticateWsChallenge } from "./auth.js";
import { getMemberByPeerId, getTurn, runImmediateTx } from "./db.js";
import { HttpError } from "./errors.js";
import {
  markTurnPendingReview,
  type SchedulerContext,
  type SchedulerNotifier,
} from "./scheduler.js";

const WS_AUTH_TIMEOUT_MS = 10_000;

export interface WsHubOptions {
  db: DatabaseSync;
  getSchedulerContext: () => SchedulerContext;
  onGateAvailable?: () => void;
  now?: () => number;
}

export class WsHub implements SchedulerNotifier {
  private readonly wss = new WebSocketServer({
    noServer: true,
    maxPayload: 2 * 1024 * 1024,
  });
  private readonly connectionsByPeer = new Map<string, Set<WebSocket>>();
  private readonly peerBySocket = new Map<WebSocket, string>();
  private readonly lastDisconnectedAt = new Map<string, number>();
  private readonly db: DatabaseSync;
  private readonly getSchedulerContext: () => SchedulerContext;
  private readonly onGateAvailableCb?: () => void;
  private readonly now: () => number;

  constructor(opts: WsHubOptions) {
    this.db = opts.db;
    this.getSchedulerContext = opts.getSchedulerContext;
    this.onGateAvailableCb = opts.onGateAvailable;
    this.now = opts.now ?? (() => Date.now());
  }

  onGateAvailable(): void {
    this.onGateAvailableCb?.();
  }

  isPeerConnected(peerId: string): boolean {
    const sockets = this.connectionsByPeer.get(peerId);
    if (!sockets || sockets.size === 0) {
      return false;
    }
    for (const ws of sockets) {
      if (ws.readyState === WebSocket.OPEN) {
        return true;
      }
    }
    return false;
  }

  hasPeerDisconnectedSince(peerId: string, sinceMs: number): boolean {
    if (this.isPeerConnected(peerId)) {
      return false;
    }
    const disconnectedAt = this.lastDisconnectedAt.get(peerId);
    return disconnectedAt !== undefined && disconnectedAt >= sinceMs;
  }

  sendToPeer(peerId: string, frame: WsServerFrame): number {
    const sockets = this.connectionsByPeer.get(peerId);
    if (!sockets || sockets.size === 0) {
      return 0;
    }
    const payload = JSON.stringify(frame);
    let sent = 0;
    for (const ws of sockets) {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(payload);
        sent += 1;
      }
    }
    return sent;
  }

  closePeer(peerId: string, code: number = 4003, reason: string = "Peer revoked"): void {
    const sockets = this.connectionsByPeer.get(peerId);
    if (!sockets) {
      return;
    }
    for (const ws of Array.from(sockets)) {
      try {
        ws.close(code, reason);
      } catch {
        ws.terminate();
      }
    }
  }

  handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    this.wss.handleUpgrade(req, socket, head, (ws) => {
      this.onConnection(ws);
    });
  }

  private onConnection(ws: WebSocket): void {
    const expectedNonce = randomBytes(32).toString("hex");
    let authenticatedPeerId: string | null = null;

    const sendFrame = (frame: WsServerFrame): void => {
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify(frame));
      }
    };

    const authTimer = setTimeout(() => {
      if (!authenticatedPeerId && ws.readyState === WebSocket.OPEN) {
        sendFrame({
          type: "AUTH_ERROR",
          code: "AUTH_TIMEOUT",
          message: "WebSocket authentication timed out",
        });
        ws.close(4001, "Auth timeout");
      }
    }, WS_AUTH_TIMEOUT_MS);
    authTimer.unref();

    sendFrame({
      type: "CHALLENGE",
      nonce: expectedNonce,
      server_time: this.now(),
    });

    ws.on("message", (rawData) => {
      let json: unknown;
      try {
        const text = typeof rawData === "string" ? rawData : rawData.toString("utf8");
        json = JSON.parse(text);
      } catch {
        if (!authenticatedPeerId) {
          sendFrame({
            type: "AUTH_ERROR",
            code: "INVALID_JSON",
            message: "Invalid JSON WebSocket frame",
          });
          ws.close(4002, "Invalid JSON");
        }
        return;
      }

      const parsed = WsClientFrameSchema.safeParse(json);
      if (!parsed.success) {
        if (!authenticatedPeerId) {
          sendFrame({
            type: "AUTH_ERROR",
            code: "INVALID_FRAME",
            message: parsed.error.issues[0]?.message ?? "Invalid frame",
          });
          ws.close(4002, "Invalid frame");
        }
        return;
      }

      const frame = parsed.data;

      if (!authenticatedPeerId) {
        if (frame.type !== "AUTH") {
          sendFrame({
            type: "AUTH_ERROR",
            code: "AUTH_REQUIRED",
            message: "First frame must be AUTH",
          });
          ws.close(4001, "Auth required");
          return;
        }

        try {
          const member = authenticateWsChallenge(this.db, {
            peer_id: frame.peer_id,
            nonce: frame.nonce,
            expectedNonce,
            signature: frame.signature,
          });
          clearTimeout(authTimer);
          authenticatedPeerId = member.peer_id;
          this.peerBySocket.set(ws, member.peer_id);
          this.lastDisconnectedAt.delete(member.peer_id);
          let set = this.connectionsByPeer.get(member.peer_id);
          if (!set) {
            set = new Set();
            this.connectionsByPeer.set(member.peer_id, set);
          }
          set.add(ws);
          sendFrame({
            type: "AUTH_OK",
            peer_id: member.peer_id,
            handle: member.handle,
          });
        } catch (err) {
          clearTimeout(authTimer);
          const code = err instanceof HttpError ? err.code : "AUTH_FAILED";
          const message = err instanceof Error ? err.message : "Authentication failed";
          sendFrame({ type: "AUTH_ERROR", code, message });
          ws.close(4003, code);
        }
        return;
      }

      if (frame.type === "HEARTBEAT") {
        const member = getMemberByPeerId(this.db, authenticatedPeerId);
        if (!member || member.status !== "active") {
          sendFrame({
            type: "AUTH_ERROR",
            code: "MEMBER_REVOKED",
            message: "Member access has been revoked",
          });
          ws.close(4003, "MEMBER_REVOKED");
          return;
        }
        this.handleHeartbeat(authenticatedPeerId, frame, sendFrame);
        return;
      }

      if (frame.type === "TURN_PENDING_REVIEW") {
        try {
          markTurnPendingReview(
            this.getSchedulerContext(),
            authenticatedPeerId,
            frame.task_id,
            frame.turn_index,
            {
              lease_epoch: frame.lease_epoch,
              review_expires_at: frame.review_expires_at,
            },
          );
        } catch {
          // Ignore invalid/stale client notification frames; REST endpoint gives full HTTP errors
        }
      }
    });

    const cleanup = (): void => {
      clearTimeout(authTimer);
      const peerId = this.peerBySocket.get(ws);
      if (peerId) {
        this.peerBySocket.delete(ws);
        const set = this.connectionsByPeer.get(peerId);
        if (set) {
          set.delete(ws);
          if (set.size === 0) {
            this.connectionsByPeer.delete(peerId);
            this.lastDisconnectedAt.set(peerId, this.now());
          }
        }
      }
    };

    ws.on("close", cleanup);
    ws.on("error", cleanup);
  }

  private handleHeartbeat(
    peerId: string,
    frame: WsHeartbeatFrame,
    sendFrame: (f: WsServerFrame) => void,
  ): void {
    const now = this.now();
    runImmediateTx(this.db, () => {
      this.db
        .prepare("UPDATE gates SET last_heartbeat = ? WHERE peer_id = ? AND status IN ('OPEN', 'DRAINING')")
        .run(now, peerId);

      if (frame.task_id !== undefined && frame.turn_index !== undefined && frame.lease_epoch !== undefined) {
        const turn = getTurn(this.db, frame.task_id, frame.turn_index);
        if (turn && turn.lender_id === peerId && turn.lease_epoch === frame.lease_epoch) {
          if (frame.turn_status === "RUNNING" && turn.status === "APPROVED") {
            this.db
              .prepare(
                "UPDATE turns SET status = 'RUNNING', last_heartbeat = ? WHERE task_id = ? AND turn_index = ?",
              )
              .run(now, frame.task_id, frame.turn_index);
          } else if (
            turn.status === "PENDING_REVIEW" ||
            turn.status === "APPROVED" ||
            turn.status === "RUNNING"
          ) {
            this.db
              .prepare(
                "UPDATE turns SET last_heartbeat = ? WHERE task_id = ? AND turn_index = ?",
              )
              .run(now, frame.task_id, frame.turn_index);
          }
        }
      }
    });

    sendFrame({
      type: "HEARTBEAT",
      ts: now,
      ...(frame.task_id ? { task_id: frame.task_id } : {}),
      ...(frame.turn_index ? { turn_index: frame.turn_index } : {}),
      ...(frame.lease_epoch ? { lease_epoch: frame.lease_epoch } : {}),
    });
  }

  async closeAll(): Promise<void> {
    for (const ws of this.peerBySocket.keys()) {
      try {
        ws.close(1001, "Server shutting down");
      } catch {
        ws.terminate();
      }
    }
    this.connectionsByPeer.clear();
    this.peerBySocket.clear();
    await new Promise<void>((resolve) => {
      this.wss.close(() => resolve());
    });
  }
}
