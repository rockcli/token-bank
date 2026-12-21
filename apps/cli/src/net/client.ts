import { randomBytes } from "node:crypto";
import { EventEmitter } from "node:events";
import WebSocket from "ws";
import {
  decryptAndVerifyBlobPayload,
  signHttpRequest,
  signWsChallenge,
  type BlobDirection,
  type DecryptedBlobResult,
  type IdentityKeys,
} from "@token-bank/crypto";
import {
  BlobAckResponseSchema,
  BlobUploadResponseSchema,
  CloseTaskResponseSchema,
  DecisionResponseSchema,
  ErrorResponseSchema,
  FollowupResponseSchema,
  GateCloseResponseSchema,
  GateOpenResponseSchema,
  HealthResponseSchema,
  JoinResponseSchema,
  LedgerResponseSchema,
  LeaseResponseSchema,
  PoolResponseSchema,
  PeersResponseSchema,
  TB_AUTH_HEADERS,
  TB_LEASE_EPOCH_HEADER,
  TaskCancelResponseSchema,
  TaskDetailResponseSchema,
  TaskListResponseSchema,
  TurnResultUploadMetaSchema,
  TurnResultUploadResponseSchema,
  WsAuthErrorFrameSchema,
  WsAuthOkFrameSchema,
  WsChallengeFrameSchema,
  WsClientFrameSchema,
  WsServerFrameSchema,
  type BlobAckResponse,
  type BlobUploadResponse,
  type CloseTaskResponse,
  type DecisionRequest,
  type DecisionResponse,
  type FollowupRequest,
  type FollowupResponse,
  type GateCloseMode,
  type GateCloseRequest,
  type GateCloseResponse,
  type GateOpenRequest,
  type GateOpenResponse,
  type HealthResponse,
  type JoinRequest,
  type JoinResponse,
  type LeaseRequest,
  type LeaseResponse,
  type LedgerResponse,
  type PeerInfo,
  type PeersResponse,
  type PoolResponse,
  type TaskCancelResponse,
  type TaskDetailResponse,
  type TaskListResponse,
  type TaskMode,
  type TurnResultUploadMeta,
  type TurnResultUploadResponse,
  type WsAuthOkFrame,
  type WsClientFrame,
  type WsServerFrame,
} from "@token-bank/protocol";
import { z } from "zod";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const DEFAULT_HTTP_TIMEOUT_MS = 30_000;
const WS_CONNECT_TIMEOUT_MS = 15_000;

export class CoordinatorHttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "CoordinatorHttpError";
    this.status = status;
    this.code = code;
  }
}

export interface CoordinatorUrlInfo {
  baseUrl: string;
  origin: string;
  basePath: string;
  wsUrl: string;
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return LOOPBACK_HOSTS.has(normalized);
}

export function validateCoordinatorUrl(
  rawUrl: string,
  allowInsecureHttp = false,
): CoordinatorUrlInfo {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch (err) {
    throw new Error(
      `Invalid coordinator URL "${rawUrl}": ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(
      `Unsupported coordinator URL protocol "${parsed.protocol}"; expected https:// or http://`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new Error("Coordinator URL must not embed credentials");
  }

  if (
    parsed.protocol === "http:" &&
    !isLoopbackHostname(parsed.hostname) &&
    allowInsecureHttp !== true
  ) {
    throw new Error(
      `Refusing plain http:// coordinator URL "${rawUrl}" for non-loopback host "${parsed.hostname}". Use https:// or pass --allow-insecure-http explicitly.`,
    );
  }

  const basePath = parsed.pathname.replace(/\/+$/, "");
  const normalizedBaseUrl = `${parsed.origin}${basePath}`;
  const wsProtocol = parsed.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${wsProtocol}//${parsed.host}${basePath}/ws`;

  return {
    baseUrl: normalizedBaseUrl,
    origin: parsed.origin,
    basePath,
    wsUrl,
  };
}

export interface CoordinatorClientOptions {
  baseUrl: string;
  identity?: IdentityKeys;
  allowInsecureHttp?: boolean;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
}

export const PendingReviewAckSchema = z.object({
  task_id: z.string(),
  turn_index: z.number().int().positive(),
  lease_epoch: z.number().int().positive(),
  review_expires_at: z.number().int().nonnegative(),
});
export type PendingReviewAck = z.infer<typeof PendingReviewAckSchema>;

export type TurnResultUploadBody = TurnResultUploadMeta & {
  frameBytes?: Uint8Array;
  encrypted_blob_b64?: string;
};

export interface FetchVerifyAndAckBlobParams<T = void> {
  blobId: string;
  expectedTaskId: string;
  expectedTurnIndex: number;
  expectedLeaseEpoch: number;
  expectedDirection: BlobDirection;
  expectedMode?: TaskMode;
  expectedSender: Pick<PeerInfo, "peer_id" | "sign_pub">;
  persistFn: (decrypted: DecryptedBlobResult) => Promise<T> | T;
}

export interface FetchVerifyAndAckResult<T> {
  decrypted: DecryptedBlobResult;
  persisted: T;
  acked: BlobAckResponse;
}

export class CoordinatorClient {
  readonly urlInfo: CoordinatorUrlInfo;
  private readonly identity?: IdentityKeys;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(options: CoordinatorClientOptions) {
    this.urlInfo = validateCoordinatorUrl(options.baseUrl, options.allowInsecureHttp);
    this.identity = options.identity;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
  }

  private requireIdentity(): IdentityKeys {
    if (!this.identity) {
      throw new Error("CoordinatorClient identity is required for authenticated requests");
    }
    return this.identity;
  }

  private buildTargetUrl(routePath: string): { url: string; pathWithQuery: string } {
    const normalizedRoute = routePath.startsWith("/") ? routePath : `/${routePath}`;
    const fullPath = `${this.urlInfo.basePath}${normalizedRoute}`;
    const target = new URL(`${this.urlInfo.origin}${fullPath}`);
    return {
      url: target.toString(),
      pathWithQuery: `${target.pathname}${target.search}`,
    };
  }

  private buildSignedHeaders(
    method: string,
    pathWithQuery: string,
    bodyBytes: Uint8Array,
    identity: IdentityKeys,
  ): Record<string, string> {
    const timestampMs = Date.now();
    const nonce = randomBytes(16).toString("hex");
    const signature = signHttpRequest({
      method: method.toUpperCase(),
      pathWithQuery,
      origin: this.urlInfo.origin,
      timestampMs,
      nonce,
      body: bodyBytes,
      signPriv: identity.signPriv,
    });

    return {
      [TB_AUTH_HEADERS.peer]: identity.peerId,
      [TB_AUTH_HEADERS.timestamp]: String(timestampMs),
      [TB_AUTH_HEADERS.nonce]: nonce,
      [TB_AUTH_HEADERS.signature]: signature,
    };
  }

  private async executeAndConsume<T>(params: {
    method: string;
    routePath: string;
    body?: Uint8Array;
    headers?: Record<string, string>;
    authenticate?: boolean;
    timeoutMs?: number;
    consume: (response: Response) => Promise<T>;
  }): Promise<T> {
    const { url, pathWithQuery } = this.buildTargetUrl(params.routePath);
    const bodyBytes = params.body ?? Buffer.alloc(0);
    const headers: Record<string, string> = { ...(params.headers ?? {}) };

    if (params.authenticate !== false) {
      const identity = this.requireIdentity();
      Object.assign(
        headers,
        this.buildSignedHeaders(params.method, pathWithQuery, bodyBytes, identity),
      );
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), params.timeoutMs ?? this.timeoutMs);
    timeout.unref?.();

    try {
      const init: RequestInit = {
        method: params.method.toUpperCase(),
        headers,
        signal: controller.signal,
      };
      if (params.method !== "GET" && params.method !== "HEAD" && bodyBytes.byteLength > 0) {
        init.body = Buffer.from(bodyBytes);
      }
      const response = await this.fetchImpl(url, init);

      if (!response.ok) {
        const rawText = await response.text().catch(() => "");
        let parsedErr: unknown;
        try {
          parsedErr = rawText ? JSON.parse(rawText) : undefined;
        } catch {
          parsedErr = undefined;
        }
        const errResult = ErrorResponseSchema.safeParse(parsedErr);
        if (errResult.success) {
          throw new CoordinatorHttpError(
            response.status,
            errResult.data.error.code,
            errResult.data.error.message,
          );
        }
        throw new CoordinatorHttpError(
          response.status,
          `HTTP_${response.status}`,
          rawText.trim() || response.statusText || `HTTP request failed with status ${response.status}`,
        );
      }

      return await params.consume(response);
    } finally {
      clearTimeout(timeout);
    }
  }

  private async requestJson<T>(params: {
    method: string;
    routePath: string;
    schema: z.ZodType<T>;
    jsonBody?: unknown;
    authenticate?: boolean;
    timeoutMs?: number;
  }): Promise<T> {
    const hasBody = params.jsonBody !== undefined;
    const bodyBytes = hasBody
      ? Buffer.from(JSON.stringify(params.jsonBody), "utf8")
      : Buffer.alloc(0);
    const headers: Record<string, string> = hasBody
      ? { "content-type": "application/json" }
      : {};

    return this.executeAndConsume({
      method: params.method,
      routePath: params.routePath,
      body: bodyBytes,
      headers,
      authenticate: params.authenticate,
      timeoutMs: params.timeoutMs,
      consume: async (response) => {
        const data: unknown = await response.json();
        return params.schema.parse(data);
      },
    });
  }

  async health(): Promise<HealthResponse> {
    return this.requestJson({
      method: "GET",
      routePath: "/v1/health",
      schema: HealthResponseSchema,
      authenticate: false,
    });
  }

  async join(req: JoinRequest): Promise<JoinResponse> {
    return this.requestJson({
      method: "POST",
      routePath: "/v1/join",
      schema: JoinResponseSchema,
      jsonBody: req,
      authenticate: Boolean(this.identity),
    });
  }

  async getPeers(): Promise<PeersResponse> {
    return this.requestJson({
      method: "GET",
      routePath: "/v1/peers",
      schema: PeersResponseSchema,
    });
  }

  async openGate(req: GateOpenRequest): Promise<GateOpenResponse> {
    return this.requestJson({
      method: "POST",
      routePath: "/v1/gates/open",
      schema: GateOpenResponseSchema,
      jsonBody: req,
    });
  }

  async closeGate(
    req: GateCloseRequest | GateCloseMode,
    timeoutMs?: number,
  ): Promise<GateCloseResponse> {
    const payload: GateCloseRequest = typeof req === "string" ? { mode: req } : req;
    return this.requestJson({
      method: "POST",
      routePath: "/v1/gates/close",
      schema: GateCloseResponseSchema,
      jsonBody: payload,
      timeoutMs,
    });
  }

  async getPool(): Promise<PoolResponse> {
    return this.requestJson({
      method: "GET",
      routePath: "/v1/pool",
      schema: PoolResponseSchema,
    });
  }

  async leaseTask(req: LeaseRequest): Promise<LeaseResponse> {
    const timeoutMs = req.wait_ms !== undefined ? Math.max(this.timeoutMs, req.wait_ms + 15_000) : this.timeoutMs;
    return this.requestJson({
      method: "POST",
      routePath: "/v1/tasks/lease",
      schema: LeaseResponseSchema,
      jsonBody: req,
      timeoutMs,
    });
  }

  async listTasks(): Promise<TaskListResponse> {
    return this.requestJson({
      method: "GET",
      routePath: "/v1/tasks",
      schema: TaskListResponseSchema,
    });
  }

  async getTask(taskId: string): Promise<TaskDetailResponse> {
    return this.requestJson({
      method: "GET",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}`,
      schema: TaskDetailResponseSchema,
    });
  }

  async cancelTask(taskId: string): Promise<TaskCancelResponse> {
    return this.requestJson({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/cancel`,
      schema: TaskCancelResponseSchema,
    });
  }

  async uploadRequestBlob(
    taskId: string,
    turnIndex: number,
    leaseEpoch: number,
    frameBytes: Uint8Array,
  ): Promise<BlobUploadResponse> {
    return this.executeAndConsume({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/turns/${turnIndex}/request`,
      body: frameBytes,
      headers: {
        "content-type": "application/octet-stream",
        [TB_LEASE_EPOCH_HEADER]: String(leaseEpoch),
      },
      timeoutMs: Math.max(this.timeoutMs, 60_000),
      consume: async (response) => {
        const data: unknown = await response.json();
        return BlobUploadResponseSchema.parse(data);
      },
    });
  }

  async downloadBlob(blobId: string): Promise<Buffer> {
    return this.executeAndConsume({
      method: "GET",
      routePath: `/v1/blobs/${encodeURIComponent(blobId)}`,
      timeoutMs: Math.max(this.timeoutMs, 60_000),
      consume: async (response) => {
        const arrayBuf = await response.arrayBuffer();
        return Buffer.from(arrayBuf);
      },
    });
  }

  async ackBlob(blobId: string): Promise<BlobAckResponse> {
    return this.requestJson({
      method: "POST",
      routePath: `/v1/blobs/${encodeURIComponent(blobId)}/ack`,
      schema: BlobAckResponseSchema,
    });
  }

  async markPendingReview(
    taskId: string,
    turnIndex: number,
    leaseEpoch: number,
    reviewExpiresAt?: number,
  ): Promise<PendingReviewAck> {
    return this.requestJson({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/turns/${turnIndex}/pending-review`,
      schema: PendingReviewAckSchema,
      jsonBody: {
        lease_epoch: leaseEpoch,
        ...(reviewExpiresAt !== undefined ? { review_expires_at: reviewExpiresAt } : {}),
      },
    });
  }

  async submitDecision(
    taskId: string,
    turnIndex: number,
    req: DecisionRequest,
  ): Promise<DecisionResponse> {
    return this.requestJson({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/turns/${turnIndex}/decision`,
      schema: DecisionResponseSchema,
      jsonBody: req,
    });
  }

  async uploadTurnResult(
    taskId: string,
    turnIndex: number,
    body: TurnResultUploadBody,
  ): Promise<TurnResultUploadResponse> {
    const meta = TurnResultUploadMetaSchema.parse({
      lease_epoch: body.lease_epoch,
      status: body.status,
      ...(body.usage !== undefined ? { usage: body.usage } : {}),
      duration_ms: body.duration_ms,
      ...(body.error_code !== undefined ? { error_code: body.error_code } : {}),
    });

    const encryptedBlobB64 =
      body.encrypted_blob_b64 ??
      (body.frameBytes !== undefined ? Buffer.from(body.frameBytes).toString("base64") : undefined);

    const payload =
      encryptedBlobB64 !== undefined
        ? { ...meta, encrypted_blob_b64: encryptedBlobB64 }
        : meta;

    return this.requestJson({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/turns/${turnIndex}/result`,
      schema: TurnResultUploadResponseSchema,
      jsonBody: payload,
      timeoutMs: Math.max(this.timeoutMs, 60_000),
    });
  }

  async requestFollowup(taskId: string, req: FollowupRequest): Promise<FollowupResponse> {
    return this.requestJson({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/followup`,
      schema: FollowupResponseSchema,
      jsonBody: req,
    });
  }

  async closeTask(taskId: string): Promise<CloseTaskResponse> {
    return this.requestJson({
      method: "POST",
      routePath: `/v1/tasks/${encodeURIComponent(taskId)}/close`,
      schema: CloseTaskResponseSchema,
    });
  }

  async getLedger(sinceMs?: number): Promise<LedgerResponse> {
    const query = sinceMs !== undefined ? `?since=${encodeURIComponent(String(sinceMs))}` : "";
    return this.requestJson({
      method: "GET",
      routePath: `/v1/ledger${query}`,
      schema: LedgerResponseSchema,
    });
  }

  /**
   * Crash-safe durable fetch-before-ACK:
   * downloads blob -> verifies Ed25519 signature & decrypts -> executes caller's atomic persistFn
   * -> ONLY THEN calls ackBlob(blobId) to logically delete the blob on the coordinator.
   */
  async fetchVerifyAndAckBlob<T = void>(
    params: FetchVerifyAndAckBlobParams<T>,
  ): Promise<FetchVerifyAndAckResult<T>> {
    const identity = this.requireIdentity();
    const frame = await this.downloadBlob(params.blobId);

    const decrypted = decryptAndVerifyBlobPayload({
      frame,
      expectedTaskId: params.expectedTaskId,
      expectedTurnIndex: params.expectedTurnIndex,
      expectedLeaseEpoch: params.expectedLeaseEpoch,
      expectedDirection: params.expectedDirection,
      expectedMode: params.expectedMode,
      expectedSender: {
        peerId: params.expectedSender.peer_id,
        signPub: params.expectedSender.sign_pub,
      },
      recipient: identity,
    });

    const persisted = await params.persistFn(decrypted);
    const acked = await this.ackBlob(params.blobId);
    return { decrypted, persisted, acked };
  }
}

export interface CoordinatorWsClientOptions {
  baseUrl: string;
  identity: IdentityKeys;
  allowInsecureHttp?: boolean;
  connectTimeoutMs?: number;
}

export interface WsHeartbeatOptions {
  taskId?: string;
  turnIndex?: number;
  leaseEpoch?: number;
  turnStatus?: "PENDING_REVIEW" | "APPROVED" | "RUNNING";
}

export class CoordinatorWsClient extends EventEmitter {
  readonly urlInfo: CoordinatorUrlInfo;
  private readonly identity: IdentityKeys;
  private readonly connectTimeoutMs: number;
  private ws: WebSocket | null = null;
  private authenticated = false;
  private closedManually = false;

  constructor(options: CoordinatorWsClientOptions) {
    super();
    this.urlInfo = validateCoordinatorUrl(options.baseUrl, options.allowInsecureHttp);
    this.identity = options.identity;
    this.connectTimeoutMs = options.connectTimeoutMs ?? WS_CONNECT_TIMEOUT_MS;
  }

  get isConnected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN && this.authenticated;
  }

  connect(): Promise<WsAuthOkFrame> {
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.authenticated) {
      return Promise.resolve({
        type: "AUTH_OK",
        peer_id: this.identity.peerId,
        handle: this.identity.handle ?? this.identity.peerId,
      });
    }

    this.closedManually = false;
    this.authenticated = false;

    return new Promise<WsAuthOkFrame>((resolve, reject) => {
      const ws = new WebSocket(this.urlInfo.wsUrl);
      this.ws = ws;
      let settled = false;

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          ws.terminate();
          reject(new Error(`WebSocket authentication timed out after ${this.connectTimeoutMs}ms`));
        }
      }, this.connectTimeoutMs);
      timer.unref?.();

      const failConnect = (err: Error) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          reject(err);
        }
      };

      ws.on("error", (err) => {
        const errorObj = err instanceof Error ? err : new Error(String(err));
        if (!settled) {
          failConnect(errorObj);
          return;
        }
        if (this.listenerCount("error") > 0) {
          this.emit("error", errorObj);
        }
      });

      ws.on("close", (code, reasonBuf) => {
        const reason = reasonBuf.toString("utf8");
        this.authenticated = false;
        if (this.ws === ws) {
          this.ws = null;
        }
        if (!settled) {
          failConnect(new Error(`WebSocket closed before authentication (${code}: ${reason})`));
        }
        this.emit("close", { code, reason, manual: this.closedManually });
      });

      ws.on("message", (rawData) => {
        const rawText =
          typeof rawData === "string"
            ? rawData
            : Buffer.isBuffer(rawData)
              ? rawData.toString("utf8")
              : Buffer.concat(Array.isArray(rawData) ? rawData : [Buffer.from(rawData)]).toString(
                  "utf8",
                );

        let json: unknown;
        try {
          json = JSON.parse(rawText);
        } catch (err) {
          const parseErr = new Error(
            `Invalid WebSocket JSON frame: ${err instanceof Error ? err.message : String(err)}`,
          );
          if (!settled) {
            failConnect(parseErr);
          } else if (this.listenerCount("error") > 0) {
            this.emit("error", parseErr);
          }
          return;
        }

        const parsedFrame = WsServerFrameSchema.safeParse(json);
        if (!parsedFrame.success) {
          const schemaErr = new Error(`Invalid WebSocket server frame: ${parsedFrame.error.message}`);
          if (!settled) {
            failConnect(schemaErr);
          } else if (this.listenerCount("error") > 0) {
            this.emit("error", schemaErr);
          }
          return;
        }

        const frame: WsServerFrame = parsedFrame.data;

        if (!this.authenticated) {
          const challenge = WsChallengeFrameSchema.safeParse(frame);
          if (challenge.success) {
            try {
              const signature = signWsChallenge({
                peerId: this.identity.peerId,
                challengeHex: challenge.data.nonce,
                signPriv: this.identity.signPriv,
              });
              this.sendFrame({
                type: "AUTH",
                peer_id: this.identity.peerId,
                nonce: challenge.data.nonce,
                signature,
              });
            } catch (err) {
              failConnect(err instanceof Error ? err : new Error(String(err)));
              ws.close();
            }
            return;
          }

          const authOk = WsAuthOkFrameSchema.safeParse(frame);
          if (authOk.success) {
            this.authenticated = true;
            if (!settled) {
              settled = true;
              clearTimeout(timer);
              resolve(authOk.data);
            }
            this.emit("frame", frame);
            this.emit(frame.type, frame);
            return;
          }

          const authErr = WsAuthErrorFrameSchema.safeParse(frame);
          if (authErr.success) {
            const err = new Error(`WebSocket AUTH_ERROR (${authErr.data.code}): ${authErr.data.message}`);
            failConnect(err);
            ws.close();
            return;
          }
        }

        this.emit("frame", frame);
        this.emit(frame.type, frame);
      });
    });
  }

  sendFrame(frame: WsClientFrame): boolean {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return false;
    }
    const validated = WsClientFrameSchema.parse(frame);
    this.ws.send(JSON.stringify(validated));
    return true;
  }

  sendHeartbeat(opts: WsHeartbeatOptions = {}): boolean {
    if (!this.isConnected) {
      return false;
    }
    return this.sendFrame({
      type: "HEARTBEAT",
      ts: Date.now(),
      ...(opts.taskId !== undefined ? { task_id: opts.taskId } : {}),
      ...(opts.turnIndex !== undefined ? { turn_index: opts.turnIndex } : {}),
      ...(opts.leaseEpoch !== undefined ? { lease_epoch: opts.leaseEpoch } : {}),
      ...(opts.turnStatus !== undefined ? { turn_status: opts.turnStatus } : {}),
    });
  }

  sendPendingReview(params: {
    taskId: string;
    turnIndex: number;
    leaseEpoch: number;
    reviewExpiresAt: number;
  }): boolean {
    if (!this.isConnected) {
      return false;
    }
    return this.sendFrame({
      type: "TURN_PENDING_REVIEW",
      task_id: params.taskId,
      turn_index: params.turnIndex,
      lease_epoch: params.leaseEpoch,
      review_expires_at: params.reviewExpiresAt,
    });
  }

  close(): Promise<void> {
    this.closedManually = true;
    const ws = this.ws;
    if (!ws || ws.readyState === WebSocket.CLOSED) {
      this.ws = null;
      this.authenticated = false;
      return Promise.resolve();
    }

    return new Promise<void>((resolve) => {
      const done = () => {
        this.ws = null;
        this.authenticated = false;
        resolve();
      };
      const timer = setTimeout(() => {
        ws.terminate();
        done();
      }, 2_000);
      timer.unref?.();

      ws.once("close", () => {
        clearTimeout(timer);
        done();
      });

      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
        ws.close(1000, "client shutdown");
      } else {
        clearTimeout(timer);
        done();
      }
    });
  }
}
