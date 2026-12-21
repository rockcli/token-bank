import type { IncomingMessage, ServerResponse } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import {
  BlobIdSchema,
  LeaseRequestSchema,
  PROTOCOL_VERSION,
  TaskIdSchema,
  TaskStatusSchema,
  TB_LEASE_EPOCH_HEADER,
  type ErrorResponse,
  type HealthResponse,
  type JoinResponse,
  type PeersResponse,
} from "@token-bank/protocol";
import {
  authenticateHttpRequest,
  parseDurationMs,
  redeemInviteAndRegisterMember,
  type HttpAuthContext,
} from "./auth.js";
import {
  listMembers,
  listTasksForPeer,
  memberRowToPeerInfo,
  queryLedger,
} from "./db.js";
import { HttpError } from "./errors.js";
import {
  ackBlob,
  applyDecision,
  cancelTask,
  closeGate,
  closeTask,
  downloadBlob,
  followupLease,
  getTaskDetail,
  leaseGate,
  listPool,
  markTurnPendingReview,
  MAX_ENCRYPTED_BLOB_BYTES,
  openGate,
  recordTurnResult,
  uploadTurnRequest,
  type SchedulerContext,
} from "./scheduler.js";

const DEFAULT_JSON_BODY_LIMIT = 1024 * 1024;
const RESULT_JSON_BODY_LIMIT = Math.ceil(MAX_ENCRYPTED_BLOB_BYTES * 1.45) + 65_536;

export interface RouterDeps {
  db: DatabaseSync;
  auth: HttpAuthContext;
  scheduler: SchedulerContext;
  version: string;
  waitForGateAvailable: (timeoutMs: number, signal?: AbortSignal) => Promise<boolean>;
  now?: () => number;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": String(body.byteLength),
    "cache-control": "no-store",
  });
  res.end(body);
}

function sendError(res: ServerResponse, status: number, code: string, message: string): void {
  const payload: ErrorResponse = {
    error: { code, message },
  };
  sendJson(res, status, payload);
}

function sendBinary(res: ServerResponse, status: number, data: Buffer): void {
  res.writeHead(status, {
    "content-type": "application/octet-stream",
    "content-length": String(data.byteLength),
    "cache-control": "no-store",
  });
  res.end(data);
}

function readMaxBodyLimit(method: string, pathname: string): number {
  if (method === "POST" && /^\/v1\/tasks\/[^/]+\/turns\/\d+\/request$/.test(pathname)) {
    return MAX_ENCRYPTED_BLOB_BYTES;
  }
  if (method === "POST" && /^\/v1\/tasks\/[^/]+\/turns\/\d+\/result$/.test(pathname)) {
    return RESULT_JSON_BODY_LIMIT;
  }
  return DEFAULT_JSON_BODY_LIMIT;
}

function readRequestBody(req: IncomingMessage, maxBytes: number): Promise<Buffer> {
  const contentLengthHeader = req.headers["content-length"];
  if (typeof contentLengthHeader === "string" && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (declared > maxBytes) {
      req.resume();
      return Promise.reject(
        new HttpError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds limit (${maxBytes} bytes)`),
      );
    }
  }

  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;

    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      req.removeAllListeners("data");
      req.removeAllListeners("end");
      req.removeAllListeners("error");
      reject(err);
    };

    req.on("data", (chunk: Buffer | string) => {
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        req.pause();
        fail(
          new HttpError(413, "PAYLOAD_TOO_LARGE", `Request body exceeds limit (${maxBytes} bytes)`),
        );
        return;
      }
      chunks.push(buf);
    });

    req.on("end", () => {
      if (settled) return;
      settled = true;
      resolve(chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks, totalBytes));
    });

    req.on("error", (err) => {
      fail(err);
    });

    req.on("aborted", () => {
      fail(new HttpError(400, "REQUEST_ABORTED", "Client aborted request"));
    });
  });
}

function parseJsonBody(rawBody: Buffer): unknown {
  if (rawBody.byteLength === 0) {
    return {};
  }
  try {
    return JSON.parse(rawBody.toString("utf8"));
  } catch {
    throw new HttpError(400, "INVALID_JSON", "Request body must be valid JSON");
  }
}

function parseTaskId(raw: string): string {
  const decoded = decodeURIComponent(raw);
  const parsed = TaskIdSchema.safeParse(decoded);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_TASK_ID", "Invalid task_id parameter");
  }
  return parsed.data;
}

function parseTurnIndex(raw: string): number {
  if (!/^\d+$/.test(raw)) {
    throw new HttpError(400, "INVALID_TURN_INDEX", "Turn index must be a positive integer");
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new HttpError(400, "INVALID_TURN_INDEX", "Turn index must be a positive integer");
  }
  return n;
}

function parseBlobId(raw: string): string {
  const decoded = decodeURIComponent(raw);
  const parsed = BlobIdSchema.safeParse(decoded);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_BLOB_ID", "Invalid blob_id parameter");
  }
  return parsed.data;
}

function readSingleHeader(req: IncomingMessage, name: string): string | null {
  const val = req.headers[name];
  if (typeof val === "string") {
    return val.trim();
  }
  if (Array.isArray(val) && val.length === 1 && typeof val[0] === "string") {
    return val[0].trim();
  }
  return null;
}

export function createHttpHandler(
  deps: RouterDeps,
): (req: IncomingMessage, res: ServerResponse) => Promise<void> {
  const getNow = deps.now ?? (() => Date.now());

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      const method = (req.method ?? "GET").toUpperCase();
      const url = new URL(req.url ?? "/", "http://localhost");
      const pathname = url.pathname;

      const maxBodyBytes = readMaxBodyLimit(method, pathname);
      const rawBody = await readRequestBody(req, maxBodyBytes);

      if (method === "GET" && pathname === "/v1/health") {
        const body: HealthResponse = {
          ok: true,
          version: deps.version,
          protocol_version: PROTOCOL_VERSION,
          server_time: getNow(),
        };
        sendJson(res, 200, body);
        return;
      }

      if (method === "POST" && pathname === "/v1/join") {
        const json = parseJsonBody(rawBody);
        const member = redeemInviteAndRegisterMember(deps.db, json, getNow());
        const body: JoinResponse = {
          peer_id: member.peer_id,
          handle: member.handle,
          coordinator_version: deps.version,
        };
        sendJson(res, 200, body);
        return;
      }

      const authMember = authenticateHttpRequest(deps.auth, req, rawBody);

      if (method === "GET" && pathname === "/v1/peers") {
        const peers = listMembers(deps.db).map(memberRowToPeerInfo);
        const body: PeersResponse = { peers };
        sendJson(res, 200, body);
        return;
      }

      if (method === "POST" && pathname === "/v1/gates/open") {
        const json = parseJsonBody(rawBody);
        const result = openGate(deps.scheduler, authMember.peer_id, json);
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/v1/gates/close") {
        const json = parseJsonBody(rawBody);
        const result = closeGate(deps.scheduler, authMember.peer_id, json);
        sendJson(res, 200, result);
        return;
      }

      if (method === "GET" && pathname === "/v1/pool") {
        const result = listPool(deps.db, getNow());
        sendJson(res, 200, result);
        return;
      }

      if (method === "POST" && pathname === "/v1/tasks/lease") {
        const json = parseJsonBody(rawBody);
        const parsedLease = LeaseRequestSchema.safeParse(json);
        if (!parsedLease.success) {
          throw new HttpError(
            400,
            "INVALID_REQUEST",
            parsedLease.error.issues[0]?.message ?? "Invalid lease request",
          );
        }
        const waitMs =
          parsedLease.data.wait_ms && parsedLease.data.wait_ms > 0
            ? Math.min(parsedLease.data.wait_ms, 300_000)
            : 0;

        if (waitMs === 0) {
          const result = leaseGate(deps.scheduler, authMember.peer_id, parsedLease.data);
          sendJson(res, 200, result);
          return;
        }

        const abortController = new AbortController();
        const onReqClose = (): void => abortController.abort();
        req.once("close", onReqClose);
        try {
          const deadline = Date.now() + waitMs;
          while (true) {
            try {
              const result = leaseGate(deps.scheduler, authMember.peer_id, parsedLease.data);
              sendJson(res, 200, result);
              return;
            } catch (err) {
              const retryable =
                err instanceof HttpError &&
                (err.code === "NO_AVAILABLE_GATE" ||
                  err.code === "LENDER_BUSY" ||
                  err.code === "GATE_UNAVAILABLE");
              const remaining = deadline - Date.now();
              if (!retryable || remaining <= 0 || abortController.signal.aborted) {
                throw err;
              }
              await deps.waitForGateAvailable(Math.min(remaining, 1000), abortController.signal);
            }
          }
        } finally {
          req.off("close", onReqClose);
        }
      }

      if (method === "GET" && pathname === "/v1/tasks") {
        const roleParam = url.searchParams.get("role");
        const role =
          roleParam === "borrower" || roleParam === "lender" || roleParam === "all"
            ? roleParam
            : "all";
        const statusParam = url.searchParams.get("status");
        let statusFilter: ReturnType<typeof TaskStatusSchema.parse> | undefined;
        if (statusParam) {
          const parsedStatus = TaskStatusSchema.safeParse(statusParam);
          if (!parsedStatus.success) {
            throw new HttpError(400, "INVALID_STATUS", `Invalid status filter "${statusParam}"`);
          }
          statusFilter = parsedStatus.data;
        }
        const limitParam = url.searchParams.get("limit");
        let limit: number | undefined;
        if (limitParam) {
          if (!/^\d+$/.test(limitParam)) {
            throw new HttpError(400, "INVALID_LIMIT", "limit must be a positive integer");
          }
          limit = Number(limitParam);
        }
        const tasks = listTasksForPeer(deps.db, authMember.peer_id, {
          role,
          status: statusFilter,
          limit,
        });
        sendJson(res, 200, { tasks });
        return;
      }

      if (method === "GET" && pathname === "/v1/ledger") {
        const sinceParam = url.searchParams.get("since");
        let since: number | null = null;
        if (sinceParam && sinceParam !== "all") {
          if (/^\d+$/.test(sinceParam)) {
            since = Number(sinceParam);
          } else {
            try {
              const durationMs = parseDurationMs(sinceParam);
              since = getNow() - durationMs;
            } catch {
              throw new HttpError(400, "INVALID_SINCE", `Invalid since parameter "${sinceParam}"`);
            }
          }
        }
        const meParam = url.searchParams.get("me");
        const onlyMe = meParam === "true" || meParam === "1";
        const ledger = queryLedger(deps.db, {
          since,
          peerId: onlyMe ? authMember.peer_id : undefined,
        });
        sendJson(res, 200, ledger);
        return;
      }

      const taskDetailMatch = /^\/v1\/tasks\/([^/]+)$/.exec(pathname);
      if (method === "GET" && taskDetailMatch) {
        const taskId = parseTaskId(taskDetailMatch[1]!);
        const detail = getTaskDetail(deps.db, authMember.peer_id, taskId);
        sendJson(res, 200, detail);
        return;
      }

      const taskCancelMatch = /^\/v1\/tasks\/([^/]+)\/cancel$/.exec(pathname);
      if (method === "POST" && taskCancelMatch) {
        const taskId = parseTaskId(taskCancelMatch[1]!);
        const result = cancelTask(deps.scheduler, authMember.peer_id, taskId);
        sendJson(res, 200, result);
        return;
      }

      const taskFollowupMatch = /^\/v1\/tasks\/([^/]+)\/followup$/.exec(pathname);
      if (method === "POST" && taskFollowupMatch) {
        const taskId = parseTaskId(taskFollowupMatch[1]!);
        const json = parseJsonBody(rawBody);
        const result = followupLease(deps.scheduler, authMember.peer_id, taskId, json);
        sendJson(res, 200, result);
        return;
      }

      const taskCloseMatch = /^\/v1\/tasks\/([^/]+)\/close$/.exec(pathname);
      if (method === "POST" && taskCloseMatch) {
        const taskId = parseTaskId(taskCloseMatch[1]!);
        const result = closeTask(deps.scheduler, authMember.peer_id, taskId);
        sendJson(res, 200, result);
        return;
      }

      const turnRequestMatch = /^\/v1\/tasks\/([^/]+)\/turns\/([^/]+)\/request$/.exec(pathname);
      if (method === "POST" && turnRequestMatch) {
        const taskId = parseTaskId(turnRequestMatch[1]!);
        const turnIndex = parseTurnIndex(turnRequestMatch[2]!);
        const leaseEpochHeader = readSingleHeader(req, TB_LEASE_EPOCH_HEADER);
        const result = await uploadTurnRequest(
          deps.scheduler,
          authMember.peer_id,
          taskId,
          turnIndex,
          leaseEpochHeader,
          rawBody,
        );
        sendJson(res, 200, result);
        return;
      }

      const turnPendingReviewMatch =
        /^\/v1\/tasks\/([^/]+)\/turns\/([^/]+)\/pending-review$/.exec(pathname);
      if (method === "POST" && turnPendingReviewMatch) {
        const taskId = parseTaskId(turnPendingReviewMatch[1]!);
        const turnIndex = parseTurnIndex(turnPendingReviewMatch[2]!);
        const json = parseJsonBody(rawBody);
        const result = markTurnPendingReview(
          deps.scheduler,
          authMember.peer_id,
          taskId,
          turnIndex,
          json,
        );
        sendJson(res, 200, result);
        return;
      }

      const turnDecisionMatch = /^\/v1\/tasks\/([^/]+)\/turns\/([^/]+)\/decision$/.exec(pathname);
      if (method === "POST" && turnDecisionMatch) {
        const taskId = parseTaskId(turnDecisionMatch[1]!);
        const turnIndex = parseTurnIndex(turnDecisionMatch[2]!);
        const json = parseJsonBody(rawBody);
        const result = applyDecision(deps.scheduler, authMember.peer_id, taskId, turnIndex, json);
        sendJson(res, 200, result);
        return;
      }

      const turnResultMatch = /^\/v1\/tasks\/([^/]+)\/turns\/([^/]+)\/result$/.exec(pathname);
      if (method === "POST" && turnResultMatch) {
        const taskId = parseTaskId(turnResultMatch[1]!);
        const turnIndex = parseTurnIndex(turnResultMatch[2]!);
        const json = parseJsonBody(rawBody);
        const result = await recordTurnResult(
          deps.scheduler,
          authMember.peer_id,
          taskId,
          turnIndex,
          json,
        );
        sendJson(res, 200, result);
        return;
      }

      const blobAckMatch = /^\/v1\/blobs\/([^/]+)\/ack$/.exec(pathname);
      if (method === "POST" && blobAckMatch) {
        const blobId = parseBlobId(blobAckMatch[1]!);
        const result = await ackBlob(deps.scheduler, authMember.peer_id, blobId);
        sendJson(res, 200, result);
        return;
      }

      const blobGetMatch = /^\/v1\/blobs\/([^/]+)$/.exec(pathname);
      if (method === "GET" && blobGetMatch) {
        const blobId = parseBlobId(blobGetMatch[1]!);
        const data = await downloadBlob(deps.scheduler, authMember.peer_id, blobId);
        sendBinary(res, 200, data);
        return;
      }

      sendError(res, 404, "NOT_FOUND", `Route not found: ${method} ${pathname}`);
    } catch (err) {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (err instanceof HttpError) {
        sendError(res, err.status, err.code, err.message);
        return;
      }
      const message = err instanceof Error ? err.message : "Internal server error";
      sendError(res, 500, "INTERNAL_ERROR", message);
    }
  };
}
