import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import path from "node:path";
import { afterEach, describe, it } from "node:test";
import { promisify } from "node:util";
import {
  generateIdentity,
  signHttpRequest,
  signWsChallenge,
  type IdentityKeys,
} from "@token-bank/crypto";
import {
  calculatePoints,
  PROTOCOL_VERSION,
  TB_AUTH_HEADERS,
  TB_LEASE_EPOCH_HEADER,
  type BlobAckResponse,
  type BlobUploadResponse,
  type CloseTaskResponse,
  type DecisionResponse,
  type FollowupResponse,
  type GateCloseResponse,
  type GateOpenResponse,
  type HealthResponse,
  type JoinResponse,
  type LeaseResponse,
  type PeersResponse,
  type PoolResponse,
  type TaskCancelResponse,
  type TaskDetailResponse,
  type TaskListResponse,
  type TurnResultUploadResponse,
  type WsServerFrame,
} from "@token-bank/protocol";
import type { LedgerResponse } from "@token-bank/protocol";
import { WebSocket } from "ws";
import {
  createCoordinatorServer,
  createInvite,
  getInvitesList,
  revokeInvite,
  revokeMember,
  type CoordinatorServerInstance,
} from "../src/server.js";

const execFileAsync = promisify(execFile);

interface TestPeer {
  handle: string;
  identity: IdentityKeys;
}

interface HttpCallResult<T = unknown> {
  status: number;
  data: T;
  rawBody: Buffer;
}

async function createTempHarness(opts?: {
  publicOrigin?: string;
  leaseWindowMs?: number;
  uploadedClaimTimeoutMs?: number;
  reviewTimeoutMs?: number;
  heartbeatMissTimeoutMs?: number;
  blobTtlSec?: number;
  resultTtlSec?: number;
  reapIntervalMs?: number;
  now?: () => number;
}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tb-server-test-"));
  const dbPath = path.join(dir, "coordinator.db");
  const blobDir = path.join(dir, "blobs");
  const server = createCoordinatorServer({
    addr: "127.0.0.1:0",
    dbPath,
    blobDir,
    publicOrigin: opts?.publicOrigin,
    leaseWindowMs: opts?.leaseWindowMs,
    uploadedClaimTimeoutMs: opts?.uploadedClaimTimeoutMs,
    reviewTimeoutMs: opts?.reviewTimeoutMs,
    heartbeatMissTimeoutMs: opts?.heartbeatMissTimeoutMs,
    blobTtlSec: opts?.blobTtlSec,
    resultTtlSec: opts?.resultTtlSec,
    reapIntervalMs: opts?.reapIntervalMs ?? 0,
    now: opts?.now,
  });
  const started = await server.start();
  return {
    dir,
    dbPath,
    blobDir,
    server,
    url: started.url,
    port: started.port,
    async cleanup() {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

function makeTestPeer(handle: string): TestPeer {
  return {
    handle,
    identity: generateIdentity(),
  };
}

async function joinPeer(baseUrl: string, inviteToken: string, peer: TestPeer): Promise<HttpCallResult<JoinResponse>> {
  const res = await fetch(`${baseUrl}/v1/join`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      invite_token: inviteToken,
      handle: peer.handle,
      peer_id: peer.identity.peerId,
      sign_pub: peer.identity.signPub,
      enc_pub: peer.identity.encPub,
      key_bind_sig: peer.identity.keyBindSig,
    }),
  });
  const rawBody = Buffer.from(await res.arrayBuffer());
  return {
    status: res.status,
    data: JSON.parse(rawBody.toString("utf8")) as JoinResponse,
    rawBody,
  };
}

async function signedRequest<T = unknown>(
  baseUrl: string,
  peer: TestPeer,
  method: string,
  pathWithQuery: string,
  opts?: {
    body?: string | Buffer | Record<string, unknown>;
    contentType?: string;
    extraHeaders?: Record<string, string>;
    timestampMs?: number;
    nonce?: string;
    overrideOrigin?: string;
  },
): Promise<HttpCallResult<T>> {
  let bodyBuf: Buffer;
  const headers: Record<string, string> = {};

  if (opts?.body === undefined) {
    bodyBuf = Buffer.alloc(0);
  } else if (Buffer.isBuffer(opts.body)) {
    bodyBuf = opts.body;
    headers["content-type"] = opts.contentType ?? "application/octet-stream";
  } else if (typeof opts.body === "string") {
    bodyBuf = Buffer.from(opts.body, "utf8");
    headers["content-type"] = opts.contentType ?? "application/json";
  } else {
    bodyBuf = Buffer.from(JSON.stringify(opts.body), "utf8");
    headers["content-type"] = opts.contentType ?? "application/json";
  }

  const origin = opts?.overrideOrigin ?? new URL(baseUrl).origin;
  const timestampMs = opts?.timestampMs ?? Date.now();
  const nonce = opts?.nonce ?? randomBytes(16).toString("hex");
  const sig = signHttpRequest({
    method: method.toUpperCase(),
    pathWithQuery,
    origin,
    timestampMs,
    nonce,
    body: bodyBuf,
    signPriv: peer.identity.signPriv,
  });

  headers[TB_AUTH_HEADERS.peer] = peer.identity.peerId;
  headers[TB_AUTH_HEADERS.timestamp] = String(timestampMs);
  headers[TB_AUTH_HEADERS.nonce] = nonce;
  headers[TB_AUTH_HEADERS.signature] = sig;
  if (opts?.extraHeaders) {
    Object.assign(headers, opts.extraHeaders);
  }

  const res = await fetch(`${baseUrl}${pathWithQuery}`, {
    method,
    headers,
    body: bodyBuf.byteLength > 0 ? new Uint8Array(bodyBuf) : undefined,
  });
  const rawBody = Buffer.from(await res.arrayBuffer());
  const ct = res.headers.get("content-type") ?? "";
  const data = ct.includes("application/json")
    ? (JSON.parse(rawBody.toString("utf8")) as T)
    : (rawBody as unknown as T);
  return { status: res.status, data, rawBody };
}

async function connectAuthenticatedWs(
  baseUrl: string,
  peer: TestPeer,
): Promise<{
  ws: WebSocket;
  frames: WsServerFrame[];
  waitForFrame: (predicate: (f: WsServerFrame) => boolean, timeoutMs?: number) => Promise<WsServerFrame>;
  close: () => Promise<void>;
}> {
  const wsUrl = `${baseUrl.replace(/^http/, "ws")}/ws`;
  const ws = new WebSocket(wsUrl);
  const frames: WsServerFrame[] = [];
  const waiters: Array<{
    predicate: (f: WsServerFrame) => boolean;
    resolve: (f: WsServerFrame) => void;
  }> = [];

  const waitForFrame = (predicate: (f: WsServerFrame) => boolean, timeoutMs = 5000): Promise<WsServerFrame> => {
    const existing = frames.find(predicate);
    if (existing) {
      return Promise.resolve(existing);
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for WS frame; seen=${JSON.stringify(frames)}`));
      }, timeoutMs);
      waiters.push({
        predicate,
        resolve: (f) => {
          clearTimeout(timer);
          resolve(f);
        },
      });
    });
  };

  ws.on("message", (raw) => {
    const frame = JSON.parse(raw.toString("utf8")) as WsServerFrame;
    frames.push(frame);
    for (let i = waiters.length - 1; i >= 0; i -= 1) {
      const w = waiters[i]!;
      if (w.predicate(frame)) {
        waiters.splice(i, 1);
        w.resolve(frame);
      }
    }
  });

  const challenge = (await waitForFrame((f) => f.type === "CHALLENGE")) as Extract<
    WsServerFrame,
    { type: "CHALLENGE" }
  >;
  const sig = signWsChallenge({
    peerId: peer.identity.peerId,
    challengeHex: challenge.nonce,
    signPriv: peer.identity.signPriv,
  });
  ws.send(
    JSON.stringify({
      type: "AUTH",
      peer_id: peer.identity.peerId,
      nonce: challenge.nonce,
      signature: sig,
    }),
  );

  const authOk = await waitForFrame((f) => f.type === "AUTH_OK" || f.type === "AUTH_ERROR");
  assert.equal(authOk.type, "AUTH_OK");

  return {
    ws,
    frames,
    waitForFrame,
    async close() {
      if (ws.readyState === WebSocket.CLOSED) return;
      await new Promise<void>((resolve) => {
        ws.once("close", () => resolve());
        ws.close();
      });
    },
  };
}

describe("Token Bank Coordinator Server", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop()!;
      await fn();
    }
  });

  it("1. Invite minting, redemption, replay rejection, invite revocation, and member revocation", async () => {
    const h = await createTempHarness();
    cleanups.push(h.cleanup);

    // Health check
    const healthRes = await fetch(`${h.url}/v1/health`);
    assert.equal(healthRes.status, 200);
    const health = (await healthRes.json()) as HealthResponse;
    assert.equal(health.ok, true);
    assert.equal(health.protocol_version, PROTOCOL_VERSION);

    const invAlice = createInvite(h.server.db, { label: "alice-invite" });
    const invBob = createInvite(h.server.db, { label: "bob-invite" });
    const invRevoked = createInvite(h.server.db, { label: "revoked-invite" });

    assert.equal(getInvitesList(h.server.db).length, 3);
    revokeInvite(h.server.db, invRevoked.invite_id);
    assert.equal(getInvitesList(h.server.db).length, 2);
    assert.equal(getInvitesList(h.server.db, { includeAll: true }).length, 3);

    const alice = makeTestPeer("alice");
    const bob = makeTestPeer("bob");
    const carol = makeTestPeer("carol");
    const dave = makeTestPeer("dave");

    // Redeem Alice
    const joinAlice = await joinPeer(h.url, invAlice.token, alice);
    assert.equal(joinAlice.status, 200);
    assert.equal(joinAlice.data.handle, "alice");
    assert.equal(joinAlice.data.peer_id, alice.identity.peerId);

    // Replay same invite token -> rejected
    const replayAlice = await joinPeer(h.url, invAlice.token, carol);
    assert.equal(replayAlice.status, 409);

    // Revoked invite -> rejected
    const revokedJoin = await joinPeer(h.url, invRevoked.token, carol);
    assert.equal(revokedJoin.status, 403);

    // Tampered key binding -> rejected
    const invTamper = createInvite(h.server.db, { label: "tamper" });
    const badDaveRes = await fetch(`${h.url}/v1/join`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        invite_token: invTamper.token,
        handle: "dave",
        peer_id: dave.identity.peerId,
        sign_pub: dave.identity.signPub,
        enc_pub: carol.identity.encPub, // mismatch with keyBindSig
        key_bind_sig: dave.identity.keyBindSig,
      }),
    });
    assert.equal(badDaveRes.status, 400);

    // Redeem Bob
    const joinBob = await joinPeer(h.url, invBob.token, bob);
    assert.equal(joinBob.status, 200);

    // Active peers list
    const peersRes = await signedRequest<PeersResponse>(h.url, alice, "GET", "/v1/peers");
    assert.equal(peersRes.status, 200);
    assert.equal(peersRes.data.peers.length, 2);

    // Revoke Bob -> Bob rejected with 403 MEMBER_REVOKED
    const openBobGate = await signedRequest<GateOpenResponse>(h.url, bob, "POST", "/v1/gates/open", {
      body: {
        allow_write: false,
        max_tasks: 2,
        max_tokens: 100_000,
        expires_at: Date.now() + 3600_000,
      },
    });
    assert.equal(openBobGate.status, 200);

    const bobWs = await connectAuthenticatedWs(h.url, bob);

    const revoked = revokeMember(h.server.db, "@bob");
    assert.equal(revoked.member?.status, "revoked");

    const bobPeersAfter = await signedRequest<{ error: { code: string } }>(
      h.url,
      bob,
      "GET",
      "/v1/peers",
    );
    assert.equal(bobPeersAfter.status, 403);
    assert.equal(bobPeersAfter.data.error.code, "MEMBER_REVOKED");

    // Revoked member excluded from active peers list & pool
    const peersAfter = await signedRequest<PeersResponse>(h.url, alice, "GET", "/v1/peers");
    assert.equal(peersAfter.data.peers.length, 1);
    const poolAfter = await signedRequest<PoolResponse>(h.url, alice, "GET", "/v1/pool");
    assert.equal(poolAfter.data.gates.length, 0);

    // Sending WS heartbeat after revocation closes socket with AUTH_ERROR
    bobWs.ws.send(JSON.stringify({ type: "HEARTBEAT", ts: Date.now() }));
    const authErr = await bobWs.waitForFrame((f) => f.type === "AUTH_ERROR");
    assert.equal(authErr.type, "AUTH_ERROR");
    await bobWs.close();
  });

  it("2. Ed25519 HTTP auth failure on tampered path/query/body/stale timestamp/reused nonce", async () => {
    const h = await createTempHarness();
    cleanups.push(h.cleanup);

    const alice = makeTestPeer("alice");
    const inv = createInvite(h.server.db);
    await joinPeer(h.url, inv.token, alice);

    // Baseline valid call
    const okRes = await signedRequest<PeersResponse>(h.url, alice, "GET", "/v1/tasks?role=all");
    assert.equal(okRes.status, 200);

    // 2a. Tampered path/query (signed for /v1/tasks?role=all, sent to /v1/tasks?role=lender)
    const now = Date.now();
    const nonceQuery = randomBytes(16).toString("hex");
    const sigQuery = signHttpRequest({
      method: "GET",
      pathWithQuery: "/v1/tasks?role=all",
      origin: new URL(h.url).origin,
      timestampMs: now,
      nonce: nonceQuery,
      body: Buffer.alloc(0),
      signPriv: alice.identity.signPriv,
    });
    const tamperedQueryRes = await fetch(`${h.url}/v1/tasks?role=lender`, {
      method: "GET",
      headers: {
        [TB_AUTH_HEADERS.peer]: alice.identity.peerId,
        [TB_AUTH_HEADERS.timestamp]: String(now),
        [TB_AUTH_HEADERS.nonce]: nonceQuery,
        [TB_AUTH_HEADERS.signature]: sigQuery,
      },
    });
    assert.equal(tamperedQueryRes.status, 401);

    // 2b. Tampered path
    const tamperedPathRes = await fetch(`${h.url}/v1/peers`, {
      method: "GET",
      headers: {
        [TB_AUTH_HEADERS.peer]: alice.identity.peerId,
        [TB_AUTH_HEADERS.timestamp]: String(now),
        [TB_AUTH_HEADERS.nonce]: randomBytes(16).toString("hex"),
        [TB_AUTH_HEADERS.signature]: sigQuery,
      },
    });
    assert.equal(tamperedPathRes.status, 401);

    // 2c. Tampered body
    const body1 = Buffer.from(
      JSON.stringify({
        allow_write: false,
        max_tasks: 1,
        max_tokens: 1000,
        expires_at: now + 60_000,
      }),
      "utf8",
    );
    const body2 = Buffer.from(
      JSON.stringify({
        allow_write: true,
        max_tasks: 1,
        max_tokens: 1000,
        expires_at: now + 60_000,
      }),
      "utf8",
    );
    const nonceBody = randomBytes(16).toString("hex");
    const sigBody = signHttpRequest({
      method: "POST",
      pathWithQuery: "/v1/gates/open",
      origin: new URL(h.url).origin,
      timestampMs: now,
      nonce: nonceBody,
      body: body1,
      signPriv: alice.identity.signPriv,
    });
    const tamperedBodyRes = await fetch(`${h.url}/v1/gates/open`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        [TB_AUTH_HEADERS.peer]: alice.identity.peerId,
        [TB_AUTH_HEADERS.timestamp]: String(now),
        [TB_AUTH_HEADERS.nonce]: nonceBody,
        [TB_AUTH_HEADERS.signature]: sigBody,
      },
      body: body2,
    });
    assert.equal(tamperedBodyRes.status, 401);

    // 2d. Stale timestamp (> 60s skew)
    const staleRes = await signedRequest<{ error: { code: string } }>(
      h.url,
      alice,
      "GET",
      "/v1/peers",
      { timestampMs: now - 65_000 },
    );
    assert.equal(staleRes.status, 401);
    assert.equal(staleRes.data.error.code, "TIMESTAMP_SKEW");

    // 2e. Reused nonce
    const fixedNonce = randomBytes(16).toString("hex");
    const firstUse = await signedRequest(h.url, alice, "GET", "/v1/peers", { nonce: fixedNonce });
    assert.equal(firstUse.status, 200);
    const secondUse = await signedRequest<{ error: { code: string } }>(
      h.url,
      alice,
      "GET",
      "/v1/peers",
      { nonce: fixedNonce },
    );
    assert.equal(secondUse.status, 401);
    assert.equal(secondUse.data.error.code, "NONCE_REPLAYED");

    // 2f. Origin mismatch (signed for wrong origin)
    const wrongOriginRes = await signedRequest(h.url, alice, "GET", "/v1/peers", {
      overrideOrigin: "https://evil.example.com",
    });
    assert.equal(wrongOriginRes.status, 401);
  });

  it("3 & 4. Concurrent lease race (concurrency = 1) and allow_write filtering", async () => {
    const h = await createTempHarness();
    cleanups.push(h.cleanup);

    const lender = makeTestPeer("lender");
    const borrower1 = makeTestPeer("borrower1");
    const borrower2 = makeTestPeer("borrower2");

    await joinPeer(h.url, createInvite(h.server.db).token, lender);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower1);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower2);

    // Open read-only gate
    const openRo = await signedRequest<GateOpenResponse>(h.url, lender, "POST", "/v1/gates/open", {
      body: {
        allow_write: false,
        max_tasks: 3,
        max_tokens: 500_000,
        expires_at: Date.now() + 3600_000,
      },
    });
    assert.equal(openRo.status, 200);
    assert.equal(openRo.data.allow_write, false);

    // workspace-write lease rejected on read-only gate
    const writeBlocked = await signedRequest<{ error: { code: string } }>(
      h.url,
      borrower1,
      "POST",
      "/v1/tasks/lease",
      {
        body: {
          mode: "workspace-write",
          estimated_bytes: 1024,
        },
      },
    );
    assert.equal(writeBlocked.status, 503);

    const writeTargetBlocked = await signedRequest<{ error: { code: string } }>(
      h.url,
      borrower1,
      "POST",
      "/v1/tasks/lease",
      {
        body: {
          mode: "workspace-write",
          target_peer: "lender",
          estimated_bytes: 1024,
        },
      },
    );
    assert.equal(writeTargetBlocked.status, 409);
    assert.equal(writeTargetBlocked.data.error.code, "WRITE_NOT_ALLOWED");

    // Two concurrent read-only lease requests -> exactly 1 succeeds, 1 fails with 409/503
    const [r1, r2] = await Promise.all([
      signedRequest<LeaseResponse>(h.url, borrower1, "POST", "/v1/tasks/lease", {
        body: { mode: "read-only", estimated_bytes: 512, title: "race-1" },
      }),
      signedRequest<LeaseResponse>(h.url, borrower2, "POST", "/v1/tasks/lease", {
        body: { mode: "read-only", estimated_bytes: 512, title: "race-2" },
      }),
    ]);

    const statuses = [r1.status, r2.status].sort((a, b) => a - b);
    assert.equal(statuses[0], 200);
    assert.ok(statuses[1] === 409 || statuses[1] === 503);

    const poolRes = await signedRequest<PoolResponse>(h.url, borrower1, "GET", "/v1/pool");
    assert.equal(poolRes.status, 200);
    assert.equal(poolRes.data.gates.length, 1);
    assert.equal(poolRes.data.gates[0]!.busy, true);
  });

  it("5. Atomic PENDING_REVIEW -> APPROVED vs REVIEW_EXPIRED race and lease_epoch fencing (409 STALE_EPOCH)", async () => {
    let fakeNow = Date.now();
    const h = await createTempHarness({
      now: () => fakeNow,
      leaseWindowMs: 60_000,
      reviewTimeoutMs: 300_000,
      heartbeatMissTimeoutMs: 45_000,
    });
    cleanups.push(h.cleanup);

    const lender = makeTestPeer("lender");
    const borrower = makeTestPeer("borrower");
    await joinPeer(h.url, createInvite(h.server.db).token, lender);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower);

    await signedRequest(h.url, lender, "POST", "/v1/gates/open", {
      timestampMs: fakeNow,
      body: {
        allow_write: false,
        max_tasks: 5,
        max_tokens: 500_000,
        expires_at: fakeNow + 3600_000,
      },
    });

    // Task A: review timeout expires before approval -> 409 REVIEW_EXPIRED, zero charge, slot released
    const leaseA = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      timestampMs: fakeNow,
      body: { mode: "read-only", estimated_bytes: 256 },
    });
    assert.equal(leaseA.status, 200);

    await signedRequest<BlobUploadResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${leaseA.data.task_id}/turns/1/request`,
      {
        timestampMs: fakeNow,
        body: Buffer.from("encrypted-a", "utf8"),
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(leaseA.data.lease_epoch) },
      },
    );

    const pendingA = await signedRequest(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseA.data.task_id}/turns/1/pending-review`,
      {
        timestampMs: fakeNow,
        body: {
          lease_epoch: leaseA.data.lease_epoch,
          review_expires_at: fakeNow + 10_000,
        },
      },
    );
    assert.equal(pendingA.status, 200);

    // Advance clock past review_expires_at and test approval race!
    fakeNow += 15_000;
    const lateApproveA = await signedRequest<{ error: { code: string } }>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseA.data.task_id}/turns/1/decision`,
      {
        timestampMs: fakeNow,
        body: { decision: "approve", lease_epoch: leaseA.data.lease_epoch },
      },
    );
    assert.equal(lateApproveA.status, 409);
    assert.equal(lateApproveA.data.error.code, "REVIEW_EXPIRED");

    // Verify slot was released & zero tasks_used charged
    const poolAfterExpire = await signedRequest<PoolResponse>(h.url, borrower, "GET", "/v1/pool", {
      timestampMs: fakeNow,
    });
    assert.equal(poolAfterExpire.data.gates[0]!.busy, false);
    assert.equal(poolAfterExpire.data.gates[0]!.tasks_used, 0);

    // Task B: approved, then heartbeat misses -> reapExpired interrupts & bumps epoch -> late result gets 409 STALE_EPOCH
    const leaseB = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      timestampMs: fakeNow,
      body: { mode: "read-only", estimated_bytes: 256 },
    });
    assert.equal(leaseB.status, 200);
    assert.ok(leaseB.data.lease_epoch > leaseA.data.lease_epoch);

    await signedRequest(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${leaseB.data.task_id}/turns/1/request`,
      {
        timestampMs: fakeNow,
        body: Buffer.from("encrypted-b", "utf8"),
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(leaseB.data.lease_epoch) },
      },
    );
    await signedRequest(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseB.data.task_id}/turns/1/pending-review`,
      { timestampMs: fakeNow, body: { lease_epoch: leaseB.data.lease_epoch } },
    );
    const approveB = await signedRequest<DecisionResponse>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseB.data.task_id}/turns/1/decision`,
      { timestampMs: fakeNow, body: { decision: "approve", lease_epoch: leaseB.data.lease_epoch } },
    );
    assert.equal(approveB.status, 200);
    assert.equal(approveB.data.status, "APPROVED");
    assert.equal(approveB.data.tasks_used, 1);

    // Advance past heartbeatMissTimeoutMs (45s) and run reaper
    fakeNow += 50_000;
    const reaped = await h.server.reapNow(fakeNow);
    assert.equal(reaped.interruptedRuns, 1);

    // Lender wakes up late and posts result with old lease_epoch -> 409 STALE_EPOCH
    const lateResult = await signedRequest<{ error: { code: string } }>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseB.data.task_id}/turns/1/result`,
      {
        timestampMs: fakeNow,
        body: {
          lease_epoch: leaseB.data.lease_epoch,
          status: "succeeded",
          usage: { input_tokens: 1000, cached_input_tokens: 200, output_tokens: 300 },
          duration_ms: 5000,
          encrypted_blob_b64: Buffer.from("late-result", "utf8").toString("base64"),
        },
      },
    );
    assert.equal(lateResult.status, 409);
    assert.equal(lateResult.data.error.code, "STALE_EPOCH");

    // Zero ledger entries written
    const ledgerRes = await signedRequest<LedgerResponse>(h.url, borrower, "GET", "/v1/ledger", {
      timestampMs: fakeNow,
    });
    assert.equal(ledgerRes.data.entries.length, 0);
  });

  it("6 & 7. Idempotent blob GET, burn-after-ACK, canonical ledger commit & result idempotency", async () => {
    const h = await createTempHarness();
    cleanups.push(h.cleanup);

    const lender = makeTestPeer("lender");
    const borrower = makeTestPeer("borrower");
    await joinPeer(h.url, createInvite(h.server.db).token, lender);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower);

    const lenderWs = await connectAuthenticatedWs(h.url, lender);
    const borrowerWs = await connectAuthenticatedWs(h.url, borrower);

    await signedRequest(h.url, lender, "POST", "/v1/gates/open", {
      body: {
        allow_write: true,
        max_tasks: 3,
        max_tokens: 500_000,
        expires_at: Date.now() + 3600_000,
      },
    });

    // Reject turn -> zero ledger entries, zero tasks_used increment
    const rejectedLease = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      body: { mode: "read-only", estimated_bytes: 128 },
    });
    const reqBlobPayload = Buffer.from("cipher-request-bytes-1234", "utf8");
    const upReq1 = await signedRequest<BlobUploadResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${rejectedLease.data.task_id}/turns/1/request`,
      {
        body: reqBlobPayload,
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(rejectedLease.data.lease_epoch) },
      },
    );
    assert.equal(upReq1.status, 200);

    // WS TASK_ASSIGNED received by lender
    const assignedFrame = await lenderWs.waitForFrame(
      (f) => f.type === "TASK_ASSIGNED" && f.task_id === rejectedLease.data.task_id,
    );
    assert.equal(assignedFrame.type, "TASK_ASSIGNED");

    // Idempotent GET twice before ACK
    const dl1 = await signedRequest<Buffer>(h.url, lender, "GET", `/v1/blobs/${upReq1.data.blob_id}`);
    assert.equal(dl1.status, 200);
    assert.deepEqual(dl1.rawBody, reqBlobPayload);
    const dl2 = await signedRequest<Buffer>(h.url, lender, "GET", `/v1/blobs/${upReq1.data.blob_id}`);
    assert.equal(dl2.status, 200);
    assert.deepEqual(dl2.rawBody, reqBlobPayload);

    const diskPath1 = path.join(h.blobDir, `${upReq1.data.blob_id}.bin`);
    assert.equal(fs.existsSync(diskPath1), true);

    // ACK burns disk file; second ACK is idempotent; GET after ACK returns 404
    const ack1 = await signedRequest<BlobAckResponse>(
      h.url,
      lender,
      "POST",
      `/v1/blobs/${upReq1.data.blob_id}/ack`,
    );
    assert.equal(ack1.status, 200);
    assert.equal(ack1.data.acked, true);
    assert.equal(ack1.data.burned, true);
    assert.equal(fs.existsSync(diskPath1), false);

    const ack1Repeat = await signedRequest<BlobAckResponse>(
      h.url,
      lender,
      "POST",
      `/v1/blobs/${upReq1.data.blob_id}/ack`,
    );
    assert.equal(ack1Repeat.status, 200);

    const dlAfterAck = await signedRequest(h.url, lender, "GET", `/v1/blobs/${upReq1.data.blob_id}`);
    assert.equal(dlAfterAck.status, 404);

    // Mark PENDING_REVIEW over WS
    lenderWs.ws.send(
      JSON.stringify({
        type: "TURN_PENDING_REVIEW",
        task_id: rejectedLease.data.task_id,
        turn_index: 1,
        lease_epoch: rejectedLease.data.lease_epoch,
        review_expires_at: Date.now() + 120_000,
      }),
    );
    await borrowerWs.waitForFrame(
      (f) => f.type === "TURN_PENDING_REVIEW" && f.task_id === rejectedLease.data.task_id,
    );

    const rejectRes = await signedRequest<DecisionResponse>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${rejectedLease.data.task_id}/turns/1/decision`,
      {
        body: {
          decision: "reject",
          lease_epoch: rejectedLease.data.lease_epoch,
          reason_code: "SUSPICIOUS_PROMPT",
        },
      },
    );
    assert.equal(rejectRes.status, 200);
    assert.equal(rejectRes.data.status, "REJECTED");
    assert.equal(rejectRes.data.tasks_used, 0);

    await borrowerWs.waitForFrame(
      (f) => f.type === "TURN_REJECTED" && f.task_id === rejectedLease.data.task_id,
    );

    // Failed turn -> zero ledger_entries
    const failedLease = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      body: { mode: "workspace-write", estimated_bytes: 128 },
    });
    assert.equal(failedLease.status, 200);
    await signedRequest(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${failedLease.data.task_id}/turns/1/request`,
      {
        body: Buffer.from("req-fail", "utf8"),
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(failedLease.data.lease_epoch) },
      },
    );
    await signedRequest(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${failedLease.data.task_id}/turns/1/pending-review`,
      { body: { lease_epoch: failedLease.data.lease_epoch } },
    );
    const approveFail = await signedRequest<DecisionResponse>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${failedLease.data.task_id}/turns/1/decision`,
      { body: { decision: "approve", lease_epoch: failedLease.data.lease_epoch } },
    );
    assert.equal(approveFail.data.tasks_used, 1);

    const failResult = await signedRequest<TurnResultUploadResponse>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${failedLease.data.task_id}/turns/1/result`,
      {
        body: {
          lease_epoch: failedLease.data.lease_epoch,
          status: "failed",
          duration_ms: 1500,
          error_code: "CODEX_CRASHED",
        },
      },
    );
    assert.equal(failResult.status, 200);
    assert.equal(failResult.data.status, "FAILED");
    assert.equal(failResult.data.points_recorded, null);

    // Succeeded turn -> canonical ledger commit + result idempotency
    const okLease = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      body: { mode: "workspace-write", estimated_bytes: 256, title: "Fix auth race" },
    });
    assert.equal(okLease.status, 200);
    await signedRequest(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${okLease.data.task_id}/turns/1/request`,
      {
        body: Buffer.from("req-ok", "utf8"),
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(okLease.data.lease_epoch) },
      },
    );
    await signedRequest(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${okLease.data.task_id}/turns/1/pending-review`,
      { body: { lease_epoch: okLease.data.lease_epoch } },
    );
    await signedRequest(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${okLease.data.task_id}/turns/1/decision`,
      { body: { decision: "approve", lease_epoch: okLease.data.lease_epoch } },
    );

    // Transition APPROVED -> RUNNING via WS HEARTBEAT
    lenderWs.ws.send(
      JSON.stringify({
        type: "HEARTBEAT",
        ts: Date.now(),
        task_id: okLease.data.task_id,
        turn_index: 1,
        lease_epoch: okLease.data.lease_epoch,
        turn_status: "RUNNING",
      }),
    );
    await lenderWs.waitForFrame(
      (f) => f.type === "HEARTBEAT" && f.task_id === okLease.data.task_id,
    );

    const usage = {
      input_tokens: 12_000,
      cached_input_tokens: 4_000,
      output_tokens: 1_500,
    };
    const expectedPoints = calculatePoints(usage);
    const resultCipher = Buffer.from("encrypted-result-archive", "utf8");

    const resUpload1 = await signedRequest<TurnResultUploadResponse>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${okLease.data.task_id}/turns/1/result`,
      {
        body: {
          lease_epoch: okLease.data.lease_epoch,
          status: "succeeded",
          usage,
          duration_ms: 8200,
          encrypted_blob_b64: resultCipher.toString("base64"),
        },
      },
    );
    assert.equal(resUpload1.status, 200);
    assert.equal(resUpload1.data.status, "RESULT_READY");
    assert.equal(resUpload1.data.points_recorded, expectedPoints);
    assert.ok(resUpload1.data.result_blob_id);

    // Idempotent retry of POST .../result -> same blob_id, same points, still 1 ledger entry
    const resUpload2 = await signedRequest<TurnResultUploadResponse>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${okLease.data.task_id}/turns/1/result`,
      {
        body: {
          lease_epoch: okLease.data.lease_epoch,
          status: "succeeded",
          usage,
          duration_ms: 8200,
          encrypted_blob_b64: resultCipher.toString("base64"),
        },
      },
    );
    assert.equal(resUpload2.status, 200);
    assert.equal(resUpload2.data.result_blob_id, resUpload1.data.result_blob_id);
    assert.equal(resUpload2.data.points_recorded, expectedPoints);

    // Borrower receives RESULT_READY, downloads & ACKs result blob -> TURN_COMPLETED
    await borrowerWs.waitForFrame(
      (f) => f.type === "RESULT_READY" && f.task_id === okLease.data.task_id,
    );
    const dlResult = await signedRequest<Buffer>(
      h.url,
      borrower,
      "GET",
      `/v1/blobs/${resUpload1.data.result_blob_id}`,
    );
    assert.equal(dlResult.status, 200);
    assert.deepEqual(dlResult.rawBody, resultCipher);

    const ackResult = await signedRequest<BlobAckResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/blobs/${resUpload1.data.result_blob_id}/ack`,
    );
    assert.equal(ackResult.status, 200);
    assert.equal(ackResult.data.burned, true);

    const detailAfterAck = await signedRequest<TaskDetailResponse>(
      h.url,
      borrower,
      "GET",
      `/v1/tasks/${okLease.data.task_id}`,
    );
    assert.equal(detailAfterAck.data.turns[0]!.status, "TURN_COMPLETED");

    // Verify ledger has exactly 1 entry with exact points
    const ledgerRes = await signedRequest<LedgerResponse>(h.url, borrower, "GET", "/v1/ledger");
    assert.equal(ledgerRes.status, 200);
    assert.equal(ledgerRes.data.entries.length, 1);
    assert.equal(ledgerRes.data.entries[0]!.points, expectedPoints);

    const lenderStats = ledgerRes.data.peers.find((p) => p.peer_id === lender.identity.peerId)!;
    const borrowerStats = ledgerRes.data.peers.find((p) => p.peer_id === borrower.identity.peerId)!;
    assert.equal(lenderStats.lent_points, expectedPoints);
    assert.equal(lenderStats.net_points, expectedPoints);
    assert.equal(borrowerStats.borrowed_points, expectedPoints);
    assert.equal(borrowerStats.net_points, -expectedPoints);

    await lenderWs.close();
    await borrowerWs.close();
  });

  it("8. Follow-up lease same-lender vs REROUTE_CONFIRM_REQUIRED, plus tasks/cancel/close/drain/restart epoch monotonicity", async () => {
    const h = await createTempHarness();
    cleanups.push(h.cleanup);

    const lender1 = makeTestPeer("lender1");
    const lender2 = makeTestPeer("lender2");
    const borrower = makeTestPeer("borrower");

    await joinPeer(h.url, createInvite(h.server.db).token, lender1);
    await joinPeer(h.url, createInvite(h.server.db).token, lender2);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower);

    const l1Ws = await connectAuthenticatedWs(h.url, lender1);

    await signedRequest(h.url, lender1, "POST", "/v1/gates/open", {
      body: { allow_write: false, max_tasks: 1, max_tokens: 500_000, expires_at: Date.now() + 3600_000 },
    });
    await signedRequest(h.url, lender2, "POST", "/v1/gates/open", {
      body: { allow_write: false, max_tasks: 2, max_tokens: 500_000, expires_at: Date.now() + 3600_000 },
    });

    // Turn 1 on lender1 (note max_tasks=1 on lender1)
    const lease1 = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      body: { mode: "read-only", target_peer: "lender1", estimated_bytes: 128, title: "Multi-turn" },
    });
    assert.equal(lease1.status, 200);
    await signedRequest(h.url, borrower, "POST", `/v1/tasks/${lease1.data.task_id}/turns/1/request`, {
      body: Buffer.from("t1", "utf8"),
      extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(lease1.data.lease_epoch) },
    });
    await signedRequest(h.url, lender1, "POST", `/v1/tasks/${lease1.data.task_id}/turns/1/pending-review`, {
      body: { lease_epoch: lease1.data.lease_epoch },
    });
    const dec1 = await signedRequest<DecisionResponse>(
      h.url,
      lender1,
      "POST",
      `/v1/tasks/${lease1.data.task_id}/turns/1/decision`,
      { body: { decision: "approve", lease_epoch: lease1.data.lease_epoch } },
    );
    assert.equal(dec1.data.tasks_used, 1);
    await signedRequest(h.url, lender1, "POST", `/v1/tasks/${lease1.data.task_id}/turns/1/result`, {
      body: {
        lease_epoch: lease1.data.lease_epoch,
        status: "succeeded",
        usage: { input_tokens: 500, cached_input_tokens: 0, output_tokens: 100 },
        duration_ms: 1000,
        encrypted_blob_b64: Buffer.from("res-t1", "utf8").toString("base64"),
      },
    });

    // Follow-up Turn 2 on same lender1 (works even though tasks_used == max_tasks == 1!)
    const followup2 = await signedRequest<FollowupResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${lease1.data.task_id}/followup`,
      { body: { estimated_bytes: 128 } },
    );
    assert.equal(followup2.status, 200);
    assert.equal(followup2.data.status, "LEASED");
    if (followup2.data.status !== "LEASED") throw new Error("Expected LEASED");
    assert.equal(followup2.data.turn_index, 2);
    assert.equal(followup2.data.lender.peer_id, lender1.identity.peerId);

    await signedRequest(h.url, borrower, "POST", `/v1/tasks/${lease1.data.task_id}/turns/2/request`, {
      body: Buffer.from("t2", "utf8"),
      extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(followup2.data.lease_epoch) },
    });
    await signedRequest(h.url, lender1, "POST", `/v1/tasks/${lease1.data.task_id}/turns/2/pending-review`, {
      body: { lease_epoch: followup2.data.lease_epoch },
    });
    const dec2 = await signedRequest<DecisionResponse>(
      h.url,
      lender1,
      "POST",
      `/v1/tasks/${lease1.data.task_id}/turns/2/decision`,
      { body: { decision: "approve", lease_epoch: followup2.data.lease_epoch } },
    );
    // tasks_used does NOT increment on follow-up turn for same lender
    assert.equal(dec2.data.tasks_used, 1);
    await signedRequest(h.url, lender1, "POST", `/v1/tasks/${lease1.data.task_id}/turns/2/result`, {
      body: {
        lease_epoch: followup2.data.lease_epoch,
        status: "succeeded",
        usage: { input_tokens: 400, cached_input_tokens: 100, output_tokens: 100 },
        duration_ms: 900,
        encrypted_blob_b64: Buffer.from("res-t2", "utf8").toString("base64"),
      },
    });

    // Lender1 disconnects WS -> Turn 3 followup returns REROUTE_CONFIRM_REQUIRED (never silent reroute!)
    await l1Ws.close();
    const reroutePrompt = await signedRequest<FollowupResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${lease1.data.task_id}/followup`,
      { body: { estimated_bytes: 128 } },
    );
    assert.equal(reroutePrompt.status, 200);
    assert.equal(reroutePrompt.data.status, "REROUTE_CONFIRM_REQUIRED");
    if (reroutePrompt.data.status !== "REROUTE_CONFIRM_REQUIRED") {
      throw new Error("Expected REROUTE_CONFIRM_REQUIRED");
    }
    assert.equal(reroutePrompt.data.original_lender_id, lender1.identity.peerId);
    assert.equal(reroutePrompt.data.candidates.length, 1);
    assert.equal(reroutePrompt.data.candidates[0]!.peer_id, lender2.identity.peerId);

    // Borrower explicitly confirms reroute to lender2
    const rerouteConfirmed = await signedRequest<FollowupResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${lease1.data.task_id}/followup`,
      { body: { target_peer: "lender2", estimated_bytes: 128 } },
    );
    assert.equal(rerouteConfirmed.status, 200);
    assert.equal(rerouteConfirmed.data.status, "LEASED");
    if (rerouteConfirmed.data.status !== "LEASED") throw new Error("Expected LEASED");
    assert.equal(rerouteConfirmed.data.turn_index, 3);
    assert.equal(rerouteConfirmed.data.lender.peer_id, lender2.identity.peerId);

    // Check GET /v1/tasks and GET /v1/tasks/:id
    const listRes = await signedRequest<TaskListResponse>(
      h.url,
      borrower,
      "GET",
      "/v1/tasks?role=borrower",
    );
    assert.equal(listRes.status, 200);
    assert.equal(listRes.data.tasks.length, 1);
    assert.equal(listRes.data.tasks[0]!.current_turn, 3);

    const detailRes = await signedRequest<TaskDetailResponse>(
      h.url,
      borrower,
      "GET",
      `/v1/tasks/${lease1.data.task_id}`,
    );
    assert.equal(detailRes.status, 200);
    assert.equal(detailRes.data.turns.length, 3);

    // Cancel Turn 3 -> releases lender2 gate and cancels task
    const cancelRes = await signedRequest<TaskCancelResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${lease1.data.task_id}/cancel`,
    );
    assert.equal(cancelRes.status, 200);
    assert.equal(cancelRes.data.status, "CANCELLED");
    assert.equal(cancelRes.data.turn_status, "CANCELLED");

    // New task on lender2 -> complete -> close task
    const leaseCloseTest = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      body: { mode: "read-only", target_peer: "lender2", estimated_bytes: 64 },
    });
    assert.equal(leaseCloseTest.status, 200);
    const epochBeforeRestart = leaseCloseTest.data.lease_epoch;

    await signedRequest(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${leaseCloseTest.data.task_id}/turns/1/request`,
      {
        body: Buffer.from("close-test", "utf8"),
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(leaseCloseTest.data.lease_epoch) },
      },
    );
    await signedRequest(
      h.url,
      lender2,
      "POST",
      `/v1/tasks/${leaseCloseTest.data.task_id}/turns/1/pending-review`,
      { body: { lease_epoch: leaseCloseTest.data.lease_epoch } },
    );
    await signedRequest(
      h.url,
      lender2,
      "POST",
      `/v1/tasks/${leaseCloseTest.data.task_id}/turns/1/decision`,
      { body: { decision: "approve", lease_epoch: leaseCloseTest.data.lease_epoch } },
    );
    await signedRequest(
      h.url,
      lender2,
      "POST",
      `/v1/tasks/${leaseCloseTest.data.task_id}/turns/1/result`,
      {
        body: {
          lease_epoch: leaseCloseTest.data.lease_epoch,
          status: "succeeded",
          usage: { input_tokens: 100, cached_input_tokens: 0, output_tokens: 50 },
          duration_ms: 200,
          encrypted_blob_b64: Buffer.from("res-close", "utf8").toString("base64"),
        },
      },
    );

    const closedRes = await signedRequest<CloseTaskResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${leaseCloseTest.data.task_id}/close`,
    );
    assert.equal(closedRes.status, 200);
    assert.equal(closedRes.data.status, "CLOSED");

    // Gate close drain vs kill
    const drainRes = await signedRequest<GateCloseResponse>(
      h.url,
      lender2,
      "POST",
      "/v1/gates/close",
      { body: { mode: "drain" } },
    );
    assert.equal(drainRes.status, 200);
    assert.equal(drainRes.data.status, "CLOSED");

    // Verify monotonic lease_epoch persists across coordinator restart
    await h.server.close();
    const restarted: CoordinatorServerInstance = createCoordinatorServer({
      addr: "127.0.0.1:0",
      dbPath: h.dbPath,
      blobDir: h.blobDir,
      reapIntervalMs: 0,
    });
    const started2 = await restarted.start();
    cleanups.push(async () => {
      await restarted.close();
    });

    await signedRequest(started2.url, lender2, "POST", "/v1/gates/open", {
      body: { allow_write: false, max_tasks: 2, max_tokens: 500_000, expires_at: Date.now() + 3600_000 },
    });
    const postRestartLease = await signedRequest<LeaseResponse>(
      started2.url,
      borrower,
      "POST",
      "/v1/tasks/lease",
      { body: { mode: "read-only", estimated_bytes: 64 } },
    );
    assert.equal(postRestartLease.status, 200);
    assert.ok(postRestartLease.data.lease_epoch > epochBeforeRestart);
  });

  it("9. CLI commands (tbd invite create/list/revoke, members, members revoke)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "tb-cli-test-"));
    const dbPath = path.join(dir, "cli.db");
    const cliEntry = path.resolve(import.meta.dirname, "../src/cli.js");
    cleanups.push(async () => {
      fs.rmSync(dir, { recursive: true, force: true });
    });

    const createOut = await execFileAsync(process.execPath, [
      cliEntry,
      "invite",
      "create",
      "--db",
      dbPath,
      "--label",
      "cli-friend",
      "--ttl",
      "2h",
    ]);
    assert.match(createOut.stdout, /Invite ID:\s+inv_/);
    assert.match(createOut.stdout, /Token:\s+tb_inv_/);

    const listOut = await execFileAsync(process.execPath, [
      cliEntry,
      "invite",
      "list",
      "--db",
      dbPath,
    ]);
    assert.match(listOut.stdout, /status=active label=cli-friend/);

    const idMatch = /Invite ID:\s+(inv_[0-9a-f]+)/.exec(createOut.stdout);
    assert.ok(idMatch);
    const revokeOut = await execFileAsync(process.execPath, [
      cliEntry,
      "invite",
      "revoke",
      idMatch[1]!,
      "--db",
      dbPath,
    ]);
    assert.match(revokeOut.stdout, /Revoked invite/);

    const membersEmpty = await execFileAsync(process.execPath, [
      cliEntry,
      "members",
      "--db",
      dbPath,
    ]);
    assert.match(membersEmpty.stdout, /No registered members/);
  });

  it("10. Public-origin pinning, wait_ms queueing, gate kill, and reaper blob/lease/gate GC", async () => {
    let fakeNow = Date.now();
    const h = await createTempHarness({
      publicOrigin: "https://tb.example.com",
      leaseWindowMs: 10_000,
      blobTtlSec: 30,
      now: () => fakeNow,
    });
    cleanups.push(h.cleanup);

    const lender = makeTestPeer("lender");
    const borrower = makeTestPeer("borrower");
    await joinPeer(h.url, createInvite(h.server.db).token, lender);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower);

    const borrowerWs = await connectAuthenticatedWs(h.url, borrower);

    // Requests must match configured publicOrigin
    const wrongOrigin = await signedRequest(h.url, lender, "GET", "/v1/peers", {
      timestampMs: fakeNow,
    });
    assert.equal(wrongOrigin.status, 401);

    const okPublicOrigin = await signedRequest<PeersResponse>(h.url, lender, "GET", "/v1/peers", {
      timestampMs: fakeNow,
      overrideOrigin: "https://tb.example.com",
    });
    assert.equal(okPublicOrigin.status, 200);
    assert.equal(okPublicOrigin.data.peers.length, 2);

    // wait_ms lease waits for gate open and acquires immediately when opened
    const leaseWaitPromise = signedRequest<LeaseResponse>(
      h.url,
      borrower,
      "POST",
      "/v1/tasks/lease",
      {
        timestampMs: fakeNow,
        overrideOrigin: "https://tb.example.com",
        body: { mode: "read-only", estimated_bytes: 128, wait_ms: 3000 },
      },
    );

    setTimeout(() => {
      void signedRequest(h.url, lender, "POST", "/v1/gates/open", {
        timestampMs: fakeNow,
        overrideOrigin: "https://tb.example.com",
        body: {
          allow_write: false,
          max_tasks: 2,
          max_tokens: 50_000,
          expires_at: fakeNow + 120_000,
        },
      });
    }, 50);

    const leasedWaited = await leaseWaitPromise;
    assert.equal(leasedWaited.status, 200);

    // Upload request blob, then test gate kill -> cancels active turn + notifies borrower
    const upBlob = await signedRequest<BlobUploadResponse>(
      h.url,
      borrower,
      "POST",
      `/v1/tasks/${leasedWaited.data.task_id}/turns/1/request`,
      {
        timestampMs: fakeNow,
        overrideOrigin: "https://tb.example.com",
        body: Buffer.from("blob-to-gc", "utf8"),
        extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(leasedWaited.data.lease_epoch) },
      },
    );
    assert.equal(upBlob.status, 200);
    const blobDiskPath = path.join(h.blobDir, `${upBlob.data.blob_id}.bin`);
    assert.equal(fs.existsSync(blobDiskPath), true);

    const killRes = await signedRequest<GateCloseResponse>(
      h.url,
      lender,
      "POST",
      "/v1/gates/close",
      {
        timestampMs: fakeNow,
        overrideOrigin: "https://tb.example.com",
        body: { mode: "kill" },
      },
    );
    assert.equal(killRes.status, 200);
    assert.equal(killRes.data.status, "CLOSED");

    await borrowerWs.waitForFrame(
      (f) => f.type === "TASK_CANCELLED" && f.task_id === leasedWaited.data.task_id,
    );

    // Open gate & lease again, then let lease window + blob TTL + gate TTL expire -> reapNow cleans everything
    await signedRequest(h.url, lender, "POST", "/v1/gates/open", {
      timestampMs: fakeNow,
      overrideOrigin: "https://tb.example.com",
      body: {
        allow_write: false,
        max_tasks: 2,
        max_tokens: 50_000,
        expires_at: fakeNow + 20_000,
      },
    });
    const leasedToExpire = await signedRequest<LeaseResponse>(
      h.url,
      borrower,
      "POST",
      "/v1/tasks/lease",
      {
        timestampMs: fakeNow,
        overrideOrigin: "https://tb.example.com",
        body: { mode: "read-only", estimated_bytes: 64 },
      },
    );
    assert.equal(leasedToExpire.status, 200);

    fakeNow += 40_000;
    const reapSummary = await h.server.reapNow(fakeNow);
    assert.equal(reapSummary.expiredLeases, 1);
    assert.equal(reapSummary.closedGates, 1);
    assert.equal(reapSummary.deletedBlobs, 1);
    assert.equal(fs.existsSync(blobDiskPath), false);

    // Test CLI members + members revoke on this populated DB
    const cliEntry = path.resolve(import.meta.dirname, "../src/cli.js");
    const membersOut = await execFileAsync(process.execPath, [
      cliEntry,
      "members",
      "--db",
      h.dbPath,
    ]);
    assert.match(membersOut.stdout, /@lender/);
    assert.match(membersOut.stdout, /@borrower/);

    const revokeCliOut = await execFileAsync(process.execPath, [
      cliEntry,
      "members",
      "revoke",
      "lender",
      "--db",
      h.dbPath,
    ]);
    assert.match(revokeCliOut.stdout, /Revoked @lender/);

    await borrowerWs.close();
  });

  it("11. Enforces mandatory ciphertext, cached <= input, self-lease block, idle heartbeat scoping, and UPLOADED reaper", async () => {
    let fakeNow = Date.now();
    const h = await createTempHarness({
      now: () => fakeNow,
      leaseWindowMs: 60_000,
      uploadedClaimTimeoutMs: 15_000,
      heartbeatMissTimeoutMs: 30_000,
    });
    cleanups.push(h.cleanup);

    const lender = makeTestPeer("lender");
    const borrower = makeTestPeer("borrower");
    await joinPeer(h.url, createInvite(h.server.db).token, lender);
    await joinPeer(h.url, createInvite(h.server.db).token, borrower);

    const lenderWs = await connectAuthenticatedWs(h.url, lender);
    const borrowerWs = await connectAuthenticatedWs(h.url, borrower);

    await signedRequest(h.url, lender, "POST", "/v1/gates/open", {
      timestampMs: fakeNow,
      body: { allow_write: false, max_tasks: 5, max_tokens: 50_000, expires_at: fakeNow + 600_000 },
    });

    // Self-lease rejected
    const selfLease = await signedRequest<{ error: { code: string } }>(
      h.url,
      lender,
      "POST",
      "/v1/tasks/lease",
      { timestampMs: fakeNow, body: { mode: "read-only", target_peer: "lender", estimated_bytes: 64 } },
    );
    assert.equal(selfLease.status, 409);
    assert.equal(selfLease.data.error.code, "SELF_LEASE_FORBIDDEN");

    // 11a. Unclaimed UPLOADED turn is reaped after uploadedClaimTimeoutMs and frees gate slot
    const leaseUnclaimed = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      timestampMs: fakeNow,
      body: { mode: "read-only", estimated_bytes: 128 },
    });
    assert.equal(leaseUnclaimed.status, 200);

    await signedRequest(h.url, borrower, "POST", `/v1/tasks/${leaseUnclaimed.data.task_id}/turns/1/request`, {
      timestampMs: fakeNow,
      body: Buffer.from("req-unclaimed", "utf8"),
      extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(leaseUnclaimed.data.lease_epoch) },
    });

    fakeNow += 20_000;
    const reapUploaded = await h.server.reapNow(fakeNow);
    assert.equal(reapUploaded.expiredUploads, 1);

    const detailAfterUploadExpire = await signedRequest<TaskDetailResponse>(
      h.url,
      borrower,
      "GET",
      `/v1/tasks/${leaseUnclaimed.data.task_id}`,
      { timestampMs: fakeNow },
    );
    assert.equal(detailAfterUploadExpire.data.turns[0]!.status, "EXPIRED");
    assert.equal(detailAfterUploadExpire.data.turns[0]!.error_code, "LENDER_UNRESPONSIVE");

    // 11b. Re-open/keep gate healthy, start new turn, verify idle WS heartbeat does NOT keep APPROVED turn alive,
    // plus result validation rejects missing ciphertext on succeeded or cached > input.
    await signedRequest(h.url, lender, "POST", "/v1/gates/open", {
      timestampMs: fakeNow,
      body: { allow_write: false, max_tasks: 5, max_tokens: 50_000, expires_at: fakeNow + 600_000 },
    });
    const leaseApproved = await signedRequest<LeaseResponse>(h.url, borrower, "POST", "/v1/tasks/lease", {
      timestampMs: fakeNow,
      body: { mode: "read-only", estimated_bytes: 128 },
    });
    assert.equal(leaseApproved.status, 200);
    await signedRequest(h.url, borrower, "POST", `/v1/tasks/${leaseApproved.data.task_id}/turns/1/request`, {
      timestampMs: fakeNow,
      body: Buffer.from("req-hb", "utf8"),
      extraHeaders: { [TB_LEASE_EPOCH_HEADER]: String(leaseApproved.data.lease_epoch) },
    });
    await signedRequest(h.url, lender, "POST", `/v1/tasks/${leaseApproved.data.task_id}/turns/1/pending-review`, {
      timestampMs: fakeNow,
      body: { lease_epoch: leaseApproved.data.lease_epoch },
    });
    await signedRequest(h.url, lender, "POST", `/v1/tasks/${leaseApproved.data.task_id}/turns/1/decision`, {
      timestampMs: fakeNow,
      body: { decision: "approve", lease_epoch: leaseApproved.data.lease_epoch },
    });

    // Reject succeeded without encrypted_blob_b64 and cached > input
    const noBlobRes = await signedRequest<{ error: { code: string } }>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseApproved.data.task_id}/turns/1/result`,
      {
        timestampMs: fakeNow,
        body: {
          lease_epoch: leaseApproved.data.lease_epoch,
          status: "succeeded",
          usage: { input_tokens: 100, cached_input_tokens: 10, output_tokens: 20 },
          duration_ms: 100,
        },
      },
    );
    assert.equal(noBlobRes.status, 400);
    assert.equal(noBlobRes.data.error.code, "INVALID_REQUEST");

    const badCachedRes = await signedRequest<{ error: { code: string } }>(
      h.url,
      lender,
      "POST",
      `/v1/tasks/${leaseApproved.data.task_id}/turns/1/result`,
      {
        timestampMs: fakeNow,
        body: {
          lease_epoch: leaseApproved.data.lease_epoch,
          status: "succeeded",
          usage: { input_tokens: 50, cached_input_tokens: 100, output_tokens: 20 },
          duration_ms: 100,
          encrypted_blob_b64: Buffer.from("res-bad-cache", "utf8").toString("base64"),
        },
      },
    );
    assert.equal(badCachedRes.status, 400);
    assert.equal(badCachedRes.data.error.code, "INVALID_REQUEST");

    // Advance past heartbeatMissTimeoutMs while sending an IDLE heartbeat (no task_id/turn_index/lease_epoch)
    fakeNow += 35_000;
    lenderWs.ws.send(JSON.stringify({ type: "HEARTBEAT", ts: fakeNow }));
    await lenderWs.waitForFrame((f) => f.type === "HEARTBEAT");

    const reapIdleHb = await h.server.reapNow(fakeNow);
    assert.equal(reapIdleHb.interruptedRuns, 1);

    await lenderWs.close();
    await borrowerWs.close();
  });
});
