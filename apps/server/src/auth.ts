import { createHash, randomBytes } from "node:crypto";
import type { IncomingMessage } from "node:http";
import type { DatabaseSync } from "node:sqlite";
import {
  derivePeerId,
  verifyHttpRequestSignature,
  verifyKeyBinding,
  verifyWsChallengeSignature,
} from "@token-bank/crypto";
import {
  JoinRequestSchema,
  PeerIdSchema,
  PROTOCOL_LIMITS,
  TB_AUTH_HEADERS,
  type JoinRequest,
  normalizeHandle,
} from "@token-bank/protocol";
import {
  getInviteByTokenHash,
  getMemberByHandle,
  getMemberByPeerId,
  listInvites,
  runImmediateTx,
  type InviteRow,
  type MemberRow,
} from "./db.js";
import { HttpError } from "./errors.js";

const DEFAULT_INVITE_TTL_MS = 24 * 60 * 60 * 1000;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,128}$/;

export interface CreatedInvite {
  invite_id: string;
  token: string;
  label: string | null;
  expires_at: number;
  created_at: number;
}

export function hashInviteToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

/**
 * Parses human durations such as `30s`, `15m`, `24h`, `7d` into milliseconds.
 */
export function parseDurationMs(raw: string): number {
  const trimmed = raw.trim();
  const match = /^(\d+)(ms|s|m|h|d)?$/i.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid duration: "${raw}"`);
  }
  const amount = Number(match[1]);
  const unit = (match[2] ?? "s").toLowerCase();
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    throw new Error(`Duration must be a positive integer: "${raw}"`);
  }
  switch (unit) {
    case "ms":
      return amount;
    case "s":
      return amount * 1000;
    case "m":
      return amount * 60 * 1000;
    case "h":
      return amount * 60 * 60 * 1000;
    case "d":
      return amount * 24 * 60 * 60 * 1000;
    default:
      throw new Error(`Unsupported duration unit: "${unit}"`);
  }
}

export function createInvite(
  db: DatabaseSync,
  opts?: { label?: string; ttlMs?: number; now?: number },
): CreatedInvite {
  const now = opts?.now ?? Date.now();
  const ttlMs = opts?.ttlMs ?? DEFAULT_INVITE_TTL_MS;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new Error("Invite TTL must be positive");
  }
  const inviteId = `inv_${randomBytes(8).toString("hex")}`;
  const token = `tb_inv_${randomBytes(24).toString("base64url")}`;
  const tokenHash = hashInviteToken(token);
  const expiresAt = now + ttlMs;
  const label = opts?.label?.trim() ? opts.label.trim() : null;

  db.prepare(
    `INSERT INTO invites (
      invite_id, token_hash, label, expires_at, created_at
    ) VALUES (?, ?, ?, ?, ?)`,
  ).run(inviteId, tokenHash, label, expiresAt, now);

  return {
    invite_id: inviteId,
    token,
    label,
    expires_at: expiresAt,
    created_at: now,
  };
}

export function getInvitesList(
  db: DatabaseSync,
  opts?: { includeAll?: boolean; now?: number },
): InviteRow[] {
  return listInvites(db, opts);
}

export function revokeInvite(
  db: DatabaseSync,
  inviteId: string,
  now: number = Date.now(),
): InviteRow | null {
  return runImmediateTx(db, () => {
    const existing = db
      .prepare("SELECT * FROM invites WHERE invite_id = ?")
      .get(inviteId) as InviteRow | undefined;
    if (!existing) {
      return null;
    }
    if (existing.redeemed_at !== null) {
      throw new HttpError(409, "INVITE_ALREADY_REDEEMED", "Cannot revoke an already redeemed invite");
    }
    if (existing.revoked_at === null) {
      db.prepare("UPDATE invites SET revoked_at = ? WHERE invite_id = ?").run(now, inviteId);
    }
    return db
      .prepare("SELECT * FROM invites WHERE invite_id = ?")
      .get(inviteId) as unknown as InviteRow;
  });
}

/**
 * Atomically verifies an invite token and key-binding signature, redeems the invite,
 * and registers the new active member.
 */
export function redeemInviteAndRegisterMember(
  db: DatabaseSync,
  rawBody: unknown,
  now: number = Date.now(),
): MemberRow {
  const parsed = JoinRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    throw new HttpError(400, "INVALID_REQUEST", parsed.error.issues[0]?.message ?? "Invalid join body");
  }
  const req: JoinRequest = parsed.data;
  const normalizedHandle = normalizeHandle(req.handle);

  let derivedPeerId: string;
  try {
    derivedPeerId = derivePeerId(req.sign_pub);
  } catch (err) {
    throw new HttpError(
      400,
      "INVALID_PUBLIC_KEY",
      err instanceof Error ? err.message : "Invalid Ed25519 sign_pub",
    );
  }

  if (derivedPeerId !== req.peer_id) {
    throw new HttpError(400, "PEER_ID_MISMATCH", "peer_id does not match derived sign_pub hash");
  }

  const keyBindResult = verifyKeyBinding({
    peerId: req.peer_id,
    signPub: req.sign_pub,
    encPub: req.enc_pub,
    keyBindSig: req.key_bind_sig,
  });
  if (!keyBindResult.valid) {
    throw new HttpError(
      400,
      "INVALID_KEY_BINDING",
      keyBindResult.reason ?? "Key binding signature verification failed",
    );
  }

  const tokenHash = hashInviteToken(req.invite_token);

  return runImmediateTx(db, () => {
    const invite = getInviteByTokenHash(db, tokenHash);
    if (!invite) {
      throw new HttpError(401, "INVALID_INVITE", "Invite token is invalid");
    }
    if (invite.revoked_at !== null) {
      throw new HttpError(403, "INVITE_REVOKED", "Invite token has been revoked");
    }
    if (invite.redeemed_at !== null) {
      throw new HttpError(409, "INVITE_ALREADY_REDEEMED", "Invite token has already been used");
    }
    if (invite.expires_at <= now) {
      throw new HttpError(403, "INVITE_EXPIRED", "Invite token has expired");
    }

    if (getMemberByPeerId(db, req.peer_id)) {
      throw new HttpError(409, "PEER_ALREADY_EXISTS", "Peer ID is already registered");
    }
    if (getMemberByHandle(db, normalizedHandle)) {
      throw new HttpError(409, "HANDLE_TAKEN", `Handle "${normalizedHandle}" is already registered`);
    }

    const redeemRes = db
      .prepare(
        `UPDATE invites
         SET redeemed_by = ?, redeemed_at = ?
         WHERE invite_id = ? AND redeemed_at IS NULL AND revoked_at IS NULL AND expires_at > ?`,
      )
      .run(req.peer_id, now, invite.invite_id, now);
    if (redeemRes.changes !== 1) {
      throw new HttpError(409, "INVITE_ALREADY_REDEEMED", "Invite token could not be redeemed");
    }

    db.prepare(
      `INSERT INTO members (
        peer_id, handle, sign_pub, enc_pub, key_bind_sig, status, created_at
      ) VALUES (?, ?, ?, ?, ?, 'active', ?)`,
    ).run(req.peer_id, normalizedHandle, req.sign_pub, req.enc_pub, req.key_bind_sig, now);

    return getMemberByPeerId(db, req.peer_id)!;
  });
}

/**
 * In-memory replay cache mapping `${peerId}:${nonce}` -> `expiresAt` (epoch ms).
 */
export class NonceReplayCache {
  private readonly entries = new Map<string, number>();

  hasValid(peerId: string, nonce: string, now: number): boolean {
    const key = `${peerId}:${nonce}`;
    const expiresAt = this.entries.get(key);
    if (expiresAt === undefined) {
      return false;
    }
    if (expiresAt <= now) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  record(peerId: string, nonce: string, expiresAt: number, now: number): void {
    this.entries.set(`${peerId}:${nonce}`, expiresAt);
    if (this.entries.size > 4096) {
      this.prune(now);
    }
  }

  prune(now: number): number {
    let removed = 0;
    for (const [key, exp] of this.entries) {
      if (exp <= now) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  get size(): number {
    return this.entries.size;
  }
}

function readSingleHeader(req: IncomingMessage, name: string): string | null {
  const value = req.headers[name];
  if (typeof value === "string") {
    return value.trim();
  }
  if (Array.isArray(value) && value.length === 1 && typeof value[0] === "string") {
    return value[0].trim();
  }
  return null;
}

/**
 * Resolves the expected signed HTTP origin for this request.
 *
 * Clients sign `new URL(requestUrl).origin` (for example `http://127.0.0.1:8443`
 * in direct local HTTP or `https://tb.example.com` behind TLS termination).
 * - If `--public-origin` (`publicOrigin`) is configured on the coordinator, that
 *   exact normalized origin is used as the authoritative expected origin.
 * - Otherwise, the coordinator reconstructs `${proto}://${req.headers.host}`,
 *   honoring the first `x-forwarded-proto` value when it is `http` or `https`
 *   (defaulting to `http`).
 */
export function resolveExpectedOrigin(
  req: IncomingMessage,
  publicOrigin?: string | null,
): string {
  if (publicOrigin) {
    return new URL(publicOrigin).origin;
  }
  const host = readSingleHeader(req, "host");
  if (!host) {
    throw new HttpError(400, "MISSING_HOST", "Host header is required when public-origin is unset");
  }
  const rawForwardedProto = readSingleHeader(req, "x-forwarded-proto");
  const firstProto = rawForwardedProto?.split(",")[0]?.trim().toLowerCase();
  const proto = firstProto === "https" || firstProto === "http" ? firstProto : "http";
  return `${proto}://${host}`;
}

export function extractPathAndQuery(req: IncomingMessage): string {
  const raw = req.url ?? "/";
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    const parsed = new URL(raw);
    return `${parsed.pathname}${parsed.search}`;
  }
  return raw;
}

export interface HttpAuthContext {
  db: DatabaseSync;
  nonceCache: NonceReplayCache;
  publicOrigin?: string | null;
  clockSkewMs?: number;
  now?: () => number;
}

/**
 * Verifies Ed25519 request headers (`x-tb-peer`, `x-tb-timestamp`, `x-tb-nonce`,
 * `x-tb-signature`), enforces clock skew (`<= 60s`), prevents nonce replay, and
 * ensures the member exists and is `active`.
 */
export function authenticateHttpRequest(
  ctx: HttpAuthContext,
  req: IncomingMessage,
  rawBody: Buffer,
): MemberRow {
  const now = ctx.now ? ctx.now() : Date.now();
  const skewMs = ctx.clockSkewMs ?? PROTOCOL_LIMITS.httpClockSkewSec * 1000;

  const peerHeader = readSingleHeader(req, TB_AUTH_HEADERS.peer);
  const tsHeader = readSingleHeader(req, TB_AUTH_HEADERS.timestamp);
  const nonceHeader = readSingleHeader(req, TB_AUTH_HEADERS.nonce);
  const sigHeader = readSingleHeader(req, TB_AUTH_HEADERS.signature);

  if (!peerHeader || !tsHeader || !nonceHeader || !sigHeader) {
    throw new HttpError(401, "MISSING_AUTH_HEADERS", "Missing required X-TB-* authentication headers");
  }

  const peerParsed = PeerIdSchema.safeParse(peerHeader);
  if (!peerParsed.success) {
    throw new HttpError(401, "INVALID_PEER_ID", "Invalid x-tb-peer header");
  }
  const peerId = peerParsed.data;

  if (!/^\d+$/.test(tsHeader)) {
    throw new HttpError(401, "INVALID_TIMESTAMP", "Invalid x-tb-timestamp header");
  }
  const timestamp = Number(tsHeader);
  if (!Number.isSafeInteger(timestamp)) {
    throw new HttpError(401, "INVALID_TIMESTAMP", "Timestamp out of safe integer range");
  }

  if (Math.abs(now - timestamp) > skewMs) {
    throw new HttpError(401, "TIMESTAMP_SKEW", "Request timestamp exceeds allowed clock skew");
  }

  if (!NONCE_PATTERN.test(nonceHeader)) {
    throw new HttpError(401, "INVALID_NONCE", "Invalid x-tb-nonce header");
  }

  if (ctx.nonceCache.hasValid(peerId, nonceHeader, now)) {
    throw new HttpError(401, "NONCE_REPLAYED", "Request nonce has already been used");
  }

  const member = getMemberByPeerId(ctx.db, peerId);
  if (!member) {
    throw new HttpError(401, "UNKNOWN_PEER", "Unknown peer_id");
  }
  if (member.status !== "active") {
    throw new HttpError(403, "MEMBER_REVOKED", "Member access has been revoked");
  }

  const method = (req.method ?? "GET").toUpperCase();
  const pathWithQuery = extractPathAndQuery(req);
  const origin = resolveExpectedOrigin(req, ctx.publicOrigin);

  const valid = verifyHttpRequestSignature({
    method,
    pathWithQuery,
    origin,
    timestampMs: timestamp,
    nonce: nonceHeader,
    body: rawBody,
    signature: sigHeader,
    signPub: member.sign_pub,
  });

  if (!valid) {
    throw new HttpError(401, "INVALID_SIGNATURE", "Ed25519 HTTP signature verification failed");
  }

  ctx.nonceCache.record(peerId, nonceHeader, now + skewMs * 2, now);
  return member;
}

/**
 * Verifies WebSocket `AUTH` challenge response signature and returns the active member.
 */
export function authenticateWsChallenge(
  db: DatabaseSync,
  params: { peer_id: string; nonce: string; expectedNonce: string; signature: string },
): MemberRow {
  if (params.nonce !== params.expectedNonce) {
    throw new HttpError(401, "CHALLENGE_MISMATCH", "Challenge nonce does not match issued nonce");
  }
  const member = getMemberByPeerId(db, params.peer_id);
  if (!member) {
    throw new HttpError(401, "UNKNOWN_PEER", "Unknown peer_id");
  }
  if (member.status !== "active") {
    throw new HttpError(403, "MEMBER_REVOKED", "Member access has been revoked");
  }
  const valid = verifyWsChallengeSignature({
    peerId: params.peer_id,
    challengeHex: params.nonce,
    signature: params.signature,
    signPub: member.sign_pub,
  });
  if (!valid) {
    throw new HttpError(401, "INVALID_SIGNATURE", "WebSocket challenge signature verification failed");
  }
  return member;
}
