import {
  createCipheriv,
  createDecipheriv,
  createHash,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { canonicalJson } from "./canonical.js";
import { packSignedBlobFrame, unpackAndVerifyBlobFrame } from "./envelope.js";
import {
  derivePeerId,
  parsePkcs8PrivateKey,
  parseSpkiPublicKey,
  type IdentityKeys,
} from "./identity.js";

const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const CEK_BYTES = 32;

export type BlobDirection = "request" | "result";
export type TaskMode = "read-only" | "workspace-write";

export interface BlobAad {
  v: 1;
  task_id: string;
  turn_index: number;
  lease_epoch: number;
  direction: BlobDirection;
  sender_peer_id: string;
  recipient_peer_id: string;
  mode: TaskMode;
  eph_pub: string;
}

export interface EncryptBlobParams {
  plaintext: Uint8Array;
  taskId: string;
  turnIndex: number;
  leaseEpoch: number;
  direction: BlobDirection;
  mode: TaskMode;
  sender: IdentityKeys;
  recipient: {
    peerId: string;
    encPub: string;
  };
}

export interface DecryptBlobParams {
  frame: Uint8Array;
  expectedTaskId: string;
  expectedTurnIndex: number;
  expectedLeaseEpoch: number;
  expectedDirection: BlobDirection;
  expectedMode?: TaskMode;
  expectedSender: {
    peerId: string;
    signPub: string;
  };
  recipient: IdentityKeys;
}

export interface DecryptedBlobResult {
  aad: BlobAad;
  plaintext: Buffer;
}

function assertNonEmptyNoNul(value: string, label: string): void {
  if (typeof value !== "string" || value.length === 0 || value.includes("\0")) {
    throw new Error(`Invalid ${label}`);
  }
}

function assertSafeNonNegativeInt(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid ${label}: expected non-negative safe integer`);
  }
}

function assertValidMode(value: unknown): asserts value is TaskMode {
  if (value !== "read-only" && value !== "workspace-write") {
    throw new Error(`Invalid task mode: ${String(value)}`);
  }
}

function assertValidDirection(value: unknown): asserts value is BlobDirection {
  if (value !== "request" && value !== "result") {
    throw new Error(`Invalid blob direction: ${String(value)}`);
  }
}

function deriveSalt(
  taskId: string,
  turnIndex: number,
  leaseEpoch: number,
  direction: BlobDirection,
): Buffer {
  return createHash("sha256")
    .update(Buffer.from(`tb-salt-v1\0${taskId}\0${turnIndex}\0${leaseEpoch}\0${direction}`, "utf8"))
    .digest();
}

function deriveInfo(
  senderPeerId: string,
  recipientPeerId: string,
  direction: BlobDirection,
): Buffer {
  return Buffer.from(
    `token-bank-e2ee-v1\0${senderPeerId}\0${recipientPeerId}\0${direction}`,
    "utf8",
  );
}

function assertNonZeroSharedSecret(shared: Buffer): void {
  let acc = 0;
  for (let i = 0; i < shared.length; i += 1) {
    acc |= shared[i] ?? 0;
  }
  if (acc === 0) {
    throw new Error("Invalid X25519 key agreement: all-zero shared secret");
  }
}

function parseAndValidateAad(
  aadBytes: Buffer,
  expected: {
    taskId: string;
    turnIndex: number;
    leaseEpoch: number;
    direction: BlobDirection;
    mode?: TaskMode;
    senderPeerId: string;
    recipientPeerId: string;
  },
): BlobAad {
  const aadText = aadBytes.toString("utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(aadText);
  } catch (err) {
    throw new Error(
      `Invalid AAD JSON: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("AAD must be a JSON object");
  }

  const obj = parsed as Record<string, unknown>;
  const expectedKeys = [
    "v",
    "task_id",
    "turn_index",
    "lease_epoch",
    "direction",
    "sender_peer_id",
    "recipient_peer_id",
    "mode",
    "eph_pub",
  ];
  const actualKeys = Object.keys(obj);
  if (
    actualKeys.length !== expectedKeys.length ||
    !expectedKeys.every((key) => Object.prototype.hasOwnProperty.call(obj, key))
  ) {
    throw new Error("AAD contains unexpected or missing fields");
  }

  if (obj.v !== 1) {
    throw new Error(`Unsupported blob AAD version: ${String(obj.v)}`);
  }
  if (typeof obj.task_id !== "string" || obj.task_id !== expected.taskId) {
    throw new Error("Blob AAD task_id mismatch");
  }
  if (typeof obj.turn_index !== "number" || obj.turn_index !== expected.turnIndex) {
    throw new Error("Blob AAD turn_index mismatch");
  }
  if (typeof obj.lease_epoch !== "number" || obj.lease_epoch !== expected.leaseEpoch) {
    throw new Error("Blob AAD lease_epoch mismatch");
  }
  if (
    (obj.direction !== "request" && obj.direction !== "result") ||
    obj.direction !== expected.direction
  ) {
    throw new Error("Blob AAD direction mismatch");
  }
  if (typeof obj.sender_peer_id !== "string" || obj.sender_peer_id !== expected.senderPeerId) {
    throw new Error("Blob AAD sender_peer_id mismatch");
  }
  if (
    typeof obj.recipient_peer_id !== "string" ||
    obj.recipient_peer_id !== expected.recipientPeerId
  ) {
    throw new Error("Blob AAD recipient_peer_id mismatch");
  }
  if (obj.mode !== "read-only" && obj.mode !== "workspace-write") {
    throw new Error(`Invalid blob AAD mode: ${String(obj.mode)}`);
  }
  if (expected.mode !== undefined && obj.mode !== expected.mode) {
    throw new Error(`Blob AAD mode mismatch: expected ${expected.mode}, got ${obj.mode}`);
  }
  if (typeof obj.eph_pub !== "string" || obj.eph_pub.length === 0) {
    throw new Error("Invalid blob AAD eph_pub");
  }

  const typedAad: BlobAad = {
    v: 1,
    task_id: obj.task_id,
    turn_index: obj.turn_index,
    lease_epoch: obj.lease_epoch,
    direction: obj.direction,
    sender_peer_id: obj.sender_peer_id,
    recipient_peer_id: obj.recipient_peer_id,
    mode: obj.mode,
    eph_pub: obj.eph_pub,
  };

  if (canonicalJson(typedAad) !== aadText) {
    throw new Error("Blob AAD is not in canonical RFC 8785 JSON form");
  }

  return typedAad;
}

/**
 * Encrypts a turn payload using an ephemeral X25519 keypair, HKDF-SHA256, and AES-256-GCM,
 * then signs and wraps it in a tb-blob-v1 binary frame with the sender's Ed25519 key.
 */
export function encryptBlobPayload(params: EncryptBlobParams): Buffer {
  assertNonEmptyNoNul(params.taskId, "taskId");
  assertSafeNonNegativeInt(params.turnIndex, "turnIndex");
  assertSafeNonNegativeInt(params.leaseEpoch, "leaseEpoch");
  assertValidDirection(params.direction);
  assertValidMode(params.mode);
  assertNonEmptyNoNul(params.sender.peerId, "sender.peerId");
  assertNonEmptyNoNul(params.recipient.peerId, "recipient.peerId");

  if (derivePeerId(params.sender.signPub) !== params.sender.peerId) {
    throw new Error("Sender peerId does not match sender.signPub");
  }

  const { key: recipientEncPubKey } = parseSpkiPublicKey(
    params.recipient.encPub,
    "x25519",
    "recipient.encPub",
  );
  const ephemeral = generateKeyPairSync("x25519");
  const ephPub = ephemeral.publicKey.export({ format: "der", type: "spki" }).toString("base64url");

  let shared: Buffer | undefined;
  let cek: Buffer | undefined;

  try {
    shared = diffieHellman({
      privateKey: ephemeral.privateKey,
      publicKey: recipientEncPubKey,
    });
    assertNonZeroSharedSecret(shared);

    const salt = deriveSalt(params.taskId, params.turnIndex, params.leaseEpoch, params.direction);
    const info = deriveInfo(params.sender.peerId, params.recipient.peerId, params.direction);
    cek = Buffer.from(hkdfSync("sha256", shared, salt, info, CEK_BYTES));

    const iv = randomBytes(AES_GCM_IV_BYTES);
    const aad: BlobAad = {
      v: 1,
      task_id: params.taskId,
      turn_index: params.turnIndex,
      lease_epoch: params.leaseEpoch,
      direction: params.direction,
      sender_peer_id: params.sender.peerId,
      recipient_peer_id: params.recipient.peerId,
      mode: params.mode,
      eph_pub: ephPub,
    };
    const aadBytes = Buffer.from(canonicalJson(aad), "utf8");

    const cipher = createCipheriv("aes-256-gcm", cek, iv);
    cipher.setAAD(aadBytes);
    const ciphertext = Buffer.concat([cipher.update(params.plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();

    return packSignedBlobFrame({ aadBytes, iv, ciphertext, authTag }, params.sender.signPriv);
  } finally {
    if (shared !== undefined) {
      shared.fill(0);
    }
    if (cek !== undefined) {
      cek.fill(0);
    }
  }
}

/**
 * Verifies the Ed25519 sender signature and all AAD metadata invariants BEFORE performing
 * X25519 ECDH, HKDF-SHA256 key derivation, or AES-256-GCM decryption.
 */
export function decryptAndVerifyBlobPayload(params: DecryptBlobParams): DecryptedBlobResult {
  assertNonEmptyNoNul(params.expectedTaskId, "expectedTaskId");
  assertSafeNonNegativeInt(params.expectedTurnIndex, "expectedTurnIndex");
  assertSafeNonNegativeInt(params.expectedLeaseEpoch, "expectedLeaseEpoch");
  assertValidDirection(params.expectedDirection);
  if (params.expectedMode !== undefined) {
    assertValidMode(params.expectedMode);
  }
  assertNonEmptyNoNul(params.expectedSender.peerId, "expectedSender.peerId");
  assertNonEmptyNoNul(params.recipient.peerId, "recipient.peerId");

  if (derivePeerId(params.expectedSender.signPub) !== params.expectedSender.peerId) {
    throw new Error("Expected sender peerId does not match expectedSender.signPub");
  }
  if (derivePeerId(params.recipient.signPub) !== params.recipient.peerId) {
    throw new Error("Recipient peerId does not match recipient.signPub");
  }

  // Step 1: Verify Ed25519 signature over the frame before inspecting/decrypting payload.
  const { aadBytes, iv, ciphertext, authTag } = unpackAndVerifyBlobFrame(
    params.frame,
    params.expectedSender.signPub,
  );

  // Step 2: Validate AAD and AEAD parameter lengths before deriving shared secret or decrypting.
  if (iv.length !== AES_GCM_IV_BYTES) {
    throw new Error(`Invalid AES-GCM IV length: expected ${AES_GCM_IV_BYTES}, got ${iv.length}`);
  }
  if (authTag.length !== AES_GCM_TAG_BYTES) {
    throw new Error(
      `Invalid AES-GCM authTag length: expected ${AES_GCM_TAG_BYTES}, got ${authTag.length}`,
    );
  }

  const aad = parseAndValidateAad(aadBytes, {
    taskId: params.expectedTaskId,
    turnIndex: params.expectedTurnIndex,
    leaseEpoch: params.expectedLeaseEpoch,
    direction: params.expectedDirection,
    mode: params.expectedMode,
    senderPeerId: params.expectedSender.peerId,
    recipientPeerId: params.recipient.peerId,
  });

  // Step 3: Derive shared secret, CEK, and decrypt AES-256-GCM payload.
  const { key: ephPubKey } = parseSpkiPublicKey(aad.eph_pub, "x25519", "aad.eph_pub");
  const { key: recipientEncPrivKey } = parsePkcs8PrivateKey(
    params.recipient.encPriv,
    "x25519",
    "recipient.encPriv",
  );

  let shared: Buffer | undefined;
  let cek: Buffer | undefined;

  try {
    shared = diffieHellman({
      privateKey: recipientEncPrivKey,
      publicKey: ephPubKey,
    });
    assertNonZeroSharedSecret(shared);

    const salt = deriveSalt(aad.task_id, aad.turn_index, aad.lease_epoch, aad.direction);
    const info = deriveInfo(aad.sender_peer_id, aad.recipient_peer_id, aad.direction);
    cek = Buffer.from(hkdfSync("sha256", shared, salt, info, CEK_BYTES));

    const decipher = createDecipheriv("aes-256-gcm", cek, iv);
    decipher.setAuthTag(authTag);
    decipher.setAAD(aadBytes);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return { aad, plaintext };
  } finally {
    if (shared !== undefined) {
      shared.fill(0);
    }
    if (cek !== undefined) {
      cek.fill(0);
    }
  }
}
