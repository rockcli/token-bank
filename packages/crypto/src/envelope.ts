import { createHash, sign, verify } from "node:crypto";
import { decodeBase64Url, parsePkcs8PrivateKey, parseSpkiPublicKey } from "./identity.js";

const BLOB_FRAME_MAGIC = Buffer.from("tb-blob-v1\0", "utf8"); // 11 bytes
const BLOB_SIG_PREFIX = Buffer.from("tb-blob-sig-v1\0", "utf8");
const WS_AUTH_PREFIX = "tb-ws-auth-v1\0";
const ED25519_SIG_BYTES = 64;
const MAX_AAD_BYTES = 1024 * 1024;
const MAX_IV_BYTES = 64;
const MAX_TAG_BYTES = 64;
const MAX_CIPHERTEXT_BYTES = 256 * 1024 * 1024;

export interface HttpRequestSignatureParams {
  method: string;
  pathWithQuery: string;
  origin: string;
  timestampMs: number;
  nonce: string;
  body: Uint8Array | string;
  signPriv: string;
}

export interface HttpRequestVerifyParams {
  method: string;
  pathWithQuery: string;
  origin: string;
  timestampMs: number;
  nonce: string;
  body: Uint8Array | string;
  signature: string;
  signPub: string;
}

export interface WsChallengeSignatureParams {
  peerId: string;
  challengeHex: string;
  signPriv: string;
}

export interface WsChallengeVerifyParams {
  peerId: string;
  challengeHex: string;
  signature: string;
  signPub: string;
}

export interface BlobFrameParts {
  aadBytes: Buffer;
  iv: Buffer;
  ciphertext: Buffer;
  authTag: Buffer;
}

function hasHttpControlChars(value: string): boolean {
  return value.includes("\n") || value.includes("\r") || value.includes("\0");
}

function toBufferView(data: Uint8Array): Buffer {
  if (Buffer.isBuffer(data)) {
    return data;
  }
  return Buffer.from(data.buffer, data.byteOffset, data.byteLength);
}

function sha256Hex(body: Uint8Array | string): string {
  const bytes = typeof body === "string" ? Buffer.from(body, "utf8") : toBufferView(body);
  return createHash("sha256").update(bytes).digest("hex");
}

function buildHttpSigningPayload(params: {
  method: string;
  pathWithQuery: string;
  origin: string;
  timestampMs: number;
  nonce: string;
  body: Uint8Array | string;
}): Buffer {
  if (!Number.isFinite(params.timestampMs)) {
    throw new Error("HTTP signature timestampMs must be a finite number");
  }
  if (
    hasHttpControlChars(params.method) ||
    hasHttpControlChars(params.pathWithQuery) ||
    hasHttpControlChars(params.origin) ||
    hasHttpControlChars(params.nonce)
  ) {
    throw new Error("HTTP signature fields must not contain CR, LF, or NUL");
  }

  const canonical =
    `${params.method.toUpperCase()}\n` +
    `${params.pathWithQuery}\n` +
    `${params.origin}\n` +
    `${String(params.timestampMs)}\n` +
    `${params.nonce}\n` +
    `${sha256Hex(params.body)}`;
  return Buffer.from(canonical, "utf8");
}

function buildWsChallengePayload(peerId: string, challengeHex: string): Buffer {
  if (peerId.includes("\0") || challengeHex.includes("\0")) {
    throw new Error("WebSocket auth challenge fields must not contain NUL");
  }
  return Buffer.from(`${WS_AUTH_PREFIX}${peerId}\0${challengeHex}`, "utf8");
}

/**
 * Signs an authenticated Token Bank HTTP request using Ed25519 over the canonical request envelope.
 */
export function signHttpRequest(params: HttpRequestSignatureParams): string {
  const payload = buildHttpSigningPayload(params);
  const { key: signPrivKey } = parsePkcs8PrivateKey(params.signPriv, "ed25519", "signPriv");
  return sign(null, payload, signPrivKey).toString("base64url");
}

/**
 * Verifies an Ed25519 signature over a Token Bank HTTP request envelope.
 */
export function verifyHttpRequestSignature(params: HttpRequestVerifyParams): boolean {
  try {
    const payload = buildHttpSigningPayload(params);
    const { key: signPubKey } = parseSpkiPublicKey(params.signPub, "ed25519", "signPub");
    const sigBytes = decodeBase64Url(params.signature, "signature");
    if (sigBytes.length !== ED25519_SIG_BYTES) {
      return false;
    }
    return verify(null, payload, signPubKey, sigBytes);
  } catch {
    return false;
  }
}

/**
 * Signs a coordinator WebSocket authentication challenge with Ed25519.
 */
export function signWsChallenge(params: WsChallengeSignatureParams): string {
  const payload = buildWsChallengePayload(params.peerId, params.challengeHex);
  const { key: signPrivKey } = parsePkcs8PrivateKey(params.signPriv, "ed25519", "signPriv");
  return sign(null, payload, signPrivKey).toString("base64url");
}

/**
 * Verifies an Ed25519 signature over a coordinator WebSocket authentication challenge.
 */
export function verifyWsChallengeSignature(params: WsChallengeVerifyParams): boolean {
  try {
    const payload = buildWsChallengePayload(params.peerId, params.challengeHex);
    const { key: signPubKey } = parseSpkiPublicKey(params.signPub, "ed25519", "signPub");
    const sigBytes = decodeBase64Url(params.signature, "signature");
    if (sigBytes.length !== ED25519_SIG_BYTES) {
      return false;
    }
    return verify(null, payload, signPubKey, sigBytes);
  } catch {
    return false;
  }
}

function writeLengthPrefixedChunk(target: Buffer, offset: number, chunk: Buffer): number {
  target.writeUInt32BE(chunk.length, offset);
  chunk.copy(target, offset + 4);
  return offset + 4 + chunk.length;
}

function readLengthPrefixedChunk(
  buf: Buffer,
  offset: number,
  minLen: number,
  maxLen: number,
  label: string,
): { chunk: Buffer; nextOffset: number } {
  if (offset + 4 > buf.length) {
    throw new Error(`Truncated blob frame header for ${label}`);
  }
  const len = buf.readUInt32BE(offset);
  const dataStart = offset + 4;
  if (len < minLen || len > maxLen || len > buf.length - dataStart) {
    throw new Error(`Invalid blob frame length (${len}) for ${label}`);
  }
  const nextOffset = dataStart + len;
  return {
    chunk: buf.subarray(dataStart, nextOffset),
    nextOffset,
  };
}

/**
 * Serializes and Ed25519-signs an encrypted payload into the length-prefixed tb-blob-v1 binary frame.
 */
export function packSignedBlobFrame(
  parts: {
    aadBytes: Uint8Array;
    iv: Uint8Array;
    ciphertext: Uint8Array;
    authTag: Uint8Array;
  },
  signPriv: string,
): Buffer {
  const aadBytes = toBufferView(parts.aadBytes);
  const iv = toBufferView(parts.iv);
  const ciphertext = toBufferView(parts.ciphertext);
  const authTag = toBufferView(parts.authTag);

  if (aadBytes.length === 0 || aadBytes.length > MAX_AAD_BYTES) {
    throw new Error(`Invalid AAD length: ${aadBytes.length}`);
  }
  if (iv.length === 0 || iv.length > MAX_IV_BYTES) {
    throw new Error(`Invalid IV length: ${iv.length}`);
  }
  if (ciphertext.length > MAX_CIPHERTEXT_BYTES) {
    throw new Error(`Ciphertext exceeds maximum frame size: ${ciphertext.length}`);
  }
  if (authTag.length === 0 || authTag.length > MAX_TAG_BYTES) {
    throw new Error(`Invalid authTag length: ${authTag.length}`);
  }

  const { key: signPrivKey } = parsePkcs8PrivateKey(signPriv, "ed25519", "signPriv");

  const bodyLen =
    BLOB_FRAME_MAGIC.length +
    (4 + aadBytes.length) +
    (4 + iv.length) +
    (4 + ciphertext.length) +
    (4 + authTag.length);
  const frameWithoutSig = Buffer.allocUnsafe(bodyLen);

  let offset = 0;
  BLOB_FRAME_MAGIC.copy(frameWithoutSig, offset);
  offset += BLOB_FRAME_MAGIC.length;
  offset = writeLengthPrefixedChunk(frameWithoutSig, offset, aadBytes);
  offset = writeLengthPrefixedChunk(frameWithoutSig, offset, iv);
  offset = writeLengthPrefixedChunk(frameWithoutSig, offset, ciphertext);
  offset = writeLengthPrefixedChunk(frameWithoutSig, offset, authTag);

  const sigDigest = createHash("sha256").update(BLOB_SIG_PREFIX).update(frameWithoutSig).digest();
  const sigBytes = sign(null, sigDigest, signPrivKey);
  if (sigBytes.length !== ED25519_SIG_BYTES) {
    throw new Error(`Unexpected Ed25519 signature length: ${sigBytes.length}`);
  }

  const frame = Buffer.allocUnsafe(bodyLen + 4 + sigBytes.length);
  frameWithoutSig.copy(frame, 0);
  writeLengthPrefixedChunk(frame, bodyLen, sigBytes);
  return frame;
}

/**
 * Strictly parses a tb-blob-v1 binary frame and verifies its Ed25519 sender signature
 * BEFORE returning AAD, IV, ciphertext, or authTag bytes.
 */
export function unpackAndVerifyBlobFrame(frame: Uint8Array, signPub: string): BlobFrameParts {
  const buf = toBufferView(frame);
  const minFrameBytes = BLOB_FRAME_MAGIC.length + 5 * 4;
  if (buf.length < minFrameBytes) {
    throw new Error("Truncated blob frame");
  }
  if (!buf.subarray(0, BLOB_FRAME_MAGIC.length).equals(BLOB_FRAME_MAGIC)) {
    throw new Error("Invalid blob frame magic header");
  }

  let offset = BLOB_FRAME_MAGIC.length;
  const aadResult = readLengthPrefixedChunk(buf, offset, 2, MAX_AAD_BYTES, "aadBytes");
  offset = aadResult.nextOffset;

  const ivResult = readLengthPrefixedChunk(buf, offset, 1, MAX_IV_BYTES, "iv");
  offset = ivResult.nextOffset;

  const ciphertextResult = readLengthPrefixedChunk(
    buf,
    offset,
    0,
    MAX_CIPHERTEXT_BYTES,
    "ciphertext",
  );
  offset = ciphertextResult.nextOffset;

  const authTagResult = readLengthPrefixedChunk(buf, offset, 1, MAX_TAG_BYTES, "authTag");
  const frameWithoutTrailingSigEnd = authTagResult.nextOffset;
  offset = frameWithoutTrailingSigEnd;

  const sigResult = readLengthPrefixedChunk(
    buf,
    offset,
    ED25519_SIG_BYTES,
    ED25519_SIG_BYTES,
    "sigBytes",
  );
  offset = sigResult.nextOffset;

  if (offset !== buf.length) {
    throw new Error(`Unexpected trailing bytes in blob frame (${buf.length - offset} extra bytes)`);
  }

  const { key: signPubKey } = parseSpkiPublicKey(signPub, "ed25519", "signPub");
  const frameWithoutTrailingSig = buf.subarray(0, frameWithoutTrailingSigEnd);
  const sigDigest = createHash("sha256")
    .update(BLOB_SIG_PREFIX)
    .update(frameWithoutTrailingSig)
    .digest();

  if (!verify(null, sigDigest, signPubKey, sigResult.chunk)) {
    throw new Error("Blob frame Ed25519 signature verification failed");
  }

  return {
    aadBytes: aadResult.chunk,
    iv: ivResult.chunk,
    ciphertext: ciphertextResult.chunk,
    authTag: authTagResult.chunk,
  };
}
