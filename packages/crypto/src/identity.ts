import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const KEY_BIND_PREFIX = "tb-key-bind-v1\0";
const FINGERPRINT_PREFIX = Buffer.from("tb-fp-v1:", "utf8");
const PEER_ID_HEX_LENGTH = 32;
const FINGERPRINT_HEX_LENGTH = 32;
const ED25519_SIG_BYTES = 64;

export interface IdentityKeys {
  peerId: string;
  handle?: string;
  signPub: string;
  signPriv: string;
  encPub: string;
  encPriv: string;
  keyBindSig: string;
  fingerprint: string;
}

export interface PublicPeerKeys {
  peerId: string;
  signPub: string;
  encPub: string;
  keyBindSig: string;
  fingerprint: string;
}

export interface KeyBindingVerification {
  valid: boolean;
  fingerprint: string;
  reason?: string;
}

export function decodeBase64Url(value: string, label: string): Buffer {
  if (typeof value !== "string" || value.length === 0 || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error(`Invalid base64url encoding for ${label}`);
  }
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length === 0 || bytes.toString("base64url") !== value) {
    throw new Error(`Non-canonical base64url encoding for ${label}`);
  }
  return bytes;
}

export function parseSpkiPublicKey(
  encoded: string,
  expectedType: "ed25519" | "x25519",
  label: string,
): { key: KeyObject; der: Buffer } {
  const der = decodeBase64Url(encoded, label);
  const key = createPublicKey({ key: der, format: "der", type: "spki" });
  if (key.asymmetricKeyType !== expectedType) {
    throw new Error(`Expected ${expectedType} public key for ${label}, got ${String(key.asymmetricKeyType)}`);
  }
  const canonicalDer = key.export({ format: "der", type: "spki" });
  if (Buffer.compare(canonicalDer, der) !== 0) {
    throw new Error(`Non-canonical SPKI DER encoding for ${label}`);
  }
  return { key, der };
}

export function parsePkcs8PrivateKey(
  encoded: string,
  expectedType: "ed25519" | "x25519",
  label: string,
): { key: KeyObject; der: Buffer } {
  const der = decodeBase64Url(encoded, label);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  if (key.asymmetricKeyType !== expectedType) {
    throw new Error(`Expected ${expectedType} private key for ${label}, got ${String(key.asymmetricKeyType)}`);
  }
  const canonicalDer = key.export({ format: "der", type: "pkcs8" });
  if (Buffer.compare(canonicalDer, der) !== 0) {
    throw new Error(`Non-canonical PKCS#8 DER encoding for ${label}`);
  }
  return { key, der };
}

function buildKeyBindPayload(peerId: string, signPub: string, encPub: string): Buffer {
  return Buffer.from(`${KEY_BIND_PREFIX}${peerId}\0${signPub}\0${encPub}`, "utf8");
}

function derivePeerIdFromDer(signPubDer: Buffer): string {
  return createHash("sha256").update(signPubDer).digest().subarray(0, 16).toString("hex");
}

function computeFingerprintFromDer(signPubDer: Buffer, encPubDer: Buffer): string {
  return createHash("sha256")
    .update(FINGERPRINT_PREFIX)
    .update(signPubDer)
    .update(encPubDer)
    .digest()
    .subarray(0, 16)
    .toString("hex");
}

/**
 * Derives the 128-bit (32 lowercase hex char) peer identifier from an Ed25519 SPKI base64url public key.
 */
export function derivePeerId(signPub: string): string {
  const { der } = parseSpkiPublicKey(signPub, "ed25519", "signPub");
  return derivePeerIdFromDer(der);
}

/**
 * Computes the 128-bit (32 lowercase hex char) out-of-band verification fingerprint for a peer's public keys.
 */
export function computeFingerprint(signPub: string, encPub: string): string {
  const { der: signPubDer } = parseSpkiPublicKey(signPub, "ed25519", "signPub");
  const { der: encPubDer } = parseSpkiPublicKey(encPub, "x25519", "encPub");
  return computeFingerprintFromDer(signPubDer, encPubDer);
}

/**
 * Normalizes a 128-bit verification fingerprint by stripping colons and whitespace,
 * lowercasing, and validating exactly 32 hexadecimal characters.
 */
export function normalizeFingerprint(input: string): string {
  if (typeof input !== "string") {
    throw new Error("Fingerprint must be a string");
  }
  const normalized = input.replace(/[:\s]/g, "").toLowerCase();
  if (!new RegExp(`^[0-9a-f]{${FINGERPRINT_HEX_LENGTH}}$`).test(normalized)) {
    throw new Error(`Invalid 128-bit fingerprint: expected ${FINGERPRINT_HEX_LENGTH} hex characters`);
  }
  return normalized;
}

/**
 * Formats a 128-bit fingerprint as 8 colon-separated 4-hex-character groups.
 */
export function formatFingerprint(fpHex: string): string {
  const normalized = normalizeFingerprint(fpHex);
  const groups = normalized.match(/.{4}/g);
  if (!groups || groups.length !== 8) {
    throw new Error("Invalid normalized fingerprint length");
  }
  return groups.join(":");
}

/**
 * Generates a fresh Token Bank identity (Ed25519 signing keypair + X25519 key-agreement keypair)
 * along with its derived peerId, 128-bit fingerprint, and Ed25519 key-binding signature.
 */
export function generateIdentity(handle?: string): IdentityKeys {
  const signPair = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });
  const encPair = generateKeyPairSync("x25519", {
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  });

  const signPub = signPair.publicKey.toString("base64url");
  const signPriv = signPair.privateKey.toString("base64url");
  const encPub = encPair.publicKey.toString("base64url");
  const encPriv = encPair.privateKey.toString("base64url");

  const peerId = derivePeerIdFromDer(signPair.publicKey);
  const fingerprint = computeFingerprintFromDer(signPair.publicKey, encPair.publicKey);

  const signPrivKey = createPrivateKey({ key: signPair.privateKey, format: "der", type: "pkcs8" });
  const keyBindSig = sign(null, buildKeyBindPayload(peerId, signPub, encPub), signPrivKey).toString("base64url");

  const identity: IdentityKeys = {
    peerId,
    signPub,
    signPriv,
    encPub,
    encPriv,
    keyBindSig,
    fingerprint,
  };
  if (handle !== undefined) {
    identity.handle = handle;
  }
  return identity;
}

/**
 * Verifies that a peer's peerId matches its Ed25519 signPub and that its Ed25519 key-binding
 * signature validly binds peerId, signPub, and encPub, then computes its 128-bit fingerprint.
 */
export function verifyKeyBinding(peer: {
  peerId: string;
  signPub: string;
  encPub: string;
  keyBindSig: string;
}): KeyBindingVerification {
  try {
    if (
      typeof peer.peerId !== "string" ||
      !new RegExp(`^[0-9a-f]{${PEER_ID_HEX_LENGTH}}$`).test(peer.peerId)
    ) {
      return { valid: false, fingerprint: "", reason: "Invalid peerId format" };
    }

    const { key: signKey, der: signPubDer } = parseSpkiPublicKey(peer.signPub, "ed25519", "signPub");
    const { der: encPubDer } = parseSpkiPublicKey(peer.encPub, "x25519", "encPub");

    const derivedPeerId = derivePeerIdFromDer(signPubDer);
    if (peer.peerId !== derivedPeerId) {
      return { valid: false, fingerprint: "", reason: "peerId does not match signPub" };
    }

    const sigBytes = decodeBase64Url(peer.keyBindSig, "keyBindSig");
    if (sigBytes.length !== ED25519_SIG_BYTES) {
      return { valid: false, fingerprint: "", reason: "Invalid keyBindSig length" };
    }

    const payload = buildKeyBindPayload(peer.peerId, peer.signPub, peer.encPub);
    if (!verify(null, payload, signKey, sigBytes)) {
      return { valid: false, fingerprint: "", reason: "Invalid key binding signature" };
    }

    const fingerprint = computeFingerprintFromDer(signPubDer, encPubDer);
    return { valid: true, fingerprint };
  } catch (err) {
    return {
      valid: false,
      fingerprint: "",
      reason: err instanceof Error ? err.message : String(err),
    };
  }
}

function assertValidIdentityKeys(raw: unknown): IdentityKeys {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Identity data must be a JSON object");
  }
  const obj = raw as Record<string, unknown>;
  const requiredFields = [
    "peerId",
    "signPub",
    "signPriv",
    "encPub",
    "encPriv",
    "keyBindSig",
    "fingerprint",
  ] as const;

  for (const field of requiredFields) {
    if (typeof obj[field] !== "string" || obj[field].length === 0) {
      throw new Error(`Identity missing or invalid string field: ${field}`);
    }
  }
  if (obj.handle !== undefined && typeof obj.handle !== "string") {
    throw new Error("Identity field handle must be a string when present");
  }

  const candidate: IdentityKeys = {
    peerId: obj.peerId as string,
    signPub: obj.signPub as string,
    signPriv: obj.signPriv as string,
    encPub: obj.encPub as string,
    encPriv: obj.encPriv as string,
    keyBindSig: obj.keyBindSig as string,
    fingerprint: obj.fingerprint as string,
  };
  if (obj.handle !== undefined) {
    candidate.handle = obj.handle;
  }

  const binding = verifyKeyBinding(candidate);
  if (!binding.valid) {
    throw new Error(`Identity key binding verification failed: ${binding.reason ?? "unknown error"}`);
  }
  if (candidate.fingerprint !== binding.fingerprint) {
    throw new Error("Identity fingerprint mismatch");
  }

  const { der: signPubDer } = parseSpkiPublicKey(candidate.signPub, "ed25519", "signPub");
  const { key: signPrivKey } = parsePkcs8PrivateKey(candidate.signPriv, "ed25519", "signPriv");
  const derivedSignPubDer = createPublicKey(signPrivKey).export({ format: "der", type: "spki" });
  if (Buffer.compare(derivedSignPubDer, signPubDer) !== 0) {
    throw new Error("Identity signPriv does not match signPub");
  }

  const { der: encPubDer } = parseSpkiPublicKey(candidate.encPub, "x25519", "encPub");
  const { key: encPrivKey } = parsePkcs8PrivateKey(candidate.encPriv, "x25519", "encPriv");
  const derivedEncPubDer = createPublicKey(encPrivKey).export({ format: "der", type: "spki" });
  if (Buffer.compare(derivedEncPubDer, encPubDer) !== 0) {
    throw new Error("Identity encPriv does not match encPub");
  }

  return candidate;
}

function isProtectedParentDir(resolvedDir: string): boolean {
  if (resolvedDir === "/" || resolvedDir === "/tmp" || resolvedDir === "/private/tmp") {
    return true;
  }
  if (process.env.TMPDIR && path.resolve(process.env.TMPDIR) === resolvedDir) {
    return true;
  }
  if (process.env.HOME && path.resolve(process.env.HOME) === resolvedDir) {
    return true;
  }
  return false;
}

/**
 * Atomically persists identity keys to disk with 0700 parent directory permissions
 * and strict 0600 file permissions via temp file + fsync + chmod + rename.
 */
export function saveIdentityFile(filePath: string, identity: IdentityKeys): void {
  const validated = assertValidIdentityKeys(identity);
  const resolvedPath = path.resolve(filePath);
  const parentDir = path.dirname(resolvedPath);

  fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32" && !isProtectedParentDir(parentDir)) {
    fs.chmodSync(parentDir, 0o700);
  }

  const tempPath = path.join(
    parentDir,
    `.${path.basename(resolvedPath)}.${process.pid}.${randomBytes(8).toString("hex")}.tmp`,
  );
  const serialized = `${JSON.stringify(validated, null, 2)}\n`;

  let fd: number | undefined;
  try {
    fd = fs.openSync(
      tempPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      0o600,
    );
    const data = Buffer.from(serialized, "utf8");
    let written = 0;
    while (written < data.length) {
      written += fs.writeSync(fd, data, written, data.length - written);
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;

    if (process.platform !== "win32") {
      fs.chmodSync(tempPath, 0o600);
    }
    fs.renameSync(tempPath, resolvedPath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error while unwinding.
      }
    }
    try {
      if (fs.existsSync(tempPath)) {
        fs.unlinkSync(tempPath);
      }
    } catch {
      // Ignore cleanup error while unwinding.
    }
    throw err;
  }
}

/**
 * Loads an identity JSON file after validating file type, strict POSIX permissions (no group/other bits),
 * key binding signature, fingerprint, and private/public keypair consistency.
 */
export function loadIdentityFile(filePath: string): IdentityKeys {
  const resolvedPath = path.resolve(filePath);
  const lst = fs.lstatSync(resolvedPath);
  if (lst.isSymbolicLink()) {
    throw new Error(`Refusing to load identity from symlink: ${resolvedPath}`);
  }
  if (!lst.isFile()) {
    throw new Error(`Identity path is not a regular file: ${resolvedPath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o077) !== 0) {
    const modeOctal = (lst.mode & 0o777).toString(8).padStart(3, "0");
    throw new Error(`Insecure permissions (${modeOctal}) on identity file ${resolvedPath}; expected 0600`);
  }

  const rawText = fs.readFileSync(resolvedPath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(
      `Invalid JSON in identity file ${resolvedPath}: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  return assertValidIdentityKeys(parsed);
}

/**
 * Extracts Buffer views representing private key material (base64url PKCS#8, standard base64 PKCS#8,
 * raw PKCS#8 DER bytes, and raw 32-byte key seeds/scalars) for Layer 6 output secret scanning.
 */
export function extractIdentitySecretBuffers(identity: IdentityKeys): Buffer[] {
  const seen = new Set<string>();
  const buffers: Buffer[] = [];

  const pushUnique = (buf: Buffer): void => {
    if (buf.length === 0) {
      return;
    }
    const key = buf.toString("hex");
    if (!seen.has(key)) {
      seen.add(key);
      buffers.push(buf);
    }
  };

  const addPrivateKeyMaterial = (encoded: string, expectedType: "ed25519" | "x25519"): void => {
    if (typeof encoded !== "string" || encoded.length === 0) {
      return;
    }
    pushUnique(Buffer.from(encoded, "utf8"));
    try {
      const { key, der } = parsePkcs8PrivateKey(encoded, expectedType, expectedType);
      pushUnique(der);
      pushUnique(Buffer.from(der.toString("base64"), "utf8"));

      const jwk = key.export({ format: "jwk" });
      if (typeof jwk.d === "string" && jwk.d.length > 0) {
        pushUnique(Buffer.from(jwk.d, "utf8"));
        const rawD = Buffer.from(jwk.d, "base64url");
        pushUnique(rawD);
        pushUnique(Buffer.from(rawD.toString("base64"), "utf8"));
        pushUnique(Buffer.from(rawD.toString("hex"), "utf8"));
      }
    } catch {
      // Fall back to base64url decoded bytes if non-PKCS8 synthetic input was supplied.
      try {
        const decoded = decodeBase64Url(encoded, expectedType);
        pushUnique(decoded);
        pushUnique(Buffer.from(decoded.toString("base64"), "utf8"));
      } catch {
        // Already pushed raw UTF-8 buffer above.
      }
    }
  };

  addPrivateKeyMaterial(identity.signPriv, "ed25519");
  addPrivateKeyMaterial(identity.encPriv, "x25519");

  return buffers;
}
