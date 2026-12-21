import { randomUUID } from "node:crypto";
import * as fs from "node:fs/promises";
import path from "node:path";
import { BlobIdSchema } from "@token-bank/protocol";

export interface StoredBlobResult {
  storagePath: string;
  sizeBytes: number;
}

function resolveBlobPath(blobDir: string, storagePath: string): string {
  if (!storagePath || storagePath.includes("\0") || path.isAbsolute(storagePath)) {
    throw new Error(`Invalid blob storage path: "${storagePath}"`);
  }
  const root = path.resolve(blobDir);
  const resolved = path.resolve(root, storagePath);
  const rel = path.relative(root, resolved);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Blob storage path escapes blobDir: "${storagePath}"`);
  }
  return resolved;
}

/**
 * Ensures the root blob directory exists with restrictive 0700 permissions.
 */
export async function ensureBlobDir(blobDir: string): Promise<string> {
  const resolved = path.resolve(blobDir);
  await fs.mkdir(resolved, { recursive: true, mode: 0o700 });
  await fs.chmod(resolved, 0o700).catch(() => {
    // Ignore chmod failures on filesystems that do not support POSIX modes
  });
  return resolved;
}

/**
 * Atomically writes an encrypted blob to `<blobDir>/<blobId>.bin` via temp file + rename.
 */
export async function writeBlob(
  blobDir: string,
  blobId: string,
  bytes: Uint8Array,
): Promise<StoredBlobResult> {
  const validId = BlobIdSchema.parse(blobId);
  const root = await ensureBlobDir(blobDir);
  const storagePath = `${validId}.bin`;
  const finalPath = resolveBlobPath(root, storagePath);
  const tmpPath = path.join(root, `.${validId}.tmp-${process.pid}-${randomUUID()}`);

  try {
    await fs.writeFile(tmpPath, bytes, { mode: 0o600 });
    await fs.rename(tmpPath, finalPath);
    return {
      storagePath,
      sizeBytes: bytes.byteLength,
    };
  } catch (err) {
    await fs.unlink(tmpPath).catch(() => {
      // Best-effort cleanup of temp file
    });
    throw err;
  }
}

/**
 * Reads ciphertext bytes from disk, returning `null` if the file has already been unlinked.
 */
export async function readBlob(blobDir: string, storagePath: string): Promise<Buffer | null> {
  const fullPath = resolveBlobPath(blobDir, storagePath);
  try {
    return await fs.readFile(fullPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

/**
 * Unlinks a ciphertext blob from disk, ignoring `ENOENT`.
 */
export async function unlinkBlob(blobDir: string, storagePath: string): Promise<void> {
  const fullPath = resolveBlobPath(blobDir, storagePath);
  try {
    await fs.unlink(fullPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }
}
