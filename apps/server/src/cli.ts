#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { computeFingerprint, formatFingerprint } from "@token-bank/crypto";
import { Command } from "commander";
import {
  createInvite,
  getInvitesList,
  parseDurationMs,
  revokeInvite,
} from "./auth.js";
import { listMembers, openCoordinatorDb, revokeMember } from "./db.js";
import { createCoordinatorServer } from "./server.js";

function formatTimestamp(ms: number): string {
  return new Date(ms).toISOString();
}

function parsePositiveInt(raw: string, flagName: string): number {
  if (!/^\d+$/.test(raw.trim())) {
    throw new Error(`${flagName} must be a positive integer, got "${raw}"`);
  }
  const value = Number(raw.trim());
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${flagName} must be a positive integer, got "${raw}"`);
  }
  return value;
}

export function buildCli(): Command {
  const program = new Command();
  program
    .name("tbd")
    .description("Token Bank coordinator daemon and administration CLI")
    .version("0.1.0");

  program
    .command("serve")
    .description("Start the Token Bank HTTP + WebSocket coordinator")
    .option("--addr <host:port>", "Listen address", "127.0.0.1:8443")
    .option("--db <path>", "SQLite database path", "./token-bank.db")
    .option("--blob-dir <path>", "Ciphertext blob storage directory", "./blobs")
    .option("--blob-ttl <seconds>", "Request blob TTL in seconds", "900")
    .option("--result-ttl <seconds>", "Result blob TTL in seconds", "86400")
    .option("--public-origin <url>", "Configured external public origin (e.g. https://tb.example.com)")
    .action(async (opts: {
      addr: string;
      db: string;
      blobDir: string;
      blobTtl: string;
      resultTtl: string;
      publicOrigin?: string;
    }) => {
      const server = createCoordinatorServer({
        addr: opts.addr,
        dbPath: opts.db,
        blobDir: opts.blobDir,
        blobTtlSec: parsePositiveInt(opts.blobTtl, "--blob-ttl"),
        resultTtlSec: parsePositiveInt(opts.resultTtl, "--result-ttl"),
        publicOrigin: opts.publicOrigin,
      });

      const started = await server.start();
      console.log(`tbd listening on ${started.url} (ws: ${started.url.replace(/^http/, "ws")}/ws)`);

      let shuttingDown = false;
      const shutdown = async (signal: string): Promise<void> => {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`Received ${signal}, shutting down...`);
        try {
          await started.close();
        } finally {
          process.exit(0);
        }
      };

      process.once("SIGINT", () => void shutdown("SIGINT"));
      process.once("SIGTERM", () => void shutdown("SIGTERM"));
    });

  const inviteCmd = program
    .command("invite")
    .description("Manage coordinator single-use invite tokens");

  inviteCmd
    .command("create")
    .description("Mint a single-use invite token")
    .option("--db <path>", "SQLite database path", "./token-bank.db")
    .option("--label <name>", "Optional label for the invitee")
    .option("--ttl <duration>", "Invite lifetime (e.g. 30m, 24h, 7d)", "24h")
    .action((opts: { db: string; label?: string; ttl: string }) => {
      const db = openCoordinatorDb(opts.db);
      try {
        const ttlMs = parseDurationMs(opts.ttl);
        const created = createInvite(db, { label: opts.label, ttlMs });
        console.log(`Invite ID:  ${created.invite_id}`);
        if (created.label) {
          console.log(`Label:      ${created.label}`);
        }
        console.log(`Expires At: ${formatTimestamp(created.expires_at)}`);
        console.log(`Token:      ${created.token}`);
      } finally {
        db.close();
      }
    });

  inviteCmd
    .command("list")
    .description("List active or all invites")
    .option("--db <path>", "SQLite database path", "./token-bank.db")
    .option("--all", "Include redeemed, revoked, and expired invites", false)
    .action((opts: { db: string; all: boolean }) => {
      const db = openCoordinatorDb(opts.db);
      try {
        const now = Date.now();
        const invites = getInvitesList(db, { includeAll: opts.all, now });
        if (invites.length === 0) {
          console.log("No invites found.");
          return;
        }
        for (const inv of invites) {
          const state = inv.revoked_at
            ? "revoked"
            : inv.redeemed_at
              ? `redeemed:${inv.redeemed_by}`
              : inv.expires_at <= now
                ? "expired"
                : "active";
          const labelPart = inv.label ? ` label=${inv.label}` : "";
          console.log(
            `${inv.invite_id} status=${state}${labelPart} expires=${formatTimestamp(inv.expires_at)}`,
          );
        }
      } finally {
        db.close();
      }
    });

  inviteCmd
    .command("revoke <id>")
    .description("Revoke an unused invite")
    .option("--db <path>", "SQLite database path", "./token-bank.db")
    .action((id: string, opts: { db: string }) => {
      const db = openCoordinatorDb(opts.db);
      try {
        const revoked = revokeInvite(db, id);
        if (!revoked) {
          console.error(`Invite "${id}" not found.`);
          process.exitCode = 1;
          return;
        }
        console.log(`Revoked invite ${revoked.invite_id} at ${formatTimestamp(revoked.revoked_at!)}`);
      } finally {
        db.close();
      }
    });

  const membersCmd = program
    .command("members")
    .description("List or revoke registered coordinator members")
    .option("--db <path>", "SQLite database path", "./token-bank.db")
    .option("--all", "Include revoked members", false)
    .action((opts: { db: string; all: boolean }) => {
      const db = openCoordinatorDb(opts.db);
      try {
        const members = listMembers(db, { includeRevoked: opts.all });
        if (members.length === 0) {
          console.log("No registered members.");
          return;
        }
        for (const m of members) {
          const fp = formatFingerprint(computeFingerprint(m.sign_pub, m.enc_pub));
          console.log(`@${m.handle} peer_id=${m.peer_id} status=${m.status} fp=${fp}`);
        }
      } finally {
        db.close();
      }
    });

  membersCmd
    .command("revoke <peer>")
    .description("Revoke a member by handle or peer_id and close their active gates")
    .action((peer: string, _opts: Record<string, unknown>, command: Command) => {
      const merged = command.optsWithGlobals<{ db?: string }>();
      const dbPath = merged.db ?? "./token-bank.db";
      const db = openCoordinatorDb(dbPath);
      try {
        const result = revokeMember(db, peer);
        if (!result.member) {
          console.error(`Member "${peer}" not found.`);
          process.exitCode = 1;
          return;
        }
        console.log(
          `Revoked @${result.member.handle} (${result.member.peer_id}); cancelledTasks=${result.cancelledTaskIds.length}`,
        );
      } finally {
        db.close();
      }
    });

  return program;
}

function isDirectEntrypoint(): boolean {
  if (typeof process === "undefined" || !Array.isArray(process.argv) || !process.argv[1]) {
    return false;
  }
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectEntrypoint()) {
  void buildCli().parseAsync(process.argv).catch((err: unknown) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
