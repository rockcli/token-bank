# Token Bank — Architecture & Engineering Specification

> **Document Status:** Specification v0.2 (MVP v0.1 Implemented & Verified on macOS; Linux cross-host verification pending). This document defines the architecture and implemented engineering design for Token Bank in TypeScript on Node.js.

---

## 1. Goals, Non-Goals & Scope

### 1.1 Goals

Token Bank enables **3–10 trusted friends** to pool unused rolling Codex subscription quota (ChatGPT Plus / Pro / Team 5-hour and weekly limits) through **end-to-end encrypted asynchronous task delegation**:

- **Zero credential sharing:** Lender authentication (`$CODEX_HOME/auth.json` or OS keyring) never leaves the lender's host, never crosses the coordinator, and is isolated from borrower-controlled workspaces and child shell tools via verified filesystem read-denial profiles + per-task `CODEX_HOME`.
- **Zero Docker requirement (with fail-closed OS isolation check):** Lenders execute tasks directly through the host-native official `codex exec` CLI on **macOS and Linux**, backed by `tb doctor` and `tb share` preflight decoy probes that refuse to open a gate if OS read/write isolation fails.
- **`read-only` safety default:** Lenders opt into code-analysis/review tasks by default; file modification (`workspace-write`) requires an explicit `--allow-write` flag and independent lender-side verification of lease and signed payload mode.
- **Pre-acceptance quarantine & owner-controlled review:** Every incoming turn decrypts after strict archive validation into an inert quarantine directory (`PENDING_REVIEW`, zero code/hook execution). The lender owner—optionally assisted by a sandboxed local risk pre-screener—inspects via `tb inspect` and approves every turn explicitly via interactive TTY + one-time TUI approval code.
- **Pure manual gate:** No background auto-sharing daemon running unexpectedly. Lenders manually open a bounded gate (`--hours`, `--max-tasks`, `--max-tokens`), run strictly `1` task at a time, and can drain or kill immediately.
- **Minimal-metadata coordinator:** A lightweight self-hosted coordinator (`tbd`) sees only member public keys, task/turn state metadata, short-lived ciphertext blobs on disk, and honor-system usage counters.
- **Agent-installable TypeScript monorepo:** Zero native C++ dependencies (`node:crypto` + Node `>= 22.13` LTS built-in `node:sqlite`), trivial for friends or their coding agents to clone, verify, build, and run.

### 1.2 Explicit Non-Goals (MVP)

The following are explicitly **out of scope** for MVP:

- **No native Windows support:** MVP targets **macOS and Linux** only (Windows users may run via WSL2, untested in MVP).
- **No Web UI / browser dashboard:** Pure CLI + terminal TUI only.
- **No real-time LLM API proxying:** Token Bank does not intercept `codex` interactive TUI streams or reverse-engineer subscription HTTP endpoints.
- **No remote test/build execution (L2):** Tasks are **L1 code analysis and modification only**. Lenders do not install project dependencies, run test suites, or build artifacts. Borrowers review returned diffs and run tests locally.
- **No Docker/VM orchestration in MVP:** Isolation relies on Codex's restricted filesystem/network profile plus seven defense-in-depth layers (with dedicated OS user recommended for stronger isolation).
- **No hard credit enforcement or billing:** The soft ledger is purely informational (honor system). No credit checks block task dispatch.
- **No multi-provider support in MVP:** Focused strictly on `codex-cli`. Claude Code / Gemini CLI adapters are deferred past MVP.

---

## 2. System Architecture & Monorepo Layout

### 2.1 High-Level Topology

```text
+-----------------------+         HTTPS / WSS          +------------------------+
|  Borrower Host (`tb`) | <==========================> |  Coordinator (`tbd`)   |
|  - Tracked files pack |   Ed25519-signed requests    |  - Invite registry     |
|  - Secret pre-scanner |   E2EE ciphertext blobs      |  - Gate availability   |
|  - X25519/AES-GCM     |   State & ledger metadata    |  - Fenced 2-phase lease|
|  - Safe patch apply   |                              |  - Disk blob relay     |
+-----------------------+                              +-----------+------------+
                                                                   ^
                                                        HTTPS / WSS|
                                                                   v
                                                       +------------------------+
                                                       |   Lender Host (`tb`)   |
                                                       |  - Manual gate & TUI   |
                                                       |  - Strict tar validator|
                                                       |  - Inert quarantine    |
                                                       |  - Outside-WS Git dir  |
                                                       |  - Restricted `codex`  |
                                                       |  - Output secret gate  |
                                                       +------------------------+
```

### 2.2 Workspace Structure (`pnpm` Monorepo)

```text
token-bank/
├── package.json                 # pnpm workspace root scripts, Node engines (>=22.13)
├── pnpm-workspace.yaml
├── tsconfig.base.json
├── packages/
│   ├── protocol/                # Shared Zod schemas, wire DTOs, state machine & fencing constants
│   │   ├── src/
│   │   │   ├── messages.ts      # REST + WebSocket envelope & payload schemas
│   │   │   ├── state.ts         # Task & turn lifecycle transitions, mode/epoch validators
│   │   │   ├── ledger.ts        # Usage & point calculation helpers
│   │   │   └── index.ts
│   │   └── package.json
│   └── crypto/                  # Pure Node `node:crypto` E2EE & signing primitives
│       ├── src/
│       │   ├── identity.ts      # Ed25519 + X25519 keypair gen, 128-bit+ fingerprints, JSON store
│       │   ├── envelope.ts      # Detached Ed25519 request/blob signatures (domain separated)
│       │   ├── cipher.ts        # Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM AEAD
│       │   └── index.ts
│       └── package.json
└── apps/
    ├── server/                  # `tbd` coordinator daemon
    │   ├── src/
    │   │   ├── db.ts            # `node:sqlite` DatabaseSync schema, BEGIN IMMEDIATE txns
    │   │   ├── blobs.ts         # Filesystem ciphertext store (`blobs/<blob_id>.bin`) + GC
    │   │   ├── auth.ts          # Invite redemption, Ed25519 challenge-response WS auth
    │   │   ├── scheduler.ts     # Fenced lease matching, timeout reaper, slot release
    │   │   ├── routes.ts        # HTTP API (leases, blobs, decisions, tasks, ledger)
    │   │   ├── ws.ts            # Real-time control channel & heartbeats
    │   │   └── cli.ts           # `tbd serve`, `tbd invite create|list|revoke`, `tbd members`
    │   └── package.json
    └── cli/                     # `tb` borrower & lender CLI + TUI
        ├── src/
        │   ├── config.ts        # ~/.config/token-bank/ & ~/.local/state/token-bank/
        │   ├── client.ts        # Signed HTTP + WebSocket client with durable fetch-before-ACK
        │   ├── bundle.ts        # Tracked-file packer, archive validator, safe patch applier
        │   ├── quarantine.ts    # Static risk scanner, config neutralization, IPC socket + TTY approve
        │   ├── codex-runner.ts  # Restricted `codex exec` / `resume` runner, sandbox probe & secret gate
        │   ├── tui.ts           # Terminal TUI for `tb share` (with one-time approval code) & `tb ledger`
        │   ├── commands/        # join, doctor, peers, share, inspect, approve, reject, pool, run, ...
        │   └── index.ts
        └── package.json
```

### 2.3 Runtime & Tooling Matrix

| Component | Runtime / Version | Key Libraries / Notes |
|---|---|---|
| **Coordinator (`tbd`)** | Node.js `>= 22.13.0` LTS (Node 22 LTS or Node 24 LTS; avoid non-LTS Node 23) | Built-in `node:sqlite` (`DatabaseSync`), `node:http`, `node:crypto`, `ws`, `zod`. Zero native C++ compilation (`node-gyp`). |
| **Client (`tb`)** | Node.js `>= 22.13.0` LTS (Node 22 LTS or Node 24 LTS) | `node:crypto`, `commander`, `ws`, `zod`, `tar` (strict validation wrapper). Unified active LTS avoids Node 20 EOL (April 2026). |
| **Lender Execution** | `codex-cli >= 0.170.0` | Verified against `codex-cli 0.170.0` (`permissions.<profile>.filesystem`, `--ephemeral`, `--output-schema`, `exec`, `exec resume`). |
| **Repo Tooling** | `git >= 2.30` | Used on borrower for `git ls-files -z` and patch application, and on lender with isolated `GIT_DIR` outside workspace and hooks/filters disabled. |
| **Package Manager** | `pnpm >= 9.0` | Workspace build & local installation (`pnpm install --frozen-lockfile && pnpm build`). |

---

## 3. Cryptography & End-to-End Encryption

All cryptographic operations use Node.js standard `node:crypto` exclusively—no external cryptography packages.

### 3.1 Identity, Key Material & Directory Separation

Each participant runs `tb join` once to generate two independent keypairs stored in `~/.config/token-bank/identity.json` (`0600` POSIX permissions; parent dir `0700`):

- **Identity / Signing Keypair:** **Ed25519** (`sign_pub`, `sign_priv`, PKCS#8 / SPKI DER encoded as base64url).
- **Key-Agreement Keypair:** **X25519** (`enc_pub`, `enc_priv`, PKCS#8 / SPKI DER encoded as base64url).
- **Peer Identifier (`peer_id`):** Lowercase hex encoding of the first 16 bytes (32 hex chars) of `SHA-256(SPKI_DER(sign_pub))`.
- **Verification Fingerprint (128-bit):** Lowercase hex encoding of the first 16 bytes (32 hex chars, formatted as 8 colon-separated 4-char groups) of `SHA-256("tb-fp-v1:" || SPKI_DER(sign_pub) || SPKI_DER(enc_pub))`.

To bind encryption keys to the identity key, registration includes an Ed25519 **Key Binding Signature** over `"tb-key-bind-v1\0" || peer_id || "\0" || sign_pub || "\0" || enc_pub`.

**Runtime directory layout (`0700` everywhere, strictly outside `/tmp` and `$TMPDIR`):**
- Config & trusted pins: `~/.config/token-bank/{config.json,identity.json,peers.json}`
- Lender & borrower state: `~/.local/state/token-bank/`
  - `runs/<run_id>/{quarantine,workspace,gitdir,home,codex-home,review-cwd}` (lender ephemeral run sandboxes)
  - `run/share-<pid>.sock` (`tb share` local IPC socket)
  - `tasks/<task_id>/` (borrower persisted encrypted/decrypted turn payloads & diffs)
  - `seen-turns.json` (lender replay-prevention log)

### 3.2 Mandatory Out-of-Band Fingerprint Verification (No Blind First-Send TOFU)

Because the coordinator `tbd` could otherwise substitute keys on first contact:

1. By default, `tb run` and `tb followup` **refuse to encrypt or send** to any peer whose `(handle, peer_id, sign_pub, enc_pub, fingerprint, verified: true)` record is not already verified in `~/.config/token-bank/peers.json`.
2. Friends verify each other once out-of-band (voice/chat/in-person) via:
   - `tb peers` (prints your own 32-hex-char fingerprint and known directory members)
   - `tb peers verify @bob <32-hex-fingerprint>` (verifies Key Binding Signature, compares full 128-bit fingerprint, and atomically pins `@bob ↔ peer_id`).
3. If the coordinator ever returns keys mismatching a pinned `peer_id` or `@handle` mapping, `tb` **aborts immediately** with `KEY_PIN_MISMATCH`.
4. An explicit `--trust-on-first-use` flag may bypass initial fingerprint checking only as an explicit, clearly warned user opt-in (downgrading protection against a malicious coordinator operator on first contact).

### 3.3 Per-Turn E2EE Blob Format (`X25519 + HKDF-SHA256 + AES-256-GCM`)

Every sensitive payload (borrower task bundle, follow-up prompt payload, lender result bundle) is encrypted client-side before leaving the sender:

1. **Sender Ephemeral Key:** Generate a fresh single-use X25519 keypair `(eph_pub, eph_priv)` per encrypted blob. (Note: compromises of a recipient's long-term `enc_priv` would expose past blobs captured by a coordinator before deletion; ephemeral sender keys protect only forward from sender key exposure.)
2. **ECDH Shared Secret:** `shared = X25519(eph_priv, recipient_enc_pub)`.
3. **Key Derivation (HKDF-SHA256):**
   - `salt = SHA-256("tb-salt-v1\0" || task_id || "\0" || turn_index || "\0" || lease_epoch || "\0" || direction)` where `direction` is `"request"` or `"result"`.
   - `info = "token-bank-e2ee-v1\0" || sender_peer_id || "\0" || recipient_peer_id || "\0" || blob_kind`.
   - `cek = HKDF-SHA256(ikm=shared, salt, info, len=32)`.
4. **Canonical Header & AEAD (`AES-256-GCM`):**
   - Fresh 12-byte random CSPRNG `iv`.
   - `aad_bytes`: RFC 8785 (JCS) canonical JSON encoding of `{ v: 1, task_id, turn_index, lease_epoch, direction, sender_peer_id, recipient_peer_id, mode, eph_pub }`.
   - Produces `ciphertext` + 16-byte `auth_tag`.
5. **Domain-Separated, Length-Prefixed Sender Authenticity Signature:**
   - Binary frame: `"tb-blob-v1\0" || uint32be(len(aad_bytes)) || aad_bytes || uint32be(len(iv)) || iv || uint32be(len(ciphertext)) || ciphertext || uint32be(len(auth_tag)) || auth_tag`.
   - Sender signs `SHA-256(sig_input)` where `sig_input = "tb-blob-sig-v1\0" || binary_header_and_lengths` with Ed25519 `sign_priv`.
   - Recipient **must verify the Ed25519 signature against the locally verified & pinned `sender_peer_id`, verify `aad.mode`, `aad.task_id`, `aad.turn_index`, `aad.lease_epoch`, and `aad.recipient_peer_id` BEFORE decrypting or extracting any bytes**.

### 3.4 Transport, Blob Storage & Logical Deletion Semantics

- **Transport:** Coordinator `tbd` defaults to loopback (`127.0.0.1:8443`) behind TLS (`https://` / `wss://`, e.g., Caddy or Nginx reverse proxy). Plain `http://` is permitted only for `localhost` / `127.0.0.1` local development unless `--allow-insecure-http` is passed.
- **Filesystem Blob Store & Burn-After-Reading:**
  - Encrypted blobs (up to 20 MB) are written by `tbd` as standalone files `blobs/<blob_id>.bin` rather than stored inside `node:sqlite`, avoiding synchronous event-loop blocking and SQLite WAL retention.
  - SQLite stores only blob metadata with `PRAGMA secure_delete = ON`.
  - **Durable Fetch-Before-ACK (Crash-Safe):** Neither lender nor borrower calls `POST /v1/blobs/:blobId/ack` until after downloading, verifying the Ed25519 signature, decrypting, validating integrity, and **atomically persisting locally** (write temp file -> `fsync` -> atomic `rename`). `GET /v1/blobs/:blobId` and `POST /v1/blobs/:blobId/ack` are idempotent until `ACK`ed or expired.
  - **Honest Retention Semantics:** Upon `ACK` (or TTL expiry: `900s` for requests, `86400s` for results), `tbd` unlinks `blobs/<blob_id>.bin` and deletes the SQLite metadata row. "Burn-after-reading" guarantees prompt logical deletion from coordinator storage, not physical zeroing of underlying SSD/flash wear-leveling blocks.

---

## 4. Two-Phase Task Lifecycle & Wire Protocol

E2EE requires knowing the exact verified recipient's `enc_pub` before encrypting the code bundle. Therefore, dispatching a task uses a fenced **Two-Phase Lease Handshake**.

### 4.1 Task & Turn State Machines

**Task-level `tasks.status`:** `ACTIVE | CLOSED | FAILED | CANCELLED | EXPIRED`

**Turn-level `turns.status`:**
`MATCHING | LEASED | UPLOADED | PENDING_REVIEW | APPROVED | RUNNING | RESULT_READY | TURN_COMPLETED | REJECTED | REVIEW_EXPIRED | INTERRUPTED | FAILED | CANCELLED | EXPIRED`

```text
                    +-------------+
                    |  MATCHING   | (Optional queue wait up to --wait; cancellable)
                    +------+------+
                           | Lender matched & locked (assigns lease_epoch = N)
                           v
                    +------+------+
                    |   LEASED    | (60s upload window; lender active_task_id reserved)
                    +------+------+
                           | Borrower uploads E2EE bundle + epoch N
                           v
                    +------+------+
                    |  UPLOADED   | (Coordinator notifies lender via WS; lender polls fallback)
                    +------+------+
                           | Lender downloads, verifies sig, decrypts, persists atomically, ACKs,
                           | validates archive strictly -> inert quarantine + static scan
                           v
                  +--------+--------+
                  | PENDING_REVIEW  | (Review window: default 300s; slot still reserved)
                  +---+----+----+---+
                      |    |    |
    Owner rejects     |    |    | Review timeout
    (`tb reject`)     |    |    +-----------------> [ REVIEW_EXPIRED ] (wipe quarantine; release slot)
                      |    v
                      | [ REJECTED ] (wipe quarantine; release slot; zero quota/ledger charge)
                      |
                      | Lender submits `POST .../decision` (approve + epoch N) & gets HTTP 200 OK
                      v
                    +------+------+
                    |  APPROVED   | (Coordinator atomically increments tasks_used; hydrates outside gitdir)
                    +------+------+
                           | Spawn restricted `codex exec` / `codex exec resume`
                           v
                    +------+------+
                    |   RUNNING   | (Lender sends 15s heartbeats w/ epoch N; 1 task per lender)
                    +------+------+
                           | `codex exec` finishes, commits turn baseline, passes secret gate
                           v
                    +------+------+
                    | RESULT_READY| (Result E2EE blob stored; ledger recorded ONCE if succeeded;
                    +------+------+  execution slot released; workspace idle TTL 30m)
                           |
                           | Borrower downloads, verifies, decrypts, persists atomically, ACKs
                           v
                 +---------+---------+
                 |  TURN_COMPLETED   | (Borrower cross-checks usage vs ledger)
                 +----+---------+----+
                      |         |
       `tb followup`  |         | `tb close` or idle TTL expiry
                      v         v
        +-------------+---+   +-+----------+
        | FOLLOW-UP TURN  |   |   CLOSED   | (Lender wipes run_dir completely)
        | (turn n+1 ->    |   +------------+
        |  same lender -> |
        |  LEASED..REVIEW)|
        +-----------------+

Non-normal turn outcomes:
- INTERRUPTED : Lender WS heartbeat missed > 45s or process crashed mid-turn; slot released;
                new epoch invalidates stale lender results; borrower prompted for explicit reroute.
- FAILED      : Codex runtime error, output secret gate triggered, mode mismatch, or execution timeout; slot released.
- CANCELLED   : Borrower cancelled (`POST /v1/tasks/:id/cancel`) or lender killed; slot released.
- EXPIRED     : Lease upload window (60s) or idle task TTL exceeded; slot released.
```

### 4.2 Gate Slot Release & Fencing Invariants

1. **Monotonic `lease_epoch`:** Every turn lease receives a unique monotonically increasing integer `lease_epoch` generated by `tbd`. Every state-mutating lender request (`decision`, `heartbeat`, `result`) must supply `lease_epoch`, and `tbd` rejects stale epochs with `409 STALE_EPOCH`.
2. **Exact Gate Slot Release (`gates.active_task_id`):**
   - Locked atomically (`BEGIN IMMEDIATE`) at `LEASED`.
   - Released atomically when a turn enters ANY of: `REJECTED`, `REVIEW_EXPIRED`, `RESULT_READY`, `INTERRUPTED`, `FAILED`, `CANCELLED`, or `EXPIRED`.
   - Note: Releasing `active_task_id` at `RESULT_READY` lets the lender accept new tasks if idle, while preserving `<run_dir>` on disk for up to `session_idle_ttl` (default `30m`, max `3` retained workspaces per lender) so follow-ups can resume without holding the whole lender hostage.
3. **Gate Counters (`tasks_used`, `tokens_used`):**
   - `tasks_used` increments **only** when a turn of a newly active task transitions `PENDING_REVIEW -> APPROVED` (never incremented on `REJECTED`, `REVIEW_EXPIRED`, or follow-up turns of the same task).
   - `tokens_used` is a soft cap checked prior to lease matching and accumulates across all turns of completed `codex exec` runs.

### 4.3 Phase 1 & Phase 2 End-to-End Execution Flow

1. **Pre-Flight Pack & Scan (Before Lease):** Borrower collects tracked working files (`git ls-files -z`), validates sizes, runs local secret regex scan, and prepares the snapshot archive **before** requesting a lease (preventing local scans or `--dry-run` from eating into the 60s lease window).
2. **Phase 1 Lease (`POST /v1/tasks/lease`):**
   - Borrower specifies `mode` (`"read-only"` default, or `"workspace-write"` with `--write`), optional verified `target_peer`, `estimated_bytes`, and optional opaque/short label.
   - Coordinator matches an `OPEN` non-expired gate where `active_task_id IS NULL`, `tasks_used < max_tasks`, `tokens_used < max_tokens`, and (`mode != "workspace-write"` OR `allow_write == 1`).
   - Borrower verifies returned lender keys against locally pinned & verified `@handle ↔ peer_id` record in `peers.json`.
3. **Phase 2 Request Upload (`POST /v1/tasks/:id/turns/:n/request`):**
   - Borrower encrypts `{ prompt, mode, model_hint?, manifest, archive_tar_gz }` under `lease_epoch` and `lender.enc_pub`, signing the envelope with `borrower.sign_priv`.
4. **Lender Fetch, Verification, Replay Check & Quarantine:**
   - Lender downloads encrypted blob via `GET /v1/blobs/:blobId` (notified over WS or fallback poll).
   - Lender verifies Ed25519 signature against verified `borrower.sign_pub`, decrypts AEAD envelope, verifies `aad.task_id`, `aad.turn_index`, `aad.lease_epoch`, `aad.mode === lease.mode`, and **independently checks local gate capability** (`mode !== "workspace-write" || localGate.allowWrite === true`).
   - Lender checks `seen-turns.json` to reject any replayed `(task_id, turn_index)`.
   - Lender persists decrypted payload atomically into `~/.local/state/token-bank/runs/<run_id>/` and **only then** calls `POST /v1/blobs/:blobId/ack` (`BURN`).
   - Lender runs strict archive validation (Section 6.2), extracts to inert `<run_dir>/quarantine`, runs deterministic static risk heuristics, and notifies `tbd` (`PENDING_REVIEW`, `review_expires = now + review_timeout_sec`).
5. **Pre-Acceptance Review & Atomic Approval Gate:**
   - Under `--review manual` (default) or `--review agent`, `tb share` displays the risk verdict and a freshly generated random 6-character TUI confirmation code, waiting up to `review_timeout_sec` (default `300s`).
   - Owner inspects via `tb inspect <task-id>` and executes `tb approve <task-id> --code <6-char>` (or `[a]` in TUI) or `tb reject <task-id>` (`[r]`).
   - On approve, lender **first** sends `POST /v1/tasks/:id/turns/:n/decision` with `{ decision: "approve", lease_epoch }` and **waits for `200 OK`** (confirming atomic `PENDING_REVIEW -> APPROVED` transition prior to timeout/cancel) **before** touching git or spawning `codex exec`.
   - On `REJECTED`, `REVIEW_EXPIRED`, or non-200 race loss: lender wipes `<run_dir>` (`rm -rf`), does NOT run Codex, and exits turn cleanly.
6. **Execution, Incremental Git Diff & Output Gate:**
   - Lender promotes files from `quarantine` to `<run_dir>/workspace`, initializes/commits isolated baseline in `<run_dir>/gitdir`, runs restricted `codex exec` / `codex exec resume`, commits Turn `n` tree on success, computes incremental diff (Section 6.3), and runs the **Output Secret Hard-Block Gate** (Section 5.2 Layer 6).
7. **Result Upload & Canonical Ledger Commit:**
   - Lender encrypts `{ status, assistant_message, patch_diff, changed_files, usage, base_tree_sha256, result_tree_sha256, duration_ms }` for `borrower.enc_pub`, persists a local outbound retry copy until upload succeeds, and calls `POST /v1/tasks/:id/turns/:n/result` (with `lease_epoch`, `status`, and token `usage`).
   - Coordinator verifies `status === "running"` and matching `lease_epoch`, transitions turn to `RESULT_READY`, releases `active_task_id`, and **writes `ledger_entries` here and nowhere else** (only when `status === "succeeded"`, idempotent on `(task_id, turn_index)`).
8. **Borrower Fetch-Before-ACK & Cross-Check:**
   - Borrower receives `RESULT_READY` via WS (or offline `GET /v1/tasks/:id`), downloads result blob, verifies Ed25519 signature, decrypts, validates signed usage against coordinator ledger counters, persists atomically to `~/.local/state/token-bank/tasks/<task_id>/turn-<n>/`, and **only then** ACKs (`POST /v1/blobs/:blobId/ack`) to burn the result blob.

### 4.4 Multi-Turn Follow-Ups & Explicit Failover Consent

- **Every turn requires owner approval:** Follow-up turns (`turn_index >= 2`) ALWAYS enter `PENDING_REVIEW` on the lender host so a benign Turn 1 cannot smuggle a malicious Turn 2 prompt.
- **Same-Lender Resume (Preferred):**
  - If the original lender is still online with an open compatible gate and retains `<run_dir>`, `tbd` issues a new `lease_epoch` targeting that lender (`turn_index = n + 1`).
  - Borrower sends ONLY `{ prompt, mode, expected_base_tree_sha256 }` encrypted for the original lender.
  - Notice explicitly: **borrower manual local edits made between Turn `n` and Turn `n+1` are NOT automatically synced to the lender's preserved workspace** on same-lender resume. `tb followup` hashes the borrower's tracked files and compares against `result_tree_sha256` from Turn `n`; if local edits occurred, `tb followup` warns and requires either `--allow-diverged-resume` or `--resync` (which dispatches a fresh full snapshot as a new session).
- **Disconnect, Expiry, or Missing Workspace Failover (Never Silent):**
  - If the original lender is offline, closed, lost `<run_dir>` after `session_idle_ttl`, or missed heartbeats (`> 45s`, moving turn to `INTERRUPTED` with a new `lease_epoch` invalidating any late straggler results):
    - **Token Bank NEVER silently sends code to another peer.**
    - `tb` checks locally verified peers and prompts explicitly with the **exact named candidate peer and fingerprint**:
      `"Original lender @bob is offline. Re-encrypt fresh local snapshot + summary and dispatch specifically to verified peer @carol (fp: 7a11:...)? [y/N]"`
    - Only after explicit confirmation (`y`) or `--confirm-reroute @carol` does `tb` request a lease locked exclusively to `@carol` (never wild-carding to a fourth peer).

---

## 5. Host-Native `codex exec` Runner & Seven-Layer Security Model

All Codex CLI flags and profile semantics below were verified locally against `codex-cli 0.170.0`.

### 5.1 Verified `codex-cli 0.170.0` Isolation & Invocation Contract

#### Preflight Sandbox Decoy Probe (`tb doctor` and `tb share` startup)

Before `tb share` opens any gate, it runs deterministic read/write probes using `codex sandbox -P tb` against synthetic non-secret decoy files:
1. Create temporary decoy files in a host path outside the probe workspace, in a sibling fake run directory, and in `/tmp`.
2. Execute `codex sandbox -P tb -C <probe_ws>` with the exact `permissions.tb.filesystem` profile and verify:
   - Reading the decoy credential file fails (`Operation not permitted` / `EACCES`).
   - Reading the sibling run directory fails.
   - Reading and writing `/tmp` and `$TMPDIR` fails.
   - Writing inside `<probe_ws>` fails when testing `read-only` profile.
3. **Fail-Closed Gate:** If ANY probe succeeds unexpectedly (e.g., an unsupported Linux kernel lacking Landlock/unprivileged restrictions), `tb doctor` reports `SANDBOX_READ_ISOLATION_UNAVAILABLE` and **`tb share` refuses to open**, advising the operator to run under a dedicated low-privilege OS user or container instead.

#### Isolated Runtime Environment & Auth Handling (`file` vs `keyring`)

Each run creates an isolated empty `HOME=<run_dir>/home` and per-task `CODEX_HOME=<run_dir>/codex-home` (`0700`) so personal skills, memories, plugins, `history.jsonl`, and other borrowers' `sessions/` cannot leak into or persist after a task.

- **Detect credential store** before task start (`codex login status` + read-only check of host `$REAL_CODEX_HOME/config.toml` `cli_auth_credentials_store`):
  - **`file` store (`$REAL_CODEX_HOME/auth.json` exists):** Under an exclusive lockfile, copy `auth.json` (`0600`) to `<run_dir>/codex-home/auth.json` and pass `-c cli_auth_credentials_store="file"`. On clean exit, compare SHA-256 and `last_refresh` timestamp; atomically write back ONLY if the task refreshed the token to a strictly newer `last_refresh` timestamp.
  - **`keyring` store (`cli_auth_credentials_store = "keyring"`):** Pass `-c cli_auth_credentials_store="keyring"` explicitly so `--ignore-user-config` does NOT drop keyring auth and break login. (Note: when keyring store is active, `auth.json` does not exist; Layer 6 skips `auth.json` byte matching while relying on OS read-denial + `identity.json` key buffers + generic secret patterns.)

#### Turn 1 (Fresh Session)

```bash
# Spawned with:
#   env: { PATH, HOME: "<run_dir>/home", CODEX_HOME: "<run_dir>/codex-home", TMPDIR: "<run_dir>/tmp" }
codex exec \
  --ignore-user-config \
  --ignore-rules \
  -c default_permissions="tb" \
  -c 'permissions.tb.filesystem={":minimal"="read","<run_dir>/workspace"="<read|write>","<run_dir>/codex-home"="none","<run_dir>/gitdir"="none","<run_dir>/quarantine"="none","<real_home>"="none","<real_codex_home>"="none","<tb_data_root>"="none","/tmp"="none","/private/tmp"="none","<os_tmpdir>"="none"}' \
  -c permissions.tb.network.enabled=false \
  -c web_search="disabled" \
  -c project_doc_max_bytes=0 \
  -c shell_environment_policy.inherit="none" \
  -c approval_policy="never" \
  -c cli_auth_credentials_store="<file|keyring>" \
  --disable memories \
  --disable plugins \
  --disable remote_plugin \
  --disable plugin_sharing \
  --disable skill_mcp_dependency_install \
  -C <run_dir>/workspace \
  --skip-git-repo-check \
  --json \
  -o <last_message_file> \
  [-m <allowed_model>] \
  -
```

- Prompt is fed exclusively via `stdin` (`-`).
- `thread_id` (UUID) is parsed explicitly from the JSONL `thread.started.thread_id` event, and token usage from `turn.completed.usage`.
- `model_hint` from borrower is applied via `-m` **only if** it matches lender's `--allowed-models` list (or lender passes `--model` to force a model; otherwise omitted to use lender default).

#### Follow-Up Turns (`codex exec resume`)

> **Verified CLI constraint (`codex-cli 0.170.0`):** `codex exec resume` does NOT accept `-s` (`--sandbox`) or `-C` (`--cd`) flags.

Therefore, for Turn `>= 2`, the runner sets `cwd: <run_dir>/workspace` in `child_process.spawn` (alongside the same isolated `env` and `-c` restricted permission profile):

```bash
# Executed with spawn cwd = <run_dir>/workspace
codex exec resume \
  --ignore-user-config \
  --ignore-rules \
  -c default_permissions="tb" \
  -c 'permissions.tb.filesystem={...same restricted map...}' \
  -c permissions.tb.network.enabled=false \
  -c web_search="disabled" \
  -c project_doc_max_bytes=0 \
  -c shell_environment_policy.inherit="none" \
  -c approval_policy="never" \
  -c cli_auth_credentials_store="<file|keyring>" \
  --disable memories \
  --disable plugins \
  --disable remote_plugin \
  --disable plugin_sharing \
  --disable skill_mcp_dependency_install \
  --skip-git-repo-check \
  --json \
  -o <last_message_file> \
  <thread_id> \
  -
```

#### Cleanup on `tb close`, Rejection, or Idle Expiry

1. Delete the entire `<run_dir>` (`rm -rf <run_dir>`), destroying `quarantine`, `workspace`, `gitdir`, `home`, and per-task `codex-home` (`sessions/`, `history.jsonl`).
2. Because each task runs with its own `CODEX_HOME=<run_dir>/codex-home`, zero prompt transcripts or `history.jsonl` entries remain in the lender's personal `~/.codex`. (As belt-and-suspenders, if a valid UUID `thread_id` somehow exists in default store, run `codex delete --force <thread_id>` only when UUID validation passes.)

#### Explicitly Forbidden Flags

The runner **must never** emit `--trust`, `--dangerously-bypass-approvals-and-sandbox`, `--dangerously-bypass-hook-trust`, or `-s danger-full-access` (enforced by unit tests + static assertions).

### 5.2 Seven Defense-in-Depth Security Layers

1. **Layer 1 — Borrower Pre-Flight Bundler & Secret Scanner:**
   - Packs **tracked working files only** by default (`git ls-files -z`), skipping deleted tracked files, gitlinks/submodules, and LFS pointer stubs. Untracked files require explicit `--include-untracked` or `--include <path>`.
   - Always excludes `.git/`, `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `id_rsa*`, `id_ed25519*`, `node_modules/`, and single files `> 2 MB` (total compressed cap `20 MB`).
   - Scans included text files for secret patterns (`sk-*`, AWS keys, `ghp_*`/`github_pat_*`, JWTs, PEM blocks) prior to lease; `--dry-run` previews exact file list without leasing.
2. **Layer 2 — Invite Auth, Verified Peer Pinning & Domain-Separated E2EE:**
   - Single-use invites, Ed25519 signed API/WS calls, mandatory 128-bit fingerprint verification (`tb peers verify`), and per-turn fenced X25519 + HKDF-SHA256 + AES-256-GCM encryption.
3. **Layer 3 — Lender Inert Quarantine, Pre-Acceptance Risk Review & Unforgeable TTY Approval:**
   - **Strict unpack & inert quarantine:** Archive validated strictly (Section 6.2) into `<run_dir>/quarantine` (`0700`) with zero `git init`, zero hooks, and zero script execution. Auto-discovered agent/editor/shell configs (`AGENTS.md`, `CLAUDE.md`, `.codex/`, `.claude/`, `.mcp.json`, `.envrc`, `.vscode/tasks.json`, `.mise.toml`, `.pre-commit-config.yaml`) are detected, highlighted as high-priority risk flags, and never loaded by `tb`.
   - **Deterministic static risk heuristics:** Scans prompt + manifest + text contents for shell/install hooks (`postinstall`, `Makefile`, `.sh`), obfuscated/base64 payloads, references to `.codex`, `auth.json`, `.ssh`, hidden/bidi Unicode, and mode/prompt mismatch.
   - **Pure-data inspection (`tb inspect <task-id> [--json]`):** Wraps prompt inside `<<<UNTRUSTED_TASK_PROMPT>>> ... <<<END_UNTRUSTED_TASK_PROMPT>>>` with bounded excerpts so the lender's local agent can read safely without executing quarantine files.
   - **Optional sandboxed automated pre-screener (`--review agent` & `--reviewer-cmd`):**
     - Built-in `--review agent` runs **in a trusted empty directory** (`<run_dir>/review-cwd`)—NEVER `-C <quarantine_dir>`—with a restricted profile (`permissions.tb_review.filesystem={":minimal"="read", "<review_cwd>"="read", "<quarantine>"="none", ...}`), network disabled, `--ephemeral`, `--output-schema <risk_report_schema.json>`, reading **only** bounded `tb inspect --json` data via `stdin`. (Note: built-in Codex screening spends a small amount of the lender's own Codex quota; never billed to borrower.)
     - Pluggable `--reviewer-cmd "<cmd>"` runs inside empty trusted `cwd` with minimal env (`PATH` only), `60s` timeout, passes bounded `tb inspect --json` on `stdin`, reads `RiskReport` JSON (`{ risk_level, summary, findings, recommended_action }`) on `stdout`, and **fails closed** (`REVIEWER_ERROR` -> manual review) on non-zero exit, timeout, or invalid JSON.
   - **Unforgeable approval (`tb share` IPC + TTY + TUI code):** `tb share` listens on `~/.local/state/token-bank/run/share-<pid>.sock` (`0700` dir, `0600` socket, zero native C++ addons) paired with a `0600` per-session 32-byte random `share-<pid>.token` verified with `timingSafeEqual` on every request (both directory and files are denied `"none"` in `permissions.tb.filesystem`). `tb approve <task-id> --code <6-char>` requires an interactive TTY (`process.stdin.isTTY`), exact `(task_id, turn_index, content_sha256)` binding, and the one-time 6-character code displayed **only** inside the `tb share` TUI.
4. **Layer 4 — `read-only` Default Gate & Local Mode Enforcement:**
   - `tb share` defaults to `allow_write = false`. Lender checks `lease.mode === decryptedPayload.mode` AND `(mode !== "workspace-write" || localGate.allowWrite === true)` before `PENDING_REVIEW` and before `RUNNING`, rejecting replays via `seen-turns.json`.
5. **Layer 5 — Verified OS Read/Write Isolation & Environment Stripping:**
   - Uses `codex-cli 0.170.0` restricted `permissions.tb.filesystem` profile (`:minimal=read`, workspace=`read|write`, `/tmp` & `$HOME` & `~/.codex` & `~/.local/state/token-bank` = `none`), network disabled, web search disabled, `project_doc_max_bytes=0`, `shell_environment_policy.inherit="none"`, isolated `HOME`/`CODEX_HOME`, disabled memories/plugins, and startup fail-closed decoy probes.
6. **Layer 6 — Lender Output Secret Hard-Block Gate:**
   - Before encrypting any result, scans output buffers (`Buffer` comparisons wiped via `buf.fill(0)` after use—no false claims about immutable JS strings) against:
     - Lender `identity.json` private key bytes (`sign_priv`, `enc_priv`)
     - `$RUN_CODEX_HOME/auth.json` token bytes (when file auth is active)
     - Raw secrets / high-entropy markers and standard credential regexes (`sk-`, `Bearer `, JWT `eyJ...`, PEM blocks, `ghp_`, `github_pat_`)
   - Any match hard-aborts transmission (`OUTPUT_SECRET_BLOCKED`), resets/wipes workspace, and alerts the lender.
7. **Layer 7 — Single Concurrency, Timeout, Instant Kill & Full Run Cleanup:**
   - Strict `1` active task per lender, configurable per-turn timeout (`15m`), dedicated child process-group spawn (`detached: true` + `kill(-pid, 'SIGTERM')` -> `SIGKILL` after `3s`) on kill/abort/shutdown, orphan run cleanup on `tb share` startup, and full `rm -rf <run_dir>` on close or expiry.

### 5.3 Honest Threat Model

| Threat Vector | Mitigation in Token Bank | Residual Risk |
|---|---|---|
| **Sandboxed command reading lender keys, SSH, `auth.json`, or sibling tasks** | Verified `permissions.tb.filesystem` denies `$HOME`, `~/.codex`, `~/.local/state/token-bank`, `/tmp`, `/private/tmp`; isolated `HOME` & per-task `CODEX_HOME`; startup decoy probe fails closed if OS sandbox cannot deny reads | Restricts model-spawned shell/tool processes; the `codex` host binary itself still executes under the lender's OS UID. For strict kernel UID isolation, run `tb share` under a dedicated low-privilege OS user. |
| **Untrusted archive exploiting host `git` outside sandbox** | Strict member validation (regular files/dirs only, no `.git/`, no symlinks/hardlinks) + out-of-workspace `gitdir` + `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_NOSYSTEM=1`, `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.attributesfile=/dev/null` | Relies on `git` respecting config flags and strict pre-extraction validation. |
| **Prompt injection in task or files tricking pre-acceptance reviewer** | Review runs in empty trusted `cwd` with no quarantine access (only bounded `tb inspect --json` data); `tb approve` requires interactive TTY + one-time code shown only in `tb share` TUI | Social-engineering prose could still mislead a human owner; mitigated by displaying deterministic static flags alongside review summary. |
| **Malicious lender sending dangerous diff back to borrower** | `tb diff` flags symlinks, binary diffs, mode bits, and hook/script paths; `tb apply` blocks symlinks, `.git/` edits, and binary diffs by default | Borrower must still inspect non-binary source edits before running local tests. |
| **Coordinator MITM or snooping on code/prompts** | Mandatory 128-bit out-of-band fingerprint verification (`tb peers verify`), per-turn E2EE, and filesystem blob unlink on `ACK` | Metadata (who paired with whom, timestamps, byte counts, token totals) remains visible to coordinator; SSD physical blocks are not wiped on `unlink`. |

---

## 6. Repository Bundling, Quarantine & Local Patch Application

### 6.1 Borrower Tracked-Only Snapshot Packing (Pre-Lease)

1. Enumerate **tracked working files only** via `git ls-files -z` (skipping missing/deleted tracked entries, submodules/gitlinks, and LFS pointer files). Outside a Git repository, require explicit `--include <path>` or confirm directory walk honoring `.gitignore`. Untracked files require `--include-untracked` or `--include <path>`.
2. Filter hard-excluded sensitive patterns (`.git/`, `.env*`, `*.pem`, `*.key`, `*.p12`, `id_rsa*`, `id_ed25519*`, `node_modules/`), reject symlinks, enforce `2 MB` per-file / `20 MB` compressed limits, and run local regex secret scan.
3. Build `manifest.json` (`[{ path, mode, size, sha256 }]`) and deterministic `tar.gz` archive (normalized `mtime=0`, uid/gid `0`).

### 6.2 Strict Receiver Validation & Out-of-Workspace Git Baseline

1. **Before entering `PENDING_REVIEW`**, the lender unpacker inspects every tar entry before writing to disk:
   - Allow **only** regular files (`0`) and directories (`5`). Reject symlinks, hardlinks, FIFOs, character/block devices.
   - Reject absolute paths, `..` traversal, NUL bytes, `.git` / `.git/**` paths, and case-insensitive path collisions (critical on APFS/macOS).
   - Clamp file permissions strictly (`0644` or `0755`; strip setuid/setgid/sticky bits).
   - Enforce max `5,000` files, max `2 MB` single file, max `100 MB` uncompressed total.
   - Recompute SHA-256 of extracted files and confirm exact 1:1 match with signed `manifest.json`.
2. **After `APPROVED`**, promote files to `<run_dir>/workspace` and manage Git **strictly outside the workspace** (`<run_dir>/gitdir`):
   ```bash
   # Env: GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0 GIT_LFS_SKIP_SMUDGE=1
   GIT_BASE=(
     git
     --git-dir="$RUN_DIR/gitdir"
     --work-tree="$RUN_DIR/workspace"
     -c core.hooksPath=/dev/null
     -c core.fsmonitor=false
     -c core.autocrlf=false
     -c core.symlinks=false
     -c core.pager=cat
     -c core.attributesfile=/dev/null
     -c diff.external=
     -c filter.lfs.process=
     -c filter.lfs.clean=
     -c filter.lfs.smudge=
   )
   "${GIT_BASE[@]}" init -q --template=
   "${GIT_BASE[@]}" add -A
   "${GIT_BASE[@]}" commit -q --no-verify -m "turn-0-baseline" --allow-empty
   ```

### 6.3 Per-Turn Incremental Diff & Safe Borrower Application

- **Lender per-turn diff (`workspace-write` only):**
  - After Turn `n` succeeds and before encryption, compute incremental patch from commit `turn-(n-1)` to current working tree (`"${GIT_BASE[@]}" add -N . && "${GIT_BASE[@]}" diff --no-ext-diff --no-textconv --no-renames --binary HEAD`), record `base_tree_sha256`, commit `turn-n` (`--no-verify`), and record `result_tree_sha256`.
  - If Turn `n` fails, times out, is cancelled, or triggers the Output Secret Hard-Block Gate, reset `<run_dir>/workspace` cleanly back to `turn-(n-1)` (`checkout --force` + clean untracked files) or tear down `<run_dir>`.
- **Borrower `tb diff <task-id>` & `tb apply <task-id>`:**
  - `tb diff` escapes untrusted ANSI/terminal control sequences and prominently flags binary diffs, executable/mode changes, symlinks (`120000`), deletions, and sensitive paths (`.git/`, `.husky/`, `.github/workflows/`, `package.json`, `.vscode/`, `.envrc`, `Makefile`, `AGENTS.md`).
  - `tb apply` refuses `.git/` paths, symlinks, and binary diffs by default (requires `--allow-binary` for binary patches), prompts if sensitive hook/config files are touched, runs `git apply --check`, and applies cleanly without auto-committing (using `--intent-to-add` inside Git repos so newly created files remain visible to `computeLocalTrackedTreeSha256` across multi-turn follow-ups).

---

## 7. Soft Ledger & Accounting

Token Bank uses a transparent **honor-system soft ledger**—no hard enforcement, no debt blocking.

### 7.1 Single Canonical Commit Point & Usage Semantics

- **Successful turns only:** Failed, rejected, review-expired, cancelled, interrupted, or secret-blocked turns are recorded in `turns` metadata for observability and **never** billed to `ledger_entries`.
- **Single commit point:** `tbd` commits a `ledger_entries` row atomically inside `POST /v1/tasks/:id/turns/:n/result` **only** when `status === "succeeded"` and `lease_epoch` matches (`UNIQUE(task_id, turn_index)`).
- **Pre-screening quota distinction:** `--review manual` spends zero Codex quota. Optional built-in `--review agent` spends a small amount of the lender's own Codex quota locally; that screening spend is **not** charged to the borrower in `ledger_entries`.
- **Cross-check:** The signed encrypted result bundle returned directly to the borrower also carries the lender's `usage`; `tb` compares it against `tbd`'s ledger record and flags any discrepancy.
- **Usage source:** Parsed from `turn.completed.usage` (`input_tokens`, `cached_input_tokens`, `output_tokens`) in `codex exec --json`.

### 7.2 Equivalent Net Points Formula

```text
uncached_input = max(0, input_tokens - cached_input_tokens)
points = round(
  uncached_input      * 1.0 +
  cached_input_tokens * 0.1 +
  output_tokens       * 4.0
)
```

Lender earns `+points` (`lent_points`), Borrower accrues `-points` (`borrowed_points`), and `net_points = lent_points - borrowed_points`. `tb ledger` displays raw token columns alongside `Net Points`.

---

## 8. CLI & Terminal TUI Specification

### 8.1 Coordinator (`tbd`)

| Command | Purpose | Key Flags |
|---|---|---|
| `tbd serve` | Start HTTP + WebSocket coordinator | `--addr` (`127.0.0.1:8443`), `--db` (`./token-bank.db`), `--blob-dir` (`./blobs`), `--blob-ttl` (`900`), `--result-ttl` (`86400`) |
| `tbd invite create` | Mint a single-use invite token | `--label <name>`, `--ttl <duration>` (`24h`) |
| `tbd invite list` | List active/redeemed invites | `--all` |
| `tbd invite revoke <id>` | Revoke an unused invite | — |
| `tbd members` | List registered members & 128-bit fingerprints | — |
| `tbd members revoke <peer>` | Revoke a member and close their active gates | — |

### 8.2 Client (`tb`)

| Command | Purpose | Key Flags & Defaults |
|---|---|---|
| `tb join <url>` | Register keys and join a coordinator (reads invite via hidden prompt or `--invite-stdin`) | `--name <handle>`, `--invite-stdin` |
| `tb doctor` | Verify Node `>= 22.13`, Git, `codex --version`, `codex login status`, coordinator reachability, and run live sandbox decoy isolation probes | `--json` |
| `tb peers` | Show pinned peers and 128-bit fingerprints; verify out-of-band | `verify <@peer> <fingerprint>` |
| `tb share` | Run preflight probes, open manual lender gate, start IPC socket & live TUI | `--hours <N>` (`2`), `--max-tasks <N>` (`3`), `--max-tokens <N>` (`500k`), `--allow-write` (`false`), `--review <manual\|agent>` (`manual`), `--reviewer-cmd <cmd>`, `--review-timeout <dur>` (`5m`), `--allowed-models <list>`, `--session-idle-ttl <dur>` (`30m`), `--task-timeout <dur>` (`15m`), `--no-tui` |
| `tb inspect <task-id>` | Print pure-data task metadata, untrusted prompt, manifest, static flags, and reviewer report | `--json` |
| `tb approve <task-id>` | Approve a `PENDING_REVIEW` turn (requires interactive TTY + one-time TUI code) | `--code <6-char>` |
| `tb reject <task-id>` | Reject a `PENDING_REVIEW` turn and immediately wipe quarantine | `--reason <text>` |
| `tb pool` | List currently open gates, modes (`read-only` / `write`), and remaining capacity | `--json` |
| `tb run "<prompt>"` | Pre-scan & pack tracked files, match/lease verified peer, encrypt & run | `--write` (`false`), `--to <@peer>`, `--model <name>`, `--include-untracked`, `--include <path>`, `--trust-on-first-use`, `--dry-run`, `--wait <dur>` (`30s`), `--detach` |
| `tb status [task-id]` | Show active/recent tasks, turn states, and fetch pending results offline | `--watch` |
| `tb diff <task-id>` | Print decrypted report, usage, risk flags, and incremental `git diff` | `--turn <n>` |
| `tb apply <task-id>` | Safely apply decrypted `git diff` to local working tree | `--3way`, `--allow-binary`, `--turn <n>` |
| `tb followup <task-id> "<prompt>"` | Send follow-up turn (same verified lender or explicit confirmation to reroute) | `--confirm-reroute <@peer>`, `--resync`, `--allow-diverged-resume`, `--detach` |
| `tb close <task-id>` | Close task and instruct lender to wipe `<run_dir>` | — |
| `tb cancel <task-id>` | Cancel an active task or matching request | — |
| `tb ledger` | Display soft ledger table across all peers | `--since <30d\|7d\|all>`, `--me`, `--json` |

### 8.3 `tb share` Terminal TUI Layout

All untrusted prompt snippets and filenames rendered in the TUI are ANSI-control-escaped before display:

```text
┌─ Token Bank Lender Gate ──────────────────────────────────────────────────────┐
│ Identity: @alice (fp: a4f2:91c0:88be:19d4:3f01:...)  Coord: tb.example.com    │
│ Mode: READ-ONLY (--allow-write off)   Review: AGENT+OWNER   Concurrency: 1/1  │
│ Gate Remaining: 01h 42m 18s  |  Tasks: 1 / 3  |  Tokens: 48,210 / 500,000     │
├─ Pending Owner Decision ──────────────────────────────────────────────────────┤
│ Task #t_9c1a (from @bob, Turn 1, Epoch 4)   Status: PENDING_REVIEW (04:32)    │
│ Mode: read-only   Files: 14 (412 KB)   Approval Code (TUI only): 7K4P9M       │
│ Static Flags: none   Agent Verdict: LOW — "Read-only auth race review"        │
│ Prompt Preview: "Review auth middleware for session lease race conditions..." │
├─ Recent Events ───────────────────────────────────────────────────────────────┤
│ 16:12:04  Lease accepted for t_9c1a (turn 1, epoch 4) from @bob               │
│ 16:12:06  Archive verified & unpacked to inert quarantine; static scan clean  │
│ 16:12:09  Sandboxed reviewer finished (recommended_action: approve)           │
└─ Controls: [a] Approve  [r] Reject  [i] Inspect  [d] Drain  [k] Kill  [q] Quit┘
```

---

## 9. Coordinator API & SQLite Schema

### 9.1 Authentication & Endpoints

Every authenticated HTTP request includes signed headers covering method, full path + query string, coordinator origin, timestamp (`<= 60s` drift), nonce (16B hex replay cache), and `SHA-256(body)`:
- `X-TB-Peer`, `X-TB-Timestamp`, `X-TB-Nonce`, `X-TB-Signature`

WebSocket (`/ws`) authenticates via Ed25519 signature over a server-issued 32-byte random challenge.

| Route / Channel | Purpose |
|---|---|
| `GET /v1/health` | Liveness check & protocol version |
| `POST /v1/join` | Redeem invite code and register `(handle, sign_pub, enc_pub, key_bind_sig)` |
| `GET /v1/peers` | List active members and public keys |
| `POST /v1/gates/open` | Open or renew lender gate (`allow_write`, `expires_at`, `max_tasks`, `max_tokens`) |
| `POST /v1/gates/close` | Close gate immediately (`drain` vs `kill`) |
| `GET /v1/pool` | Query open gates and remaining capacities |
| `POST /v1/tasks/lease` | Phase 1: match open gate, increment `lease_epoch`, lock slot, return lease + lender pubkeys |
| `GET /v1/tasks` | List tasks belonging to authenticated peer (supports `--detach` & offline recovery) |
| `GET /v1/tasks/:id` | Fetch task + per-turn state, `lease_epoch`, and pending `result_blob` ID |
| `POST /v1/tasks/:id/cancel` | Cancel an active/matching/pending task and release slot |
| `POST /v1/tasks/:id/turns/:n/request` | Phase 2: upload E2EE request blob (written to `blobs/<blob_id>.bin`) |
| `GET /v1/blobs/:blobId` | Idempotent download of E2EE blob (authorized sender/recipient only) |
| `POST /v1/blobs/:blobId/ack` | Idempotent confirm after local durable persistence; unlinks `blobs/<blob_id>.bin` |
| `POST /v1/tasks/:id/turns/:n/decision` | Atomic lender approval/rejection (`lease_epoch` fenced; returns `200 OK` before Codex runs) |
| `POST /v1/tasks/:id/turns/:n/result` | Upload E2EE result blob + status + token usage; commits `ledger_entries` if `succeeded` |
| `POST /v1/tasks/:id/followup` | Request follow-up turn (`lease_epoch`); returns `REROUTE_CONFIRM_REQUIRED` if original lender offline |
| `POST /v1/tasks/:id/close` | Mark task `CLOSED` and signal lender cleanup via WS / poll |
| `GET /v1/ledger` | Query aggregated & per-turn soft-ledger stats |
| `WS /ws` | Bi-directional channel for `TASK_ASSIGNED`, `TURN_PENDING_REVIEW`, `TURN_REJECTED`, `RESULT_READY`, `TASK_CLOSED`, `TASK_CANCELLED`, and `HEARTBEAT` |

### 9.2 SQLite Metadata Schema (`node:sqlite`, Blobs Stored on Filesystem)

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA secure_delete = ON;

CREATE TABLE invites (
  invite_id      TEXT PRIMARY KEY,
  token_hash     TEXT NOT NULL UNIQUE,
  label          TEXT,
  expires_at     INTEGER NOT NULL,
  redeemed_by    TEXT,
  redeemed_at    INTEGER,
  revoked_at     INTEGER,
  created_at     INTEGER NOT NULL
);

CREATE TABLE members (
  peer_id        TEXT PRIMARY KEY,
  handle         TEXT NOT NULL UNIQUE,
  sign_pub       TEXT NOT NULL,
  enc_pub        TEXT NOT NULL,
  key_bind_sig   TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'active', -- active | revoked
  created_at     INTEGER NOT NULL
);

CREATE TABLE gates (
  peer_id        TEXT PRIMARY KEY REFERENCES members(peer_id),
  status         TEXT NOT NULL,                  -- OPEN | DRAINING | CLOSED
  allow_write    INTEGER NOT NULL DEFAULT 0,     -- 0 = read-only, 1 = workspace-write allowed
  max_tasks      INTEGER NOT NULL,
  tasks_used     INTEGER NOT NULL DEFAULT 0,
  max_tokens     INTEGER NOT NULL,
  tokens_used    INTEGER NOT NULL DEFAULT 0,
  active_task_id TEXT,
  opened_at      INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL,
  last_heartbeat INTEGER NOT NULL
);

CREATE TABLE tasks (
  task_id        TEXT PRIMARY KEY,
  borrower_id    TEXT NOT NULL REFERENCES members(peer_id),
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  mode           TEXT NOT NULL,                  -- read-only | workspace-write
  status         TEXT NOT NULL,                  -- ACTIVE | CLOSED | FAILED | CANCELLED | EXPIRED
  current_turn   INTEGER NOT NULL DEFAULT 1,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  closed_at      INTEGER
);

CREATE TABLE turns (
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  turn_index     INTEGER NOT NULL,
  lease_epoch    INTEGER NOT NULL,
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  status         TEXT NOT NULL,                  -- MATCHING | LEASED | UPLOADED | PENDING_REVIEW | APPROVED | RUNNING | RESULT_READY | TURN_COMPLETED | REJECTED | REVIEW_EXPIRED | INTERRUPTED | FAILED | CANCELLED | EXPIRED
  request_blob   TEXT,
  result_blob    TEXT,
  input_tokens   INTEGER NOT NULL DEFAULT 0,
  cached_tokens  INTEGER NOT NULL DEFAULT 0,
  output_tokens  INTEGER NOT NULL DEFAULT 0,
  duration_ms    INTEGER NOT NULL DEFAULT 0,
  error_code     TEXT,
  lease_expires  INTEGER NOT NULL,
  review_expires INTEGER,
  created_at     INTEGER NOT NULL,
  completed_at   INTEGER,
  PRIMARY KEY (task_id, turn_index)
);

CREATE TABLE blobs (
  blob_id        TEXT PRIMARY KEY,
  task_id        TEXT NOT NULL,
  turn_index     INTEGER NOT NULL,
  lease_epoch    INTEGER NOT NULL,
  sender_id      TEXT NOT NULL,
  recipient_id   TEXT NOT NULL,
  kind           TEXT NOT NULL,                  -- request | result
  size_bytes     INTEGER NOT NULL,
  storage_path   TEXT NOT NULL,                  -- relative path under blob-dir: blobs/<blob_id>.bin
  acked_at       INTEGER,
  expires_at     INTEGER NOT NULL,
  created_at     INTEGER NOT NULL
);

CREATE TABLE ledger_entries (
  entry_id       TEXT PRIMARY KEY,
  task_id        TEXT NOT NULL,
  turn_index     INTEGER NOT NULL,
  borrower_id    TEXT NOT NULL REFERENCES members(peer_id),
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  mode           TEXT NOT NULL,
  input_tokens   INTEGER NOT NULL,
  cached_tokens  INTEGER NOT NULL,
  output_tokens  INTEGER NOT NULL,
  duration_ms    INTEGER NOT NULL,
  points         INTEGER NOT NULL,
  recorded_at    INTEGER NOT NULL,
  UNIQUE (task_id, turn_index)
);
```

---

## 10. Phased MVP Implementation Roadmap & Acceptance Criteria

1. **Phase 1 — Foundation (`packages/crypto` & `packages/protocol`):**
   - Implement Ed25519 + X25519 key generation, 128-bit fingerprint pinning, RFC 8785 canonical JSON + domain-separated length-prefixed signatures, HKDF-SHA256 + AES-256-GCM AEAD, and Zod schemas.
   - Unit tests + fixed cross-platform crypto test vectors.
2. **Phase 2 — Coordinator (`apps/server` / `tbd`):**
   - Implement `node:sqlite` (`BEGIN IMMEDIATE` transactions, `PRAGMA secure_delete = ON`), filesystem blob store (`blobs/<blob_id>.bin`), Ed25519 HTTP/WS auth, invite + member revocation, fenced `lease_epoch` matching, atomic decision updates, and single-point ledger commits.
3. **Phase 3 — Client CLI/TUI & Codex Runner (`apps/cli` / `tb`):**
   - Implement pre-lease tracked bundler (`git ls-files -z`), strict archive validator, inert quarantine + static risk scanner, sandboxed `--review agent` / `--reviewer-cmd`, pure-Node `0700`/`0600` Unix IPC socket + session token auth + TTY one-time TUI code `tb approve`, outside-workspace `git` helper, restricted `permissions.tb.filesystem` Codex runner (`exec` + `resume`), `tb doctor` decoy probes, `Buffer`-backed Output Secret Hard-Block Gate, and safe `tb diff`/`tb apply`.
4. **Phase 4 — MVP Release Acceptance Scenarios (macOS & Linux):**
   All eight scenarios must pass before tagging `v0.1.0`:
   1. **Host read isolation:** Decoy credentials, `identity.json`, `$REAL_CODEX_HOME`, `/tmp`, and sibling task directories cannot be read during Turn 1, `--review agent` screening, or `codex exec resume`.
   2. **Mandatory unforgeable approval:** Unapproved, timed-out, cancelled, tampered-manifest, or non-TTY / wrong-code turns never start; rejected turns wipe quarantine and record zero quota/ledger charge.
   3. **Local `read-only` enforcement:** Even if a compromised coordinator dispatches a `workspace-write` lease, a lender without `--allow-write` rejects it locally.
   4. **Crash-safe durable ACK:** Simulated crashes during download, signature check, atomic local save, and ACK confirm zero lost payloads.
   5. **Concurrency & fencing consistency:** Concurrent disconnect, reconnect, approval, timeout, cancel, and stale late-result uploads execute and bill at most once per turn.
   6. **Three-turn incremental diff loop:** Execute 3 sequential `workspace-write` turns, apply each turn incrementally on the borrower, and test mid-run failure rollback plus diverged local tree warning.
   7. **Explicit reroute consent:** Original lender disconnects or expires idle TTL; no ciphertext leaves the borrower until explicit confirmation of a specific named, fingerprint-verified replacement peer.
   8. **Full teardown & cleanup:** Verify normal `tb close`, kill (`-pid`), daemon restart orphan recovery, and TTL expiration leave zero `<run_dir>` or personal `~/.codex` session traces.
