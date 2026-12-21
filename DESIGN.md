# Token Bank — Architecture & Engineering Specification

> **Document Status:** Specification v0.1 (Docs-First). This document defines the complete engineering design for implementing the Token Bank MVP in TypeScript on Node.js.

---

## 1. Goals, Non-Goals & Scope

### 1.1 Goals

Token Bank enables **3–10 trusted friends** to pool unused rolling Codex subscription quota (ChatGPT Plus / Pro / Team 5-hour and weekly limits) through **end-to-end encrypted asynchronous task delegation**:

- **Zero credential sharing:** Lender authentication (`$CODEX_HOME/auth.json`) never leaves the lender's host and is never exposed to the coordinator, borrower, or child shell environments.
- **Zero Docker requirement:** Lenders execute tasks directly through the host-native official `codex exec` sandbox on **macOS and Linux**.
- **`read-only` safety default:** Lenders opt into code-analysis/review tasks by default; file modification (`workspace-write`) requires an explicit `--allow-write` flag.
- **Pre-acceptance quarantine & local agent risk review:** Incoming encrypted tasks decrypt into an inert quarantine directory before any execution so the lender's own local agent can inspect the prompt, file manifest, and staged contents and let the owner decide whether to approve or reject.
- **Pure manual gate:** No background auto-sharing daemon running unexpectedly. Lenders manually open a bounded gate (`--hours`, `--max-tasks`, `--max-tokens`), run strictly `1` task at a time, and can drain or kill immediately.
- **Zero-knowledge coordinator:** A lightweight self-hosted coordinator (`tbd`) sees only peer public keys, task state metadata, ciphertext blobs (burned after pickup or TTL), and honor-system usage counters.
- **Agent-installable TypeScript monorepo:** Zero native C++ dependencies (`node:crypto` + Node's built-in `node:sqlite`), trivial for friends or their coding agents to clone, build, and run.

### 1.2 Explicit Non-Goals (MVP)

The following are explicitly **out of scope** for MVP:

- **No native Windows support:** MVP targets **macOS and Linux** only (Windows users may run via WSL2, untested in MVP).
- **No Web UI / browser dashboard:** Pure CLI + terminal TUI only.
- **No real-time LLM API proxying:** Token Bank does not intercept `codex` interactive TUI streams or reverse-engineer subscription HTTP endpoints.
- **No remote test/build execution (L2):** Tasks are **L1 code analysis and modification only**. Lenders do not install project dependencies, run test suites, or build artifacts. Borrowers review returned diffs and run tests locally.
- **No Docker/VM orchestration in MVP:** Isolation relies on Codex's native sandbox plus seven defense-in-depth layers.
- **No hard credit enforcement or billing:** The soft ledger is purely informational (honor system). No credit checks block task dispatch.
- **No multi-provider support in MVP:** Focused strictly on `codex-cli`. Claude Code / Gemini CLI adapters are deferred past MVP.

---

## 2. System Architecture & Monorepo Layout

### 2.1 High-Level Topology

```text
+-----------------------+         HTTPS / WSS          +------------------------+
|  Borrower Host (`tb`) | <==========================> |  Coordinator (`tbd`)   |
|  - Git working tree   |   Ed25519-signed requests    |  - Invite registry     |
|  - Secret pre-scanner |   E2EE ciphertext blobs      |  - Gate availability   |
|  - X25519/AES-GCM     |   State & ledger metadata    |  - 2-phase lease lock  |
+-----------------------+                              |  - Burn-after-read SQL |
                                                       +-----------+------------+
                                                                   ^
                                                        HTTPS / WSS|
                                                                   v
                                                       +------------------------+
                                                       |   Lender Host (`tb`)   |
                                                       |  - Manual gate & TUI   |
                                                       |  - Ephemeral workspace |
                                                       |  - `codex exec` sandbox|
                                                       |  - Output secret gate  |
                                                       +------------------------+
```

### 2.2 Workspace Structure (`pnpm` Monorepo)

```text
token-bank/
├── package.json                 # pnpm workspace root scripts, Node engines
├── pnpm-workspace.yaml
├── tsconfig.base.json
├── packages/
│   ├── protocol/                # Shared Zod schemas, wire DTOs, state machine constants
│   │   ├── src/
│   │   │   ├── messages.ts      # REST + WebSocket envelope & payload schemas
│   │   │   ├── state.ts         # Task & turn lifecycle transitions
│   │   │   ├── ledger.ts        # Usage & point calculation helpers
│   │   │   └── index.ts
│   │   └── package.json
│   └── crypto/                  # Pure Node `node:crypto` E2EE & signing primitives
│       ├── src/
│       │   ├── identity.ts      # Ed25519 + X25519 keypair gen, fingerprints, JSON store
│       │   ├── envelope.ts      # Detached Ed25519 request/frame signatures
│       │   ├── cipher.ts        # Ephemeral X25519 + HKDF-SHA256 + AES-256-GCM AEAD
│       │   └── index.ts
│       └── package.json
└── apps/
    ├── server/                  # `tbd` coordinator daemon
    │   ├── src/
    │   │   ├── db.ts            # `node:sqlite` DatabaseSync schema & queries
    │   │   ├── auth.ts          # Invite redemption, Ed25519 challenge-response WS auth
    │   │   ├── scheduler.ts     # Lease matching, timeout reaper, blob TTL GC
    │   │   ├── routes.ts        # HTTP API (leases, blobs, ledger, health)
    │   │   ├── ws.ts            # Real-time control channel & heartbeats
    │   │   └── cli.ts           # `tbd serve`, `tbd invite create|list|revoke`
    │   └── package.json
    └── cli/                     # `tb` borrower & lender CLI + TUI
        ├── src/
        │   ├── config.ts        # ~/.config/token-bank/ (config, identity, peers, state)
        │   ├── client.ts        # Signed HTTP + WebSocket client
        │   ├── bundle.ts        # Repo snapshot packer, secret scanner, patch applier
        │   ├── codex-runner.ts  # `codex exec` / `resume` / `delete` runner + secret gate
        │   ├── tui.ts           # Minimal terminal TUI for `tb share` & `tb ledger`
        │   ├── commands/        # join, doctor, share, pool, run, diff, apply, followup, close, ledger, peers
        │   └── index.ts
        └── package.json
```

### 2.3 Runtime & Tooling Matrix

| Component | Runtime / Version | Key Libraries / Notes |
|---|---|---|
| **Coordinator (`tbd`)** | Node.js `>= 22.13.0` | Built-in `node:sqlite` (`DatabaseSync`), `node:http`, `node:crypto`, `ws`, `zod`. Zero native C++ compilation (`node-gyp`). |
| **Client (`tb`)** | Node.js `>= 20.0.0` | `node:crypto`, `commander`, `ws`, `zod`, `tar` (or pure-JS tar+gzip via `node:zlib`). Local state stored as atomic JSON files (no SQLite on client). |
| **Lender Execution** | `codex-cli >= 0.170.0` | Verified against `codex-cli 0.170.0` CLI flags and JSONL stream format. |
| **Repo Tooling** | `git >= 2.30` | Used on borrower for file enumeration and patch application, and on lender for baseline commit + `git diff HEAD` extraction. |
| **Package Manager** | `pnpm >= 9.0` | Workspace build & local installation (`pnpm build`). |

---

## 3. Cryptography & End-to-End Encryption

All cryptographic operations use Node.js standard `node:crypto` exclusively—no external cryptography packages.

### 3.1 Identity & Key Material

Each participant runs `tb join` once to generate two independent keypairs stored in `~/.config/token-bank/identity.json` with strict `0600` POSIX permissions (parent directory `0700`):

- **Identity / Signing Keypair:** **Ed25519** (`sign_pub`, `sign_priv`, PKCS#8 / SPKI DER encoded as base64url).
- **Key-Agreement Keypair:** **X25519** (`enc_pub`, `enc_priv`, PKCS#8 / SPKI DER encoded as base64url).
- **Peer Identifier (`peer_id`):** Lowercase hex prefix (first 16 bytes / 32 hex chars) of `SHA-256(SPKI_DER(sign_pub))`.
- **Human Fingerprint:** `SHA-256(SPKI_DER(sign_pub) || SPKI_DER(enc_pub))` rendered as colon-separated hex groups (or 4-word/short display hash) for out-of-band verification.

To bind encryption keys to the identity key, registration includes an Ed25519 **Key Binding Signature** over `"tb-key-bind-v1:" || peer_id || sign_pub || enc_pub`.

### 3.2 Trust-on-First-Use (TOFU) & Peer Pinning

Because the coordinator `tbd` is trusted only for availability and not blindly for key integrity:

1. The first time a borrower or lender communicates with another peer (`peer_id`), `tb` verifies the peer's Key Binding Signature and pins `(peer_id, handle, sign_pub, enc_pub, fingerprint)` in `~/.config/token-bank/peers.json`.
2. If the coordinator ever returns a different `sign_pub` or `enc_pub` for a previously pinned `peer_id`, `tb` **aborts immediately** with a clear key-mismatch warning (`KEY_PIN_MISMATCH`), requiring explicit out-of-band verification (`tb peers verify <peer>` or `tb peers trust <peer>`).
3. Friends can verify fingerprints in group chat via `tb peers`.

### 3.3 Per-Turn E2EE Blob Format (`X25519 + HKDF-SHA256 + AES-256-GCM`)

Every sensitive payload (borrower task bundle, follow-up prompt payload, lender result bundle) is encrypted client-side before leaving the sender:

1. **Sender Ephemeral Key:** Generate a fresh single-use X25519 keypair `(eph_pub, eph_priv)` per encrypted blob.
2. **ECDH Shared Secret:** `shared = X25519(eph_priv, recipient_enc_pub)`.
3. **Key Derivation (HKDF-SHA256):**
   - `salt = SHA-256(task_id || ":" || turn_index || ":" || direction)` where `direction` is `"request"` or `"result"`.
   - `info = "token-bank-e2ee-v1:" || sender_peer_id || ":" || recipient_peer_id || ":" || blob_kind`.
   - `cek = HKDF-SHA256(ikm=shared, salt, info, len=32)` (256-bit Content Encryption Key).
4. **AEAD Encryption (`AES-256-GCM`):**
   - Fresh 12-byte random CSPRNG `iv`.
   - Additional Authenticated Data (`aad`): canonical JSON header `{ v: 1, task_id, turn_index, direction, sender_peer_id, recipient_peer_id, eph_pub }`.
   - Produces `ciphertext` + 16-byte `auth_tag`.
5. **Sender Authenticity Signature:**
   - Sender signs `SHA-256(aad_bytes || iv || ciphertext || auth_tag)` with their **Ed25519 `sign_priv`**.
   - Recipient **must verify the Ed25519 signature against the pinned `sender_peer_id` before decrypting or extracting any bytes**.

### 3.4 Transport & Blob Retention

- **Transport:** Coordinator `tbd` is deployed behind TLS (`https://` / `wss://`, e.g., Caddy or Nginx reverse proxy). Plain `http://` is permitted only for `localhost` / `127.0.0.1` development testing unless `--allow-insecure-http` is explicitly passed.
- **Burn-After-Reading:**
  - Request blobs (`request_blob_id`) are deleted by `tbd` immediately upon lender `ACK` after download—or automatically reaped after `blob_ttl_sec` (default `900s`).
  - Result blobs (`result_blob_id`) are deleted by `tbd` immediately after borrower download confirmation (`ACK`)—or automatically reaped after `result_ttl_sec` (default `86400s` for offline pickup, then purged).

---

## 4. Two-Phase Task Lifecycle & Wire Protocol

E2EE requires knowing the exact recipient's `enc_pub` before encrypting the code bundle. Therefore, dispatching a task uses a strict **Two-Phase Lease Handshake**.

### 4.1 Task State Machine

```text
                    +-------------+
                    |  MATCHING   | (Optional short queue wait up to --wait)
                    +------+------+
                           | Lender matched & locked
                           v
                    +------+------+
                    |   LEASED    | (60s upload window; lender reserved)
                    +------+------+
                           | Borrower uploads E2EE bundle
                           v
                    +------+------+
                    |  UPLOADED   | (Coordinator notifies lender via WS)
                    +------+------+
                           | Lender fetches, burns blob, verifies sig,
                           | unpacks into inert quarantine + static risk scan
                           v
                  +--------+--------+
                  | PENDING_REVIEW  | (Review window: default 300s)
                  +---+----+----+---+
                      |    |    |
    Owner rejects     |    |    | Review timeout
    (`tb reject`)     |    |    +-----------------> [ REVIEW_EXPIRED ] (quarantine wiped)
                      |    v
                      | [ REJECTED ] (quarantine wiped; zero quota/ledger charge)
                      |
                      | Owner approves (`tb approve`) or `--review auto`
                      v
                    +------+------+
                    |  APPROVED   | (Hydrate workspace + baseline git commit)
                    +------+------+
                           | Spawn `codex exec`
                           v
                    +------+------+
                    |   RUNNING   | (Lender sends 15s heartbeats; 1 task per lender)
                    +------+------+
                           | `codex exec` finishes & passes secret gate
                           v
                    +------+------+
                    | RESULT_READY| (Result E2EE blob stored until borrower fetch+burn)
                    +------+------+
                           | Borrower fetches & verifies result
                           v
                 +---------+---------+
                 |  TURN_COMPLETED   | (Soft ledger records successful turn usage)
                 +----+---------+----+
                      |         |
       `tb followup`  |         | `tb close` or TTL expiry
                      v         v
        +-------------+---+   +-+----------+
        |FOLLOWUP_REQUEST |   |   CLOSED   | (Lender deletes temp dir + codex session)
        +--------+--------+   +------------+
                 |
                 +---> (Same lender online & open -> LEASED/UPLOADED -> PENDING_REVIEW -> RUNNING)
                 +---> (Original lender offline/closed -> AWAIT_CONFIRM_REROUTE)

Terminal failure/abort states reachable from active states:
- REJECTED       (Lender owner declined during pre-acceptance review; zero quota impact)
- REVIEW_EXPIRED (Pre-acceptance review window elapsed without owner approval)
- FAILED         (Codex runtime error, output secret gate triggered, or timeout)
- CANCELLED      (Borrower cancelled, or lender hit kill/abort)
- EXPIRED        (Lease upload window or idle task TTL exceeded)
```

### 4.2 Phase 1: Match & Lease

1. Borrower sends `POST /v1/tasks/lease` signed with borrower's Ed25519 key:
   - `mode`: `"read-only"` (default) or `"workspace-write"` (when `--write` is passed)
   - `target_peer`: optional explicit `@handle` or `peer_id`
   - `estimated_bytes`: compressed bundle size estimate
   - `title`: optional short local task label (or omitted/opaque string `"task"` for stricter metadata privacy)
2. Coordinator selects an eligible online gate:
   - Gate `status == "OPEN"` and not expired (`expires_at > now`)
   - Remaining capacity: `tasks_used < max_tasks` and `tokens_used < max_tokens`
   - Capability match: if `mode == "workspace-write"`, gate **must** have `allow_write == true`
   - Concurrency match: `active_task_id IS NULL` (strict single concurrency)
   - If `target_peer` is specified, match only that peer.
3. Coordinator atomically reserves the gate (`active_task_id = task_id`) inside a SQLite transaction and returns:
   - `task_id`, `turn_index: 1`, `lease_expires_at` (default `60s`), `lender: { peer_id, handle, sign_pub, enc_pub, key_bind_sig }`.

### 4.3 Phase 2: Encrypted Upload, Execution & Result Delivery

1. Borrower verifies `lender` key pin (TOFU), packs and scans the workspace, encrypts the payload (`{ prompt, mode, model_hint?, manifest, archive_tar_gz }`) with an ephemeral X25519 key for `lender.enc_pub`, and uploads via `POST /v1/tasks/:id/turns/1/request`.
2. Coordinator marks turn `UPLOADED` and pushes `TASK_ASSIGNED` over the lender's authenticated WebSocket (`/ws`).
3. Lender downloads and ACKs (`POST /v1/blobs/:blobId/ack` — coordinator deletes blob immediately), verifies borrower Ed25519 signature + TOFU pin, and decrypts into an **inert quarantine directory** (`/tmp/token-bank-<random>/quarantine`, `0700`, zero script or git-hook execution).
4. Lender runs deterministic static risk heuristics on the prompt and manifest, transitioning the turn to `PENDING_REVIEW` (with `review_timeout_sec`, default `300s`):
   - Under `--review manual` (default): `tb share` pauses and notifies the owner so the owner or their local coding agent can run `tb inspect <task-id>` and decide `tb approve <task-id>` / `tb reject <task-id>` (or `[a]` / `[r]` in the TUI).
   - Under `--review agent`: `tb share` runs an isolated read-only risk-assessment pass (built-in `codex exec --ephemeral --output-schema` or custom `--reviewer-cmd`), renders the structured `RiskReport`, and **still pauses for explicit owner approval**.
   - Under `--review auto` (explicit opt-in): skips interactive pause and proceeds immediately once deterministic static heuristics pass.
5. On `REJECTED` or `REVIEW_EXPIRED`: lender immediately wipes the quarantine directory (`rm -rf`), `tasks_used` / `tokens_used` are **not** incremented, nothing is recorded in `ledger_entries`, and the coordinator notifies the borrower (never silently rerouted).
6. Only after `APPROVED` does the lender promote the directory to `/tmp/token-bank-<random>/workspace`, initialize the baseline Git commit (Section 6), and spawn `codex exec`.
7. While running, lender sends `HEARTBEAT` frames every `15s` over WebSocket.
8. On completion, lender extracts `git diff`, reads the final message file, parses token usage from JSONL output, runs the **Output Secret Hard-Block Gate** (Section 5.2 Layer 6), encrypts `{ status, assistant_message, patch_diff, changed_files, usage, duration_ms }` for `borrower.enc_pub`, and uploads via `POST /v1/tasks/:id/turns/1/result`.
9. Coordinator stores the encrypted result blob, records usage in `ledger_entries` (for `status == "succeeded"` only), transitions task to `RESULT_READY`, releases the lender's `active_task_id` slot (keeping the workspace on disk until `CLOSED` or idle TTL so follow-ups can resume), and notifies the borrower.
10. Borrower downloads and ACKs the result blob (burned immediately on coordinator), decrypts locally, and saves the diff and message into `~/.config/token-bank/tasks/<task_id>/`.

### 4.4 Multi-Turn Follow-Ups & Explicit Failover Consent

- **Same-Lender Resume (Happy Path):**
  - When the borrower runs `tb followup <task-id> "<prompt>"`, coordinator checks if the original lender is still online with an open gate (or within an active grace reservation for open follow-ups) and still permits the task's `mode`.
  - If yes, borrower encrypts ONLY `{ prompt, turn_index }` for the original lender.
  - Under `--review manual|agent`, follow-up prompts (`turn_index >= 2`) **also enter `PENDING_REVIEW`** before calling `codex exec resume` so a benign Turn 1 cannot smuggle a malicious Turn 2 prompt (optional `--trust-session-followups` defaults to `false`).
  - Once approved, the lender resumes the exact saved `session_id` inside the preserved ephemeral workspace via `codex exec resume`.
- **Disconnect / Gate Closed Failover (Never Silent):**
  - If the lender disconnects for `> 45s` during `RUNNING`, aborts, or has closed their gate before a `tb followup`:
    - Coordinator transitions the turn/task to `INTERRUPTED` / `OFFLINE` and notifies the borrower.
    - **Token Bank NEVER silently forwards plaintext or re-dispatches code to another friend.**
    - The borrower CLI displays:
      `"Original lender @bob is offline. Re-encrypt fresh local snapshot and dispatch to @carol? [y/N]"`
    - Only upon explicit confirmation (`y`) or `--confirm-reroute` does the borrower request a new lease, re-pack the current local workspace + prior turn summary, and encrypt specifically for the new lender.

---

## 5. Host-Native `codex exec` Runner & Seven-Layer Security Model

All CLI flags below are verified against `codex-cli 0.170.0`.

### 5.1 Verified `codex exec` Invocation Contract

`codex exec` serves two distinct roles on the lender host: optional pre-acceptance read-only risk screening (`--review agent`, documented in Layer 3 of Section 5.2) and post-approval task execution (Turn 1 and follow-up turns).

#### Preflight (`tb doctor` and before opening `tb share`)

1. `codex --version` — require `>= 0.170.0`.
2. `codex login status` — require authenticated active session; never read or parse `$CODEX_HOME/auth.json` outside in-memory secret-fingerprint derivation in the runner process.

#### Turn 1 (Fresh Session)

```bash
codex exec \
  --ignore-user-config \
  --ignore-rules \
  -s <read-only|workspace-write> \
  -c shell_environment_policy.inherit=none \
  -c approval_policy="never" \
  -C <ephemeral_workspace> \
  --skip-git-repo-check \
  --json \
  -o <last_message_file> \
  -
```

- Prompt is fed via `stdin` (`-`) rather than CLI argv to avoid `ps` argument exposure and OS argv length limits.
- `session_id` (UUID) is parsed from the JSONL event stream emitted to `stdout` under `--json`.

#### Follow-Up Turns (`codex exec resume`)

> **Important CLI constraint verified in `codex-cli 0.170.0`:**
> `codex exec resume` does **NOT** accept `-s` (`--sandbox`) or `-C` (`--cd`) flags.

Therefore, for Turn `>= 2`, the runner **must**:
1. Spawn the child process with `cwd: <ephemeral_workspace>` in Node `child_process.spawn` options.
2. Enforce the sandbox policy explicitly via `-c sandbox_mode="<read-only|workspace-write>"`.

```bash
# Executed with spawn cwd = <ephemeral_workspace>
codex exec resume \
  --ignore-user-config \
  --ignore-rules \
  -c sandbox_mode="<read-only|workspace-write>" \
  -c shell_environment_policy.inherit=none \
  -c approval_policy="never" \
  --skip-git-repo-check \
  --json \
  -o <last_message_file> \
  <session_id> \
  -
```

#### Cleanup on `tb close`, Task Expiry, or Gate Shutdown

1. Delete the ephemeral workspace directory (`rm -rf <ephemeral_workspace>`).
2. Remove the recorded Codex session from the lender's local session store:
   - If `session_id` is a valid UUID: `codex delete --force <session_id>`
   - Otherwise fallback: `codex delete <session_id>`

#### Explicitly Forbidden Flags

The runner code **must never** emit any of the following flags (enforced by unit tests + static assertions):
- `--trust`
- `--dangerously-bypass-approvals-and-sandbox`
- `--dangerously-bypass-hook-trust`
- `-s danger-full-access` / `sandbox_mode="danger-full-access"`

### 5.2 Seven Defense-in-Depth Security Layers

1. **Layer 1 — Borrower Pre-Flight Bundler & Secret Scanner:**
   - Respects `.gitignore` and always excludes `.git/`, `.env`, `.env.*`, `*.pem`, `*.key`, `*.p12`, `id_rsa*`, `id_ed25519*`, `node_modules/`, build outputs, and binary blobs above threshold.
   - Enforces maximum unpacked/compressed payload size (default **20 MB** compressed).
   - Runs built-in regex secret detector (AWS keys, OpenAI `sk-*`, GitHub `ghp_*` / `github_pat_*`, JWTs, private key headers). Fails fast before encryption unless overridden explicitly via `--allow-suspect-match` after reviewing `--dry-run`.
2. **Layer 2 — Invite Auth, Signed Envelopes & Per-Turn E2EE:**
   - Coordinator membership requires a single-use invite token; every control request and blob envelope is signed with Ed25519; payloads are encrypted for a single pinned lender's X25519 key.
3. **Layer 3 — Lender Pre-Acceptance Quarantine & Local Agent Risk Review:**
   - **Inert quarantine staging:** Incoming bundles unpack into `/tmp/token-bank-<random>/quarantine` (`0700`) with zero `git init`, zero hook installation, and zero command execution until explicit approval.
   - **Deterministic static risk heuristics:** Immediately scans the prompt and staged files before any agent sees them, flagging install/build hooks (`package.json` `preinstall`/`postinstall`, `Makefile`), shell/executable scripts (`.sh`, `.py`, binaries), obfuscated/base64 blobs, references to `~/.codex`, `auth.json`, `~/.ssh`, or sensitive env vars, hidden Unicode / prompt-injection patterns, and mismatches between requested mode (`read-only` vs `workspace-write`) and prompt intent.
   - **Universal agent inspection (`tb inspect <task-id> [--json]`):** Outputs task metadata, manifest, static risk flags, quarantine path, and the borrower's prompt wrapped inside explicit untrusted-data delimiters:
     ```text
     <<<UNTRUSTED_TASK_PROMPT>>>
     ...borrower prompt text...
     <<<END_UNTRUSTED_TASK_PROMPT>>>
     ```
     This allows the owner's own local coding agent (Claude Code, Codex, Antigravity, etc.) to perform a read-only inspection and advise the owner safely.
   - **Optional automated pre-screening (`--review agent` & `--reviewer-cmd`):**
     - Built-in Codex pre-screener runs ephemerally in `read-only` mode without saving a session or loading user config/MCPs:
       ```bash
       codex exec \
         --ignore-user-config \
         --ignore-rules \
         --ephemeral \
         -s read-only \
         -c shell_environment_policy.inherit=none \
         -c approval_policy="never" \
         -C <quarantine_dir> \
         --skip-git-repo-check \
         --output-schema <risk_report_schema.json> \
         --json \
         -o <risk_report_out.json> \
         -
       ```
     - Custom `--reviewer-cmd "<cmd>"` plugs in any external local agent or local model (so lenders do not spend Codex quota on risk screening): `tb` passes the JSON inspection context on `stdin` and reads the same structured `RiskReport` JSON contract from `stdout`:
       ```json
       {
         "risk_level": "low | medium | high | critical",
         "summary": "Short objective summary of task scope and notable risks",
         "findings": [
           {
             "category": "prompt_injection | credential_access | executable_script | obfuscation | scope_mismatch | sensitive_data",
             "severity": "low | medium | high | critical",
             "evidence": "Matched snippet or behavioral observation",
             "file": "optional/relative/path"
           }
         ],
         "recommended_action": "approve | review_carefully | reject"
       }
       ```
   - **Mandatory owner sign-off:** Both `--review manual` and `--review agent` require explicit owner confirmation (`tb approve` / `tb reject` or TUI `[a]` / `[r]`) before anything executes.
4. **Layer 4 — `read-only` Default Gate:**
   - `tb share` defaults to `allow_write = false`. Any incoming `workspace-write` lease request is rejected before matching unless the lender intentionally launches `tb share --allow-write`.
5. **Layer 5 — Lender Execution Environment & Config Isolation:**
   - `--ignore-user-config` prevents loading the lender's `~/.codex/config.toml` (blocking personal MCP servers, custom instructions, and external integrations) while keeping `$CODEX_HOME` authentication intact.
   - `--ignore-rules` skips user/project `.rules` files.
   - `-c shell_environment_policy.inherit=none` strips host environment variables (`AWS_*`, `GITHUB_TOKEN`, `NPM_TOKEN`, etc.) from any shell command invoked inside Codex's sandbox.
   - Node's own `spawn` `env` passes only minimal `PATH`, `HOME`, `TMPDIR`, and `CODEX_HOME` (if customized).
6. **Layer 6 — Lender Output Secret Hard-Block Gate:**
   - Before encrypting and uploading any result (`assistant_message`, `patch_diff`, stdout summary), the runner reads `$CODEX_HOME/auth.json` in memory solely to extract active token strings and 16+ char high-entropy substrings/fingerprints (plus standard credential regexes: `sk-`, `Bearer `, JWT `eyJ...`, PEM blocks, `ghp_`).
   - **If any match is found anywhere in the output payload, transmission is hard-aborted immediately** (`OUTPUT_SECRET_BLOCKED`), no encrypted blob is uploaded, the ephemeral workspace is purged, and the lender sees an explicit alert.
   - Secret material extracted for scanning is zeroed/discarded after the check and never logged or written to disk.
7. **Layer 7 — Single Concurrency, Timeout & Instant Kill:**
   - Lenders run at most **1 remote task at a time** (reducing rate-limit anomaly risk and CPU load).
   - Hard per-turn wall-clock timeout (default `15m`, configurable via `--task-timeout`).
   - Pressing `q` / `Ctrl-C` in `tb share` sends `SIGTERM` (followed by `SIGKILL` after `3s`) to the entire child process group (`-pid`), deletes temp files, and closes the gate.

### 5.3 Honest Threat Model (Host-Native Sandbox)

| Threat Vector | Mitigation in Token Bank | Residual Risk |
|---|---|---|
| **Lender credentials exfiltrated via `git diff` or reply** | Sandbox + `inherit=none` + Output Secret Hard-Block Gate comparing against `$CODEX_HOME/auth.json` tokens & common secret formats | Custom-obfuscated encoding (e.g., base64-reversed byte-by-byte exfil) inside a malicious prompt if `auth.json` were somehow readable inside Codex sandbox |
| **Untrusted repo altering lender's home/SSH keys** | Official Codex OS sandbox (`Seatbelt` on macOS, `Landlock`/sandbox on Linux) restricts writes to `<ephemeral_workspace>` (or none in `read-only`) | Relies on Codex CLI's OS sandbox boundary; **not** a hypervisor VM. Only run tasks from trusted friends. |
| **Lender's personal MCP servers triggered by prompt injection** | `--ignore-user-config --ignore-rules` disables lender `config.toml` and MCPs | None expected once user config is ignored (`codex-cli >= 0.170.0`). |
| **Coordinator operator snooping on code or prompts** | Two-phase lease + client-side E2EE (`X25519 + AES-256-GCM`) + burn-after-reading blobs | Coordinator still observes metadata: who is online, who leased to whom, timestamps, byte sizes, and token totals. |
| **Prompt injection targeting the pre-acceptance reviewer agent** | Inert `read-only` quarantine (zero execution), explicit untrusted-data framing around prompt and files, deterministic static heuristics displayed alongside the agent report, and mandatory human owner sign-off | Sophisticated social-engineering wording could still attempt to downplay risk; mitigated by human verification via `tb inspect` |
| **Borrower accidentally sending `.env` or API keys** | Default ignore rules + regex secret scanner + `--dry-run` file list preview | Custom non-standard secret files without recognizable patterns; mitigation: share non-confidential code only. |

---

## 6. Repository Bundling & Local Patch Application

### 6.1 Borrower Snapshot Packing

1. Enumerate files via `git ls-files -co --exclude-standard` (fallback to directory walk honoring `.gitignore` if outside a Git repo).
2. Filter out hard-excluded paths (`.git/`, `.env*`, `*.pem`, `*.key`, `node_modules/`, `dist/`, etc.) and files `> 2 MB` individually (configurable) or total archive `> 20 MB` compressed.
3. Run pre-flight secret scanner across included text files.
4. Generate a JSON `manifest` (`[{ path, mode, size, sha256 }]`) and pack into a deterministic `tar.gz` archive (normalizing mtime and owner metadata).
5. Support `tb run --dry-run` to print file count, total compressed size, and file list without matching or sending anything.

### 6.2 Lender Workspace Hydration & Diff Extraction

1. Unpack `tar.gz` safely with path-traversal protection (reject `..`, absolute paths, symlinks escaping workspace root, device nodes).
2. Inside `<ephemeral_workspace>`, initialize an isolated Git baseline solely for clean diff tracking:
   ```bash
   git init -q
   git config user.name "token-bank"
   git config user.email "noreply@token-bank.local"
   git add -A
   git commit -q -m "baseline" --allow-empty
   ```
3. Run `codex exec` (or `codex exec resume` for follow-ups).
4. Extract changes uniformly—including newly created untracked files—via:
   ```bash
   git add -N .
   git diff --binary HEAD
   ```
   (Only generated when task `mode == "workspace-write"`; for `read-only`, verify working tree is clean and return empty `patch_diff`.)

### 6.3 Borrower Review & Patch Application

- `tb diff <task-id>` prints the decrypted summary, token usage, changed files list, and unified diff with terminal colorization.
- `tb apply <task-id>`:
  1. Checks local repo state (`git status --porcelain`). If working tree has conflicts with files touched by the patch, warns and aborts unless `--3way` or user confirms.
  2. Dry-runs `git apply --check <patch_file>` first.
  3. Applies via `git apply <patch_file>` (never auto-commits).

---

## 7. Soft Ledger & Accounting

Token Bank uses a transparent **honor-system soft ledger**—no hard enforcement, no debt blocking.

### 7.1 Accounting Rules

- **Successful turns only:** Failed, cancelled, interrupted, or secret-blocked turns are logged as `status != succeeded` in `turns` metadata for observability, **not** billed to the soft ledger.
- **Usage source:** Parsed directly from the structured `usage` fields in `codex exec --json` output (`input_tokens`, `cached_input_tokens`, `output_tokens`) plus wall-clock `duration_ms`.
- **Fallback:** If `codex exec --json` omits cached breakdown on a future version, default missing `cached_input_tokens` to `0` and record exact raw values reported.

### 7.2 Equivalent Net Points Formula

To give friends an intuitive at-a-glance balance across cached vs uncached vs output work, `tbd` computes a weighted `points` integer (configurable in `tbd` config):

```text
points = round(
  input_tokens_uncached * 1.0 +
  cached_input_tokens   * 0.1 +
  output_tokens         * 4.0
)
```

*(Where `input_tokens_uncached = max(0, input_tokens - cached_input_tokens)` if `input_tokens` includes cached tokens per OpenAI Responses API semantics, verified against `codex exec --json` events during implementation.)*

- Lender receives `+points` (`lent_points`), Borrower accrues `-points` (`borrowed_points`), and `net_points = lent_points - borrowed_points`.
- `tb ledger` displays both raw token columns (`Input`, `Cached`, `Output`, `Turns`, `Time`) and `Net Points` so nobody has to guess how points were computed.

---

## 8. CLI & Terminal TUI Specification

### 8.1 Coordinator (`tbd`)

| Command | Purpose | Key Flags |
|---|---|---|
| `tbd serve` | Start HTTP + WebSocket coordinator | `--addr` (`127.0.0.1:8443`), `--db` (`./token-bank.db`), `--blob-ttl` (`900`), `--result-ttl` (`86400`) |
| `tbd invite create` | Mint a single-use invite token | `--label <name>`, `--ttl <duration>` (`24h`) |
| `tbd invite list` | List active/redeemed invites | `--all` |
| `tbd invite revoke <id>` | Revoke an unused invite | — |
| `tbd members` | List registered members & fingerprints | — |

### 8.2 Client (`tb`)

| Command | Purpose | Key Flags & Defaults |
|---|---|---|
| `tb join <url> <invite>` | Register keys and join a coordinator | `--name <handle>` |
| `tb doctor` | Check OS, Node, Git, `codex --version`, `codex login status`, coordinator reachability | `--json` |
| `tb peers` | Show pinned peer identities & fingerprints; verify/re-trust after key change | `verify <peer>`, `trust <peer>` |
| `tb share` | Open manual lender gate and launch live terminal TUI | `--hours <N>` (`2`), `--max-tasks <N>` (`3`), `--max-tokens <N>` (`500k`), `--allow-write` (`false`), `--review <manual\|agent\|auto>` (`manual`), `--reviewer-cmd <cmd>`, `--review-timeout <dur>` (`5m`), `--trust-session-followups` (`false`), `--task-timeout <dur>` (`15m`), `--no-tui` |
| `tb inspect <task-id>` | Print decrypted task metadata, untrusted prompt, manifest, static flags, and quarantine path for owner/agent review | `--json` |
| `tb approve <task-id>` | Approve a `PENDING_REVIEW` turn for execution | — |
| `tb reject <task-id>` | Reject a `PENDING_REVIEW` turn and immediately wipe quarantine | `--reason <text>` |
| `tb pool` | List currently open gates, modes (`read-only` / `write`), and remaining capacity | `--json` |
| `tb run "<prompt>"` | Pack workspace, match/lease, encrypt & run async task | `--write` (`false`), `--to <@peer>`, `--model <name>`, `--dry-run`, `--wait <dur>` (`30s`), `--detach` |
| `tb status [task-id]` | Show active/recent tasks and turn states | `--watch` |
| `tb diff <task-id>` | Print decrypted report, usage, and `git diff` | `--turn <n>` |
| `tb apply <task-id>` | Safely apply decrypted `git diff` to local working tree | `--3way`, `--turn <n>` |
| `tb followup <task-id> "<prompt>"` | Send follow-up prompt (resumes same lender or prompts explicit confirmation to reroute) | `--confirm-reroute`, `--detach` |
| `tb close <task-id>` | Close task and instruct lender to purge workspace + Codex session | — |
| `tb cancel <task-id>` | Abort an active task | — |
| `tb ledger` | Display soft ledger table across all peers | `--since <30d\|7d\|all>`, `--me`, `--json` |

### 8.3 `tb share` Terminal TUI Layout

Lightweight ANSI/terminal UI (no heavy browser/React runtime required; cleanly degrades under `--no-tui`):

```text
┌─ Token Bank Lender Gate ──────────────────────────────────────────────────────┐
│ Identity: @alice (fp: a4f2:91c0:88be)   Coordinator: https://tb.example.com   │
│ Mode: READ-ONLY (--allow-write off)   Review: AGENT+OWNER   Concurrency: 1/1  │
│ Gate Remaining: 01h 42m 18s  |  Tasks: 1 / 3  |  Tokens: 48,210 / 500,000     │
├─ Pending Owner Decision ──────────────────────────────────────────────────────┤
│ Task #t_9c1a (from @bob)   Turn 1   Status: PENDING_REVIEW (04:32 left)       │
│ Sandbox: read-only   Files: 14 (412 KB)   Quarantine: /tmp/tb-7d2a/quarantine │
│ Static Flags: none   Agent Verdict: LOW — "Read-only auth race review"        │
│ Prompt Preview: "Review auth middleware for session lease race conditions..." │
├─ Recent Events ───────────────────────────────────────────────────────────────┤
│ 16:12:04  Lease accepted for t_9c1a (turn 1) from @bob                        │
│ 16:12:06  Blob verified & decrypted to inert quarantine; static scan clean    │
│ 16:12:09  Local reviewer finished (recommended_action: approve)               │
└─ Controls: [a] Approve  [r] Reject  [i] Inspect  [d] Drain  [k] Kill  [q] Quit┘
```

---

## 9. Coordinator API & SQLite Schema

### 9.1 Authentication & Endpoints

Every client request to `tbd` includes signed headers:
- `X-TB-Peer`: `<peer_id>`
- `X-TB-Timestamp`: `<unix_ms>` (rejected if drift `> 60s`)
- `X-TB-Nonce`: `<random_16B_hex>` (replay cache within timestamp window)
- `X-TB-Signature`: Ed25519 signature over `METHOD || "\n" || PATH || "\n" || TIMESTAMP || "\n" || NONCE || "\n" || SHA256(BODY)`

WebSocket (`/ws`) uses a server-issued 32-byte random `challenge` authenticated via Ed25519 signature on connect.

| Route / Channel | Purpose |
|---|---|
| `GET /v1/health` | Liveness check & protocol version |
| `POST /v1/join` | Redeem invite code and register `(handle, sign_pub, enc_pub, key_bind_sig)` |
| `GET /v1/peers` | List active members and public keys |
| `POST /v1/gates/open` | Open or renew lender gate (`allow_write`, `expires_at`, `max_tasks`, `max_tokens`) |
| `POST /v1/gates/close` | Close gate immediately (`drain` vs `kill`) |
| `GET /v1/pool` | Query open gates and remaining capacities |
| `POST /v1/tasks/lease` | Phase 1: match open gate, create task/turn, return lease + lender pubkeys |
| `POST /v1/tasks/:id/turns/:n/request` | Phase 2: upload E2EE request blob (`application/octet-stream`) |
| `GET /v1/blobs/:blobId` | Download E2EE blob (authorized sender/recipient only) |
| `POST /v1/blobs/:blobId/ack` | Confirm download; triggers immediate server-side deletion (`BURN`) |
| `POST /v1/tasks/:id/turns/:n/decision` | Submit lender pre-acceptance decision (`{ decision: "approve" \| "reject", reason_code? }`) |
| `POST /v1/tasks/:id/turns/:n/result` | Upload E2EE result blob + plaintext turn status & token usage metadata |
| `POST /v1/tasks/:id/followup` | Request follow-up lease (returns same lender if open, or `REROUTE_CONFIRM_REQUIRED`) |
| `POST /v1/tasks/:id/close` | Mark task `CLOSED` and signal lender cleanup via WS |
| `GET /v1/ledger` | Query aggregated & per-turn soft-ledger stats |
| `WS /ws` | Bi-directional channel for `TASK_ASSIGNED`, `TURN_PENDING_REVIEW`, `TURN_REJECTED`, `RESULT_READY`, `TASK_CLOSED`, `TASK_CANCELLED`, and `HEARTBEAT` |

### 9.2 SQLite Schema (`node:sqlite`)

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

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
  status         TEXT NOT NULL,
  current_turn   INTEGER NOT NULL DEFAULT 1,
  created_at     INTEGER NOT NULL,
  updated_at     INTEGER NOT NULL,
  closed_at      INTEGER
);

CREATE TABLE turns (
  task_id        TEXT NOT NULL REFERENCES tasks(task_id),
  turn_index     INTEGER NOT NULL,
  lender_id      TEXT NOT NULL REFERENCES members(peer_id),
  status         TEXT NOT NULL,                  -- LEASED | UPLOADED | PENDING_REVIEW | APPROVED | RUNNING | RESULT_READY | TURN_COMPLETED | REJECTED | REVIEW_EXPIRED | FAILED | CANCELLED | EXPIRED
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
  sender_id      TEXT NOT NULL,
  recipient_id   TEXT NOT NULL,
  kind           TEXT NOT NULL,                  -- request | result
  size_bytes     INTEGER NOT NULL,
  cipher_payload BLOB NOT NULL,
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

## 10. Phased MVP Implementation Roadmap

1. **Phase 1 — Foundation (`packages/crypto` & `packages/protocol`):**
   - Implement Ed25519 + X25519 key generation, TOFU fingerprint helpers, HKDF-SHA256 + AES-256-GCM AEAD envelope encryption/decryption, and Zod wire schemas.
   - Unit tests: round-trip E2EE, tampered AAD/ciphertext rejection, cross-peer signature rejection.
2. **Phase 2 — Coordinator (`apps/server` / `tbd`):**
   - Implement `node:sqlite` migrations, Ed25519 HTTP/WS auth, invite management, two-phase lease matching (`allow_write` enforcement + concurrency `1`), blob burn-after-reading + TTL reaper, and soft-ledger aggregation.
   - Integration tests: concurrent lease race test, blob burn test, failed-turn ledger exclusion test.
3. **Phase 3 — Client CLI/TUI & Codex Runner (`apps/cli` / `tb`):**
   - Implement repo bundler + secret scanner, inert quarantine staging, deterministic static risk heuristics, `tb inspect` / `tb approve` / `tb reject`, and `--review agent` (`--ephemeral --output-schema` / pluggable `--reviewer-cmd`).
   - Implement `codex exec` / `codex exec resume` / `codex delete` runner, **Output Secret Hard-Block Gate**, `tb apply` conflict checks, and `tb share` live terminal TUI (including `PENDING_REVIEW` prompts).
   - Unit tests with mocked/fixture Codex CLI outputs verifying forbidden-flag guards, `resume` cwd handling, quarantine isolation before approval, and auth token hard-block gating.
4. **Phase 4 — End-to-End Verification & Agent Install Smoke Test:**
   - Run a 3-process local smoke test (`tbd` + lender `tb share` + borrower `tb run` / `tb inspect` / `tb reject` + `tb approve` / `tb diff` / `tb apply` / `tb followup` / `tb close` / `tb ledger`) on macOS and Linux.
   - Validate both the README Agent-Assisted Setup flow and the Pre-Acceptance Task Review workflow from a clean clone.
