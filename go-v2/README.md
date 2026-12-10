# Agent Bridge v2 (Go)

A single-binary, zero-Python clean-room rewrite of **Agent Bridge** in Go 1.24+. All defaults (`agents.toml`), coordinator skills (`skills/`), orchestration guides (`ORCHESTRATION*.md`), and the vanilla web dashboard (`share/ui/*`) are embedded directly inside the executable via `//go:embed`.

## Highlights

- **Zero Python / `uv` runtime dependency**: single standalone executable with sub-15 ms CLI/stdio cold start.
- **First-class cross-platform support**:
  - **macOS** (`darwin/arm64`, `darwin/amd64`, `CGO_ENABLED=1`): `Setpgid` process groups, `libproc` inspection, native Security.framework Keychain (plus `!cgo` fallback).
  - **Windows** (`windows/amd64`, `windows/arm64`, `CGO_ENABLED=0` pure Go): Job Objects (`KILL_ON_JOB_CLOSE`), `CTRL_BREAK_EVENT`, `x/sys/windows/registry` environment/proxy lookup, `LockFileEx`, and pure-Go `advapi32.dll` Credential Manager with transparent Python `WinVaultKeyring` (UTF-16LE) fallback.
  - **Linux** (`linux/amd64`, `linux/arm64`, `CGO_ENABLED=0` pure Go): `Setpgid`, `/proc` process inspection, `flock`, and D-Bus Secret Service (`godbus/dbus/v5`).
- **Official Go MCP SDK** (`github.com/modelcontextprotocol/go-sdk`):
  - Preserves all 11 canonical tools: `list_agents`, `set_preferences`, `dispatch_task`, `invoke_agent`, `wait_task`, `check_task`, `get_result`, `get_transcript`, `cancel_task`, `list_sessions`, `end_session`.
  - Default stdio mode automatically discovers and proxies to a running Central Hub, falling back to an in-process registry when no Hub is running.
  - Central Hub exposes native **Streamable HTTP MCP** at `http://127.0.0.1:8765/mcp` (supports both admin bearer tokens and scoped `abw_` worker tokens).
- **Dual-version ACP v1 + ACP 2.0 (`protocolVersion: 2`) engine**:
  - Shared NDJSON JSON-RPC 2.0 transport with **unlimited line length** (`bufio.Reader`, removing Python's 16 MiB `StreamReader` cap), bounded 16 KiB stderr tail draining arbitrary floods without deadlock, strict notification ordering barrier, and a raw `Call()` escape hatch.
  - Negotiates `protocolVersion: 2` first (async `session/prompt -> {messageId}`, `state_update`, `configId` / `type: "id"|"boolean"`, `agent_message` upserts, `tool_call_update`, `diff.changes`, `session/close`) and automatically downgrades to ACP v1 (including Cursor's v1 `_meta` reconnect and `-32022`/`-32602` fallback).
  - Declarative `VendorProfile` covering `grok`, `kimi`, `cursor`, `dsh`, `claude`, `opencode`, `devin`, `zcode`, `minimax`, and `codex`.
- **Streamlined adapters**:
  - **Codex**: uses `@agentclientprotocol/codex-acp` directly (`protocol = "acp"`, `command = ["codex-acp"]`; legacy `codex_exec` removed).
  - **DSH**: native `dsh --profile acp` only (legacy `dsh-acp-demo` / Cordis stack removed).
  - **Antigravity (`agy`)**: retains `stream-json` adapter (tested exclusively with `TestMain` self-executing fake subprocesses — real `agy` is never invoked in tests).
  - **CLI** (`text`, `jsonl`, `claude`, `opencode`, `cursor`) and **Cloud** (`Cursor Cloud` & `Devin Cloud`) adapters included.
- **Central Hub (`:8765`), Dashboard (`/ui`), and separate-port Remote Gateway (`:8766`)**:
  - Admin bearer tokens stored exclusively in the OS keyring (`hub.json` contains **zero** tokens).
  - Scoped `abw_` worker tokens (tool allowlist, task/session ownership, depth limit, revoked on exit).
  - Separate-port Remote Gateway with single-turn `abr_` tokens, human approval flow, named workspaces, rotating `0600` `remote-audit.jsonl`, and `cloudflared` tunnel support.
  - Event-driven SSRF-protected HMAC-SHA256 webhooks (IP + TLS SNI + `Host` pinning, no proxy, no redirects, rejects private/loopback/CGNAT/link-local/metadata/IPv4-mapped IPv6 addresses).
  - Embedded Vanilla UI with pagination progress via `result_total_chars` and verified field contracts (`result_text`/`result_total_chars`, `item.workspace`, flat top-level task fields).
- **Quota subsystem hook**: provider-specific quota probing is deferred in v2; `internal/quota.Provider` provides a pluggable hook whose default `NoopProvider` returns `status: "unknown"` matching the v1 schema.

## Building

```bash
cd go-v2

# Host platform
go build -trimpath -o agent-bridge ./cmd/agent-bridge

# Pure-Go cross-compilation
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/agent-bridge-windows-amd64.exe ./cmd/agent-bridge
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/agent-bridge-windows-arm64.exe ./cmd/agent-bridge
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/agent-bridge-linux-amd64 ./cmd/agent-bridge
GOOS=linux   GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/agent-bridge-linux-arm64 ./cmd/agent-bridge

# macOS release (run on macOS for libproc + Security.framework Keychain)
GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 go build -trimpath -o dist/agent-bridge-darwin-arm64 ./cmd/agent-bridge
GOOS=darwin GOARCH=amd64 CGO_ENABLED=1 go build -trimpath -o dist/agent-bridge-darwin-amd64 ./cmd/agent-bridge
```

## CLI Usage

```bash
agent-bridge                              # Run stdio MCP server (auto-proxies running Hub)
agent-bridge serve [--host 127.0.0.1] [--port 8765]
agent-bridge ui [--no-open]               # Mint one-time abu_ code and open /ui dashboard
agent-bridge ask AGENT "message" [--cwd DIR] [--async] [--model M] [--effort E]
agent-bridge call TOOL [--key value ...]  # Invoke a Hub REST route directly
agent-bridge approvals list|approve|deny [ID]
agent-bridge tunnel [--name NAME] [--public-url HTTPS_ORIGIN]
agent-bridge secrets list|set|delete [cursor|devin]
agent-bridge callback-secret list|set|delete [NAME]
agent-bridge install-skill [--all]
agent-bridge migrate-v1 [--home DIR] [--rewrite-config] [--clean-legacy] [--json]
agent-bridge env [--json]
agent-bridge quota [AGENT]
agent-bridge upgrade
agent-bridge --version
```

## Migrating from Python v1 (`~/.agent-bridge/`)

Agent Bridge v2 reads existing `~/.agent-bridge/` directories (`agents.toml`, `state.json`, `pids.json`, `transcripts/`, `results/`, `logs/`). Unreadable or incompatible files are safely quarantined to `*.corrupt-<timestamp>-<id>` instead of deleted.

On Windows, the pure-Go `advapi32.dll` keyring backend transparently reads legacy Python `WinVaultKeyring` UTF-16LE entries (`<username>@agent-bridge` and `agent-bridge`). Run `migrate-v1` to clean up legacy plaintext artifacts, upgrade `agents.toml`, and copy legacy keyring entries into v2 canonical names:

```bash
# Dry-run inspection (safe secret cleanup + reports config findings)
agent-bridge migrate-v1

# Back up and rewrite legacy protocol="codex" / dsh-acp-demo entries
agent-bridge migrate-v1 --rewrite-config

# Also delete old Python WinVaultKeyring entries after migrating them
agent-bridge migrate-v1 --rewrite-config --clean-legacy
```

## Security Model

- **Zero plaintext secrets on disk**: Hub bearer tokens, cloud API keys, and HMAC callback secrets live strictly in the OS keyring (or memory-only if unavailable). `hub.json`, `Session`, and `Task` never persist credentials.
- **Global recursive redaction**: scrubs `ab[ruws]_[A-Za-z0-9_-]{43}` tokens and all remembered secrets (including JSON-escaped and ASCII `\uXXXX` forms) across state, transcripts, results, logs, audit logs, and HTTP responses, with collision-safe map key renaming.
- **Nested worker loop prevention**: spawned local workers inherit `AGENT_BRIDGE_PARENT_CONTEXT=worker` and an isolated `<home>/nested` data directory with `dispatch_enabled=false`.
- **Strict input validation**: regex allowlists on models, efforts/selections, workspace names, callback secret names, and tunnel names; `files_outside_cwd` path isolation; UUID `request_id` SHA-256 fingerprint idempotency.

## Verification

```bash
cd go-v2
AGENT_BRIDGE_NO_REAL_AGY=1 go vet ./...
AGENT_BRIDGE_NO_REAL_AGY=1 go test -race -count=1 ./...
node --test tests/dashboard_ui.test.cjs
```

## Package Layout

- `cmd/agent-bridge/` — thin CLI binary entrypoint
- `embed/` — `//go:embed` defaults (`agents.toml`, `share/ui/*`, `skills/*`, `ORCHESTRATION*.md`)
- `internal/acp/` — dual ACP v1 + v2.0 NDJSON transport, ordering barrier, declarative `VendorProfile`, Grok/Kimi observers
- `internal/adapter/` — `Adapter` interface, Antigravity `stream-json`, generic CLI, Cursor Cloud & Devin Cloud
- `internal/config/` — TOML overlay loader, v1 compatibility warnings, corrupt quarantine, comment-preserving writer
- `internal/dashboard/` — loopback `/ui` server, one-time `abu_` -> `abs_` cookie auth, CSP headers
- `internal/delivery/` — event-driven `notify_caller` and SSRF-protected IP+SNI-pinned HMAC-SHA256 webhooks
- `internal/hub/` — Central Hub (`:8765`), admin/`abw_` auth, Streamable HTTP `/mcp`, discovery client, `cloudflared` tunnel
- `internal/mcpserver/` — official Go MCP SDK server (11 tools, stdio + Streamable HTTP)
- `internal/migrate/` — `migrate-v1` engine
- `internal/persist/` — atomic redacted writes, cross-platform advisory locking (`flock` / `LockFileEx`), corrupt quarantine
- `internal/proc/` — cross-platform managed process trees (Job Objects / `Setpgid`), unlimited line reader, bounded stderr tail, sibling/orphan management
- `internal/quota/` — optional pluggable quota hook (`NoopProvider` default)
- `internal/registry/` — session/task lifecycle, v1 `state.json` compat, `request_id` idempotency, dual watchdogs
- `internal/remote/` — separate-port Remote Gateway (`:8766`), `abr_` single-turn tokens, approval queue, rotating `0600` audit log
- `internal/secrets/` — OS keyring backends (macOS Security.framework, Windows pure-Go `advapi32`, Linux D-Bus), recursive redaction, legacy cleanup
- `internal/service/` — uniform `Service` interface for local and Hub-proxied callers
- `internal/transcript/` — buffered JSONL transcript store, stall activity clock, 8000-byte paged reader
- `internal/workenv/` — proxy discovery (PowerShell profile / Windows registry), `env.deny` filtering, nested context markers
- `internal/workertoken/` — scoped `abw_` worker token ledger
- `internal/workspace/` — snapshot/diff and strict `files_outside_cwd` classification
