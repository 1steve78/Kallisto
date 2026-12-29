<p align="center">
  <img src="docs/assets/kallisto-logo.svg" alt="Kallisto Logo" width="220" />
</p>

<h1 align="center">Kallisto</h1>

<p align="center">
  <strong>A lightweight, Go-native MCP gateway and local AI agent hub paired with a pinned Rust execution worker in a hardened Kali sandbox.</strong>
</p>

<p align="center">
  Designed around <strong>fail-closed security</strong>, <strong>single-pipeline governance</strong> (<code>chat</code> and <code>mcp serve</code> share the exact same policy, HITL approval, and audit engine), and <strong>deterministic execution replay</strong> — without Python/LangGraph dependency trees, databases, or orchestration sprawl.
</p>

---

## Lightweight Go-Native Hub vs. Heavyweight Multi-Language Stacks

| Dimension | **Kallisto (This Project)** | **Heavyweight Multi-Language Orchestrators** *(e.g. LangGraph / Python stacks)* |
| :--- | :--- | :--- |
| **Languages & Runtime** | **Go** (CLI, MCP client/server, policy, replay engine — `13.2 MiB` binary) + **Rust** (pinned static musl sandbox daemon — `2.4 MiB`) | Python + Node/TypeScript + JVM/C++ bindings, virtualenvs, and heavy pip/npm dependency trees |
| **Containers Required** | **1** minimal hardened Kali sandbox container (`~78.3 MiB`) + Ollama *(host or 1 Compose service)* | Multiple containers: orchestrator API, Postgres/Redis/Neo4j state stores, vector DB, worker sidecars |
| **Cold-Start Time** | **~310 ms** measured CLI cold start on Windows (`mcp-hub.exe version`), single-process startup | Multi-second Python runtime + LangGraph import graph + DB connection/migration startup |
| **Memory & State Backend** | **Zero external DB**: in-memory conversation state, host-only per-engagement append-only JSONL audits (`./audits/engagement-<id>.jsonl`), and portable JSON run traces (`./replays/engagement-<id>/`) | External Postgres/SQLite/Redis checkpoints + separate vector/graph stores required to persist runs |
| **Determinism & Replay** | **Built-in deterministic replay & diffing**: every model response, policy evaluation, human approval decision, and tool result is recorded for offline (`stub`) or `live` re-execution and step-by-step diffing | Non-deterministic LLM/graph checkpoints without built-in argument-bound approval replay or structural run diffing |
| **Approval & Security Boundary** | Allowlist `Policy Engine` + single-use SHA-256 argument-bound `[A]`/`[D]` HITL approvals (terminal & MCP SEP-2322 elicitation) before any mutation or sandbox HTTP call | Tool wrappers and middleware hooks often spread across agent nodes; host/container separation varies |
| **Interactive Shell Support** | Native **`tmux` + session-nonced PS1 markers** in Rust (`POST /execute_tmux`) supporting persistent `cd`/`env`, blocking REPLs (`is_input`), interrupts (`C-c`), and 64 KiB stream caps | Heavy PTY/SSH/tmux wrappers inside Python orchestrators |

---

## Architecture Overview

```text
  External MCP Client (Claude Code, Codex, Kallisto)
         │  MCP stdio (SEP-2322 Elicitation for approvals)
         ▼
┌──────────────────────────────────────────────────────────────────────┐
│                   Kallisto (Go CLI / MCP Gateway)                    │
│                                                                      │
│   Native chat REPL ──┐                                               │
│   mcp serve (stdio) ─┼─► Central ToolRunner (Zero Bypass)            │
│                      │     1. Allowlist Policy + Workspace Boundary  │
│                      │     2. Single-Use Arg-Bound Approval Manager  │
│                      │     3. Per-Engagement JSONL Audit Logger      │
│                      │        (./audits/engagement-<id>.jsonl)       │
│                      │     4. Deterministic Replay Trace Recorder    │
│                      │        (./replays/engagement-<id>/<run>.json) │
│                      └───────────┬───────────────────────┬───────────┘
│                                  │ Read-Only Local       │ HTTP (Exec)
└──────────────────────────────────┼───────────────────────┼───────────┘
                                   ▼                       ▼
                      ./engagements/          ┌────────────────────────┐
                      engagement-<id>/  ◄─────┤ sandbox-worker (Rust)  │
                      (host bind mount)       │ Kali Container         │
                                              │  • POST /execute       │
                                              │  • POST /execute_tmux  │
                                              │  • GET  /commands/{id} │
                                              │  • cap_drop ALL +      │
                                              │    minimal net/proc    │
                                              └────────────────────────┘
```

### Key Architectural Properties
- **Strict Read/Mutate Split**: Read-only tools (`list_files`, `read_file`, `search_files`, `git_status`, `git_diff`) stay local in Go inside canonical symlink-checked boundaries ([docs/workspace-security.md](docs/workspace-security.md)). Mutating/command tools (`run_command`, `command_status`, `command_output`, `kill_command`, `execute_tmux`) **never run on the host** — they route exclusively over HTTP to the Rust worker inside the hardened Kali container (`cap_drop: [ALL]`, `no-new-privileges: true`, `mem_limit`, `pids_limit`, `init: true`).
- **One Tool Pipeline for Two Consumers**: Both `mcp-hub chat` and `mcp-hub mcp serve` share `agent.ToolRunner` and the exact same policy, argument-fingerprinted approval, and audit log implementation.
- **Engagement Isolation Outside Sandbox Write Scope**: Workspaces live under `./engagements/engagement-<id>` (mounted into `/workspace/engagement-<id>`), while audit logs (`./audits/engagement-<id>.jsonl`) and replay traces (`./replays/engagement-<id>/<run>.json`) live strictly outside the container mount so untrusted code inside the sandbox cannot tamper with its own trail.

---

## Deterministic Replay & Structural Diffing Demo

Unlike non-deterministic graph orchestrators, every **Kallisto** run records:
1. Exact ordered **model responses** (`model_response`: message content + tool calls)
2. Exact **policy evaluations**, **approval decisions** (`user_approved` / `user_denied` / `auto_allowed` / `policy_blocked`), and **tool execution results** (`tool_execution`)

This lets you **re-execute deterministically offline**, **re-verify against a live workspace/sandbox with pinned model/approval choices**, or **diff two runs side-by-side**:

```bash
# 1. Run an engagement-scoped task (writes ./audits/engagement-alpha.jsonl and ./replays/engagement-alpha/<run-id>.json)
.\mcp-hub.exe chat --engagement alpha "Inspect workspace files and verify hostname inside sandbox"

# 2. List and inspect recorded runs for an engagement
.\mcp-hub.exe replay list --engagement alpha
.\mcp-hub.exe replay show .\replays\engagement-alpha\run-<id>.json

# 3. Deterministic offline replay (zero LLM or container dependencies; re-verifies Policy + ApprovalManager + exact outputs)
.\mcp-hub.exe replay run .\replays\engagement-alpha\run-<id>.json

# 4. Live-tool replay (replays exact model choices and approvals against the live workspace + Docker sandbox, then diffs output drift)
.\mcp-hub.exe replay run --mode live --engagement alpha --allow-drift --record .\live-check.json .\replays\engagement-alpha\run-<id>.json

# 5. Diff any two traces structurally (or pass --json for CI pipelines)
.\mcp-hub.exe replay diff .\replays\engagement-alpha\run-<id>.json .\live-check.json
```

---

## Quickstart

### 1. Start the Hardened Sandbox Container
```powershell
# If Ollama is already running on host port 11434, offset the Compose Ollama port:
$env:OLLAMA_PORT = "11435"
docker compose up -d --build sandbox
```

Check environment health (config validation, per-engagement host mount, and sandbox `/healthz` probe):
```powershell
.\mcp-hub.exe doctor
```

### 2. Interactive Chat or Headless MCP Server (`mcp serve`)
```powershell
# Native chat REPL scoped to engagement "alpha"
.\mcp-hub.exe chat --engagement alpha

# Ask once for permission, then run subsequent permitted commands without prompting
.\mcp-hub.exe chat --engagement alpha --full-access

# Expose all tools (read tools + sandbox run_command + interactive execute_tmux) as an MCP stdio server
.\mcp-hub.exe mcp serve --engagement alpha

# Same MCP stdio server with ask-once full access mode
.\mcp-hub.exe mcp serve --engagement alpha --full-access
```

In both `chat` (via `[F] Full access` or `/full-access on`) and `mcp serve` (via `"full_access"` elicitation or `--full-access`), granting permission once lets the agent run remaining policy-permitted commands in that session without re-prompting, while workspace/sandbox `cwd` boundaries and `Policy` denials remain strictly enforced.

### 3. Interactive `tmux` Sessions (`execute_tmux`)
For stateful shells or interactive REPLs (`msfconsole`, `python3`, etc.), `execute_tmux` maintains named tmux sessions isolated per engagement (`mcphub_<workspace_hash>_<session>`) using nonced bash `PS1` markers (`__MH_<nonce>_PS1:<seq>:<ec>__`) for shell exit-code detection and prompt-aware output delta tracking with 64 KiB caps.

### Optional HTB VPN Sandbox (Linux & Windows Docker Desktop WSL2)
The HTB overlay runs OpenVPN inside the sandbox container so `run_command`, `execute_tmux`, and MCP clients can reach HTB target IPs directly through `tun0`. It adds `NET_ADMIN` and `/dev/net/tun` only to the `sandbox` service; the regular sandbox configuration stays unchanged.

> **Important:** Do **not** connect OpenVPN only on your Windows host and expect the sandbox container (or MCP tools) to reach HTB target IPs — Docker's `sandbox-net` bridge isolates the container from host VPN adapters, and connecting the same `.ovpn` pack on both the Windows host and the container will conflict on HTB's single-session tunnel. Disconnect any host OpenVPN session using the same profile and start Docker with `compose.htb.yaml` so OpenVPN runs inside the Kali container itself (supported on Linux Docker hosts and Windows Docker Desktop with the WSL2 backend).

1. Put the HTB VPN connection pack files in the ignored local `./secrets/` directory, preserving any certificate/key files referenced by the `.ovpn` profile, and name the profile `htb.ovpn` (or set `HTB_OVPN_FILE=<name>.ovpn`).
2. Build and start the VPN-enabled sandbox:
   ```bash
   mkdir -p secrets
   docker compose -f compose.yaml -f compose.htb.yaml up -d --build sandbox
   ```
   The `secrets/` directory is mounted read-only at `/vpn`. If the HTB profile requires a username/password file, put it in `./secrets/` and update `auth-user-pass` to `/vpn/<filename>` (or a relative filename in `./secrets/`).
3. Confirm `docker compose logs sandbox` reports `HTB VPN is up on tun0`, then run `.\mcp-hub.exe doctor` (which checks `/healthz` and `htb_vpn` tunnel status) and verify with an approved command such as `ip -4 addr show tun0` or `ip route`.
4. Use `run_command` for bounded commands and `execute_tmux` or background commands with `command_status` for longer sessions. `nmap`, `curl`, and `nc` are included. Build with `INSTALL_RECON_APT=true` for optional `ffuf`, `gobuster`, `nikto`, `sqlmap`, and `whatweb`.

Keep target activity within the HTB machine and network scope granted by HTB. This overlay provides VPN connectivity; the current command tool does not enforce CIDR restrictions on arbitrary shell commands, and it does not configure HTB API control. Do not use `network_mode: host` on Windows Docker Desktop as a substitute for this isolated tunnel.

---

## Development & Verification

```powershell
# Run Go unit suite, vet, and build
go test -count=1 ./...
go vet ./...
go build -o mcp-hub.exe .

# Run Rust sandbox worker checks
Set-Location sandbox-worker
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings

# Run live Docker integration suite (Stage 4 stateless exec, Stage 5 mcp serve, Stage 6 interactive tmux)
Set-Location ..
$env:MCP_HUB_LIVE_DOCKER = "1"
go test -v -count=1 ./internal/cli -run "TestLiveDocker|TestMCPServe"
```

## Further Documentation
- [docs/architecture.md](docs/architecture.md) — MCP Gateway & routing architecture
- [docs/security.md](docs/security.md) — Policy allowlists, HITL approvals, and fail-closed defaults
- [docs/workspace-security.md](docs/workspace-security.md) — Canonical path validation & symlink confinement
