# MCP Hub

**A lightweight, Go-native MCP gateway and local AI agent hub paired with a pinned Rust execution worker in a hardened Kali sandbox.**

Designed around **fail-closed security**, **single-pipeline governance** (`chat` and `mcp serve` share the exact same policy, HITL approval, and audit engine), and **deterministic execution replay** — without Python/LangGraph dependency trees, databases, or orchestration sprawl.

---

## Lightweight Go-Native Hub vs. Heavyweight Multi-Language Stacks

| Dimension | **MCP Hub (This Project)** | **Heavyweight Multi-Language Orchestrators** *(e.g. LangGraph / Python stacks)* |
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
  External MCP Client (Claude Code, Codex, mcp-hub client)
         │  MCP stdio (SEP-2322 Elicitation for approvals)
         ▼
┌──────────────────────────────────────────────────────────────────────┐
│                   mcp-hub (Go CLI / MCP Gateway)                     │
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

Unlike non-deterministic graph orchestrators, every `mcp-hub` run records:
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

# Expose all tools (read tools + sandbox run_command + interactive execute_tmux) as an MCP stdio server
.\mcp-hub.exe mcp serve --engagement alpha
```

### 3. Interactive `tmux` Sessions (`execute_tmux`)
For stateful shells or interactive REPLs (`msfconsole`, `python3`, etc.), `execute_tmux` maintains named tmux sessions isolated per engagement (`mcphub_<workspace_hash>_<session>`) using nonced bash `PS1` markers (`__MH_<nonce>_PS1:<seq>:<ec>__`) for shell exit-code detection and prompt-aware output delta tracking with 64 KiB caps.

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
