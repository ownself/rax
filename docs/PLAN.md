# rax Development Plan

## 1. Core Architecture Principles

**rax (Remote Agent eXec)** separates a coding agent's **brain** (model subscriptions/API keys + official CLI process on a remote host) from its **hands** (source code + file/search/shell executor on the local machine) over an end-to-end encrypted user-space tunnel.

1. **Single CLI, Explicit Roles, Zero Local Daemon**:
   - `rax host [--with-relay]`: Long-running remote service hosting agents and per-session `RunTunnel` loopback proxies.
   - `rax run <claude|pi|codex> [--host <alias>]`: Foreground on-demand local process combining PTY terminal I/O and workspace-scoped `LocalExecutor`. Zero background ports when idle; multi-project isolated.
   - `rax pair` / `rax host pair` / `rax host revoke <peer>`: Passwordless Ed25519 + X25519 static public-key pairing via short-lived one-time tokens (`rax://pair/...`).
   - `rax relay`: Stateless E2EE ciphertext relay mode integrated in the same CLI (Phase 3).
2. **Official Tool Hooks + Native TUI (Zero Hack)**:
   - Native terminal experience via PTY streaming (full Claude Code / Pi / Codex TUI, diffs, shortcuts, `/compact`).
   - Claude Code: Streamable HTTP MCP (`/mcp/rax_exec`) + `--disallowedTools` + OS/workspace prompt addendum.
   - Pi: Lightweight `pi-rax-bridge` extension routing `read/write/edit/ls/grep/find/bash` to `/exec/*`.
   - Codex: Zero-install `/mcp/rax_exec` or native `codex exec-server` over `/ws/exec-server`.
3. **Transport & Security**:
   - Reuses Apache-2.0 `@cindy/agent-net-core` (Rust WASM core + Node/Bun UDP driver): Noise_IK_25519 + AES-256-GCM + SHA-256, WireGuard-style MAC1 stealth drop, Cookie Reply DoS protection, multi-stream priority multiplexing, BBR congestion control, and FEC.
   - Pure user-space application tunnel (no TUN / L3 VPN, zero lateral movement, no topology exposure).
   - Per-session `127.0.0.1:0` `RunTunnel` with 32-byte ephemeral Bearer token.
   - Local `ExecutorGate` blocking workspace escapes (`realpath`), sensitive directories (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `/var/run/tailscale`), and credential dumps.

## 2. Stream Allocation over Agent-Net

| Stream | Priority | Direction | Purpose |
| :--- | :--- | :--- | :--- |
| Default stream (0) | `interactive (1)` | Bidirectional | Control plane: `hello`, `pair`, `ping/pong`, `session.open/close`, PTY `resize`, keepalive |
| PTY streams | `interactive (0)` | 1 uni stream each way | Stdin (local -> remote) and ANSI stdout (remote -> local) |
| Reverse HTTP streams | `normal (3)` | Per request (remote -> local) | `/mcp/rax_exec` and `/exec/*`; stream close/abandon triggers `AbortSignal` |
| Reverse WS streams | `normal (3)` | Per WS conn (remote -> local) | Phase 2 Codex `/ws/exec-server` JSON-RPC bridge |

## 3. Phased Roadmap

### Phase 0: Foundation, Identity, Pairing & E2EE Transport
- [x] Clone & initialize `git@github.com:ownself/rax.git` with Bun + TypeScript
- [x] Vendor `@cindy/agent-net-core` (`core.wasm` + `node.mts`) and verify under Bun
- [x] Implement `~/.rax/` config store (`identity.json`, `hosts.json`, `authorized_peers.json`)
- [x] Implement framing & control RPC over `agent-net-core`
- [x] Implement `rax id`, `rax host`, `rax host pair`, `rax pair`, `rax host revoke`, `rax ping`
- [x] End-to-end automated tests: pairing, authorized reconnect, unauthorized MAC1/admit rejection, revocation, encrypted ping

### Phase 1: MVP — Claude Code & Pi Remote Execution
- [x] Local executor (`Read`, `Write`, `Edit`, `ReadDir`, `Grep`/`Glob` via `rg`, `Bash` with process-tree kill on abort)
- [x] `ExecutorGate` (workspace boundary, symlink/traversal guard, sensitive path & credential command deny list)
- [x] Local adapter: `/mcp/rax_exec` (JSON-RPC 2.0 Streamable HTTP MCP)
- [x] Local adapter: `/exec/*` (Pi REST/JSON)
- [x] Remote `RunTunnel` (`127.0.0.1:0`, 32-byte Bearer token, MCP `notifications/cancelled` propagation)
- [x] Remote PTY session manager (`Bun.Terminal`) + `SIGWINCH` resize forwarding
- [x] Agent launcher: `claude` (`--mcp-config`, `--strict-mcp-config`, `--disallowedTools`, prompt addendum)
- [x] Agent launcher: `pi` (`extensions/pi-rax-bridge`)
- [x] Cross-OS path normalization (Windows/macOS local <-> Linux remote) and output truncation

### Phase 2: Production Hardening, Codex & Containerization
- [x] Keepalive for long-running MCP tool calls (SSE `: waiting` keepalive + periodic NAT keepalive ping)
- [x] `rax hosts` / `rax status` (parallel live probe: latency, online status, remote available agents)
- [x] Codex support (dual-mode: zero-install `/mcp/rax_exec` and native `codex exec-server` over `/ws/exec-server`)
- [x] Rootless Docker (`deploy/Dockerfile`, `deploy/docker-compose.yml`) and hardened `systemd` (`deploy/rax-host.service`) templates
- [x] Single-file binary builds (`bun build --compile` with embedded `core.wasm` and `pi-rax-bridge`)

### Phase 3: Multi-Node NAT-to-NAT Relay & Mini-CA
- [x] `rax relay` and `rax host --with-relay` stateless E2EE ciphertext router (WebSocket binary framing + Ed25519 challenge-response registration)
- [x] `Endpoint.createLink` + `Connection.probe` candidate exchange for P2P hole-punching with seamless E2EE relay fallback
- [x] Optional Root Key + `DeviceCertificate` mini-CA (`rax ca init|issue|trust|install|revoke|info`) for 5+ device meshes

### Phase 4 (`v0.2.0`): Antigravity (`agy`), Online Multi-Mesh & Native Rust Rewrite
- [x] Antigravity (`agy`) launcher with per-session `.agents/plugins/rax/` and native `rax __hook` guards (zero host JS runtime)
- [x] Windows raw-mode TUI fix (`DISABLE_NEWLINE_AUTO_RETURN` + `ENABLE_VIRTUAL_TERMINAL_INPUT`) and headless truecolor PTY env injection
- [x] Online Multi-Mesh (`rax mesh init|invite|list|sync|revoke|leave`, `rax join`), `rax unpair`, and `rax reset`
- [x] Full native Rust rewrite (`crates/rax` + vendored `vendor/agent-net-core-rs`, `portable-pty`, `crossterm`, `axum`, `tokio-tungstenite`) preserving 100% wire & `~/.rax/` compatibility with `v0.1.0-ts`
- [x] Automated CI (`ci.yml`) & 5-target GitHub Releases workflow (`release.yml` with `SHA256SUMS`) and live Windows ↔ Linux public-internet E2E verification across all 4 agents (`claude`, `pi`, `codex`, `agy`)
