# rax — Remote Agent eXec

Minimal, single-binary, end-to-end encrypted tunnel for remote coding agents (**remote brain, local hands**).

Written in Rust (~6 MB standalone binary, zero runtime dependencies) using native `agent-net-core` (Noise_IK + UDP reliable streams + stateless E2EE relay with P2P probe upgrade).

- **Remote (`rax host`)**: Runs where your model credentials and Agent CLIs (`claude`, `pi`, `codex`, `agy`) live. Exposes a stealth Noise_IK UDP endpoint (~8 MB RSS) and a per-session ephemeral `127.0.0.1` loopback proxy (`RunTunnel`).
- **Local (`rax run <agent>`)**: Runs on demand in the foreground inside your project directory. Bridges your interactive terminal PTY (with truecolor & Windows VT/auto-CR handling) and executes file, search (`rg`), and shell operations locally under a strict `ExecutorGate`.
- **Zero-dependency Agent Bridges**:
  - `claude`: ephemeral Streamable HTTP MCP config + `--strict-mcp-config` + built-in tool disablement.
  - `pi`: embeds `extensions/pi-rax-bridge/index.ts` directly inside the `rax` binary.
  - `codex`: dual-mode (`--codex-mode auto|mcp|exec-server`) with `/ws/exec-server` WebSocket relay.
  - `agy` (Antigravity): auto-generated `.agents/plugins/rax/` with built-in native `rax __hook` guards (zero JS runtime required on host).
- **Pairing & Multi-Mesh**:
  - Direct 1-on-1 pairing (`rax host pair` / `rax pair`) via short-lived one-time tokens.
  - Multi-device online Mesh (`rax mesh init|invite|list|sync|revoke|leave`, `rax join`) with signed Host directories, multi-mesh coexistence, and synced revocation.
  - Stateless E2EE ciphertext relay (`rax relay` / `rax host --with-relay`) for NAT-to-NAT machines.
  - 100% wire and `~/.rax/` state compatible with `v0.1.0-ts`.

## Install & Build

### Prebuilt Binaries (GitHub Releases)

Download the archive for your platform from Releases (`linux-x86_64`, `linux-aarch64`, `macos-aarch64`, `macos-x86_64`, `windows-x86_64`) and verify against `SHA256SUMS`.

### Build from Source

Requires Rust 1.85+ (edition 2024):

```bash
# Run full workspace test suite (agent-net-core + rax)
cargo test --workspace

# Build optimized standalone release binary (~6 MB)
cargo build --release -p rax

# Install into ~/.cargo/bin/rax
cargo install --path crates/rax --locked
```

## Quick Start

```bash
# Generate/show local device identity
rax id

# Remote host: start daemon & issue a one-time pairing token
rax host --listen 0.0.0.0:19765 --public-addr <HOST_IP>:19765 --name remote-box --pair

# Local machine: pair with the remote host
rax pair "rax://pair/..." --name remote-box

# Verify E2EE connectivity, RTT, path (direct/relay), and available remote agents
rax status
rax ping remote-box

# Run remote Claude Code, Pi, Codex, or Antigravity (agy) against your local project directory
rax run claude --host remote-box
rax run pi --host remote-box
rax run codex --host remote-box --codex-mode auto
rax run agy --host remote-box
# (When only one host is paired, `--host` can be omitted: `rax run claude`)

# Non-interactive one-shot prompts
rax run claude --no-tty -- -p "Summarize this repository" --permission-mode bypassPermissions
rax run pi --no-tty -- -p --no-session "Summarize this repository"
rax run codex --no-tty --codex-mode mcp -- exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check "Summarize this repository"
rax run agy --no-tty -- --dangerously-skip-permissions -p "Summarize this repository"
```

## Relay, Multi-Mesh & Lifecycle

```bash
# Public host doubles as an E2EE ciphertext relay for NAT-only machines
rax host --listen 0.0.0.0:19765 --public-addr <PUBLIC_IP>:19765 --with-relay --relay-listen 0.0.0.0:19766

# Or run a standalone stateless E2EE relay
rax relay --listen 0.0.0.0:19766

# NAT-only host registers through the relay (upgrades to direct P2P UDP via probe when possible)
rax host --relay ws://<PUBLIC_IP>:19766/relay --pair

# Multi-device Mesh (online invite, multi-mesh coexistence, synced revocation)
rax mesh init --name my-mesh                     # Coordinator host
rax mesh invite --role client --name laptop      # Outputs one-time rax://join/...
rax join "rax://join/..."                        # Client or host joins & syncs all Mesh hosts
rax mesh list                                    # View joined Meshes and members
rax mesh sync                                    # Sync latest signed Host directory & revocations
rax mesh revoke laptop                           # Revoke a client or host across the Mesh
rax mesh leave my-mesh                           # Gracefully leave a Mesh

# Unpair a standalone host or wipe all local state
rax unpair remote-box
rax reset --yes                                  # Leave all meshes, unpair all hosts, stop daemon, wipe ~/.rax
```

## Isolated Remote Deployment

See [deploy/Dockerfile](./deploy/Dockerfile), [deploy/docker-compose.yml](./deploy/docker-compose.yml), and [deploy/rax-host.service](./deploy/rax-host.service) for running `rax host` as an unprivileged user isolated from the remote host's `~/.ssh` and environment.

See [docs/PLAN.md](./docs/PLAN.md) for the architecture overview. The archived TypeScript/Bun prototype remains tagged at `v0.1.0-ts`.
