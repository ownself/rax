# rax — Remote Agent eXec

Minimal, single-binary, end-to-end encrypted tunnel for remote coding agents (**remote brain, local hands**).

Written in Rust (**v0.2.0**, ~6 MB standalone binary, zero runtime dependencies) using native `agent-net-core` (Noise_IK + UDP reliable streams + stateless E2EE relay with P2P probe upgrade).

- **Remote (`rax host`)**: Runs where your model credentials and Agent CLIs (`claude`, `pi`, `codex`, `agy`) live. Exposes a stealth Noise_IK UDP endpoint (~8 MB RSS) and a per-session ephemeral `127.0.0.1` loopback proxy (`RunTunnel`).
- **Local (`rax run <agent>`)**: Runs on demand in the foreground inside your project directory. Bridges your interactive terminal PTY (truecolor + Windows VT/auto-CR handling) and executes file, search (`rg`), and shell operations locally under a strict `ExecutorGate`.
- **Zero-dependency Agent Bridges**:
  - `claude`: ephemeral Streamable HTTP MCP config + `--strict-mcp-config` + built-in tool disablement.
  - `pi`: embeds `extensions/pi-rax-bridge/index.ts` directly inside the `rax` binary.
  - `codex`: dual-mode (`--codex-mode auto|mcp|exec-server`) with `/ws/exec-server` WebSocket relay.
  - `agy` (Antigravity): auto-generated `.agents/plugins/rax/` with built-in native `rax __hook` guards (zero JS runtime required on host).
- **Pairing & Multi-Mesh**:
  - Direct 1-on-1 pairing (`rax host pair` / `rax pair`) via short-lived one-time tokens.
  - Multi-device online Mesh (`rax mesh init|invite|list|sync|revoke|leave`, `rax join`) with signed Host directories, multi-mesh coexistence, and synced revocation.
  - Stateless E2EE ciphertext relay (`rax relay` / `rax host --with-relay`) for NAT-to-NAT machines.
  - 100% wire and `~/.rax/` state compatible with `v0.1.0-ts` (zero re-pairing on upgrade).

> For full Chinese installation, pairing, Multi-Mesh, and `~/.rax/` configuration reference, see [docs/CONFIGURATION.md](./docs/CONFIGURATION.md).

---

## 1. Install Rust `rax 0.2.0`

### Option A: Package Managers (Scoop / Homebrew — Recommended)

**Windows (Scoop):**
```powershell
scoop bucket add ownself-app-distribution https://github.com/ownself/app-distribution
scoop install ownself-app-distribution/rax
# Upgrade later:
scoop update && scoop update rax
```

**macOS / Linux (Homebrew):**
```bash
brew tap ownself/app-distribution https://github.com/ownself/app-distribution
brew install ownself/app-distribution/rax
# Upgrade later:
brew update && brew upgrade ownself/app-distribution/rax
```

### Option B: Prebuilt Binaries (GitHub Releases)

Download the archive for your platform (`rax-linux-x64.tar.gz`, `rax-linux-arm64.tar.gz`, `rax-macos-arm64.tar.gz`, `rax-macos-x64.tar.gz`, `rax-windows-x64.zip`) and verify against `SHA256SUMS`:

```bash
# Linux / macOS
sha256sum -c SHA256SUMS --ignore-missing
mkdir -p rax-dist && tar -xzf rax-<platform>.tar.gz -C rax-dist
install -m 0755 rax-dist/rax ~/.local/bin/rax
rax --version
```

```powershell
# Windows (PowerShell)
Expand-Archive .\rax-windows-x64.zip -DestinationPath .\rax-dist -Force
New-Item -ItemType Directory -Force "$env:USERPROFILE\.local\bin" | Out-Null
Copy-Item .\rax-dist\rax.exe "$env:USERPROFILE\.local\bin\rax.exe" -Force
rax --version
```

### Option C: Build from Source (Rust 1.85+, Edition 2024)

```bash
# Linux / macOS (install Rust if needed: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal)
git clone git@github.com:ownself/rax.git
cd rax
cargo test --workspace --locked
cargo build --release --locked -p rax
install -m 0755 target/release/rax ~/.local/bin/rax
# Or install directly via Cargo:
# cargo install --path crates/rax --locked
```

```powershell
# Windows (install Rust via `scoop install rustup-msvc` or `scoop install rustup-gnu`)
git clone git@github.com:ownself/rax.git
cd rax
cargo build --release --locked -p rax
Copy-Item target\release\rax.exe "$env:USERPROFILE\.cargo\bin\rax.exe" -Force
rax --version
```

### Upgrading from `v0.1.0-ts` (Bun)

Keep `~/.rax/` untouched—existing identities, paired hosts, and authorized peers work out of the box. Simply remove the old Bun wrapper (`~/.bun/bin/rax` or `%USERPROFILE%\.bun\bin\rax.bunx` & `rax.exe`), place the native Rust `rax` binary on your `PATH`, and restart `rax host` on the remote machine.

---

## 2. Pairing & Quick Start

Ensure the remote host allows inbound **UDP `19765`** (plus **TCP `19766`** if using the E2EE relay).

### Direct 1-on-1 Pairing

```bash
# 1. On the remote host: start daemon & generate a one-time pairing URI (5 min TTL)
rax host --listen 0.0.0.0:19765 --public-addr <HOST_IP>:19765 --name remote-box --pair
# (If `rax host` is already running, issue a fresh URI anytime with `rax host pair --ttl 600`)

# 2. On your local machine: pair with the remote host
rax pair "rax://pair/..." --name remote-box

# 3. Verify E2EE connectivity, RTT, path (direct/relay), and available remote agents
rax status
rax ping remote-box --count 4
```

### Running Remote Agents Against Your Local Workspace

```bash
cd /path/to/your-project

# Interactive PTY (when only one host is paired, `--host` can be omitted)
rax run claude --host remote-box
rax run pi --host remote-box
rax run codex --host remote-box --codex-mode auto
rax run agy --host remote-box

# Non-interactive one-shot prompts
rax run claude --no-tty -- -p "Summarize this repository" --permission-mode bypassPermissions
rax run pi --no-tty -- -p --no-session "Summarize this repository"
rax run codex --no-tty --codex-mode mcp -- exec --dangerously-bypass-approvals-and-sandbox --skip-git-repo-check "Summarize this repository"
rax run agy --no-tty -- --dangerously-skip-permissions -p "Summarize this repository"
```

---

## 3. NAT Relay, Multi-Mesh & Lifecycle

```bash
# NAT-to-NAT E2EE ciphertext relay (embedded on public host or standalone)
rax host --listen 0.0.0.0:19765 --public-addr <PUBLIC_IP>:19765 --with-relay --relay-listen 0.0.0.0:19766
rax relay --listen 0.0.0.0:19766                                    # Standalone stateless relay
rax host --relay ws://<PUBLIC_IP>:19766/relay --name office --pair  # NAT-only host (auto P2P upgrade)

# Multi-device Online Mesh (one-time invite, multi-mesh coexistence, synced revocation)
rax mesh init --name my-mesh --public-addr <COORD_IP>:19765         # Coordinator host
rax mesh invite --role client --name laptop                         # Outputs one-time rax://join/...
rax join "rax://join/..."                                           # Client or host joins & syncs hosts
rax mesh list                                                       # View joined Meshes and members
rax mesh sync                                                       # Sync latest signed Host directory
rax mesh revoke laptop                                              # Revoke a member across the Mesh
rax mesh leave my-mesh                                              # Gracefully leave a Mesh

# Unpair, revoke, or wipe all local state
rax host peers                                                      # List authorized clients on host
rax host revoke <name|deviceId>                                     # Revoke a direct client on host
rax unpair remote-box                                               # Unpair host (use --local for local-only)
rax reset --yes                                                     # Leave meshes, unpair, stop daemon, wipe ~/.rax
```

---

## 4. Documentation & Deployment

- **Installation, Pairing & `~/.rax/` Configuration Guide**: [docs/CONFIGURATION.md](./docs/CONFIGURATION.md)
- **Architecture & Roadmap**: [docs/PLAN.md](./docs/PLAN.md)
- **Isolated Remote Deployment**: [deploy/Dockerfile](./deploy/Dockerfile), [deploy/docker-compose.yml](./deploy/docker-compose.yml), and [deploy/rax-host.service](./deploy/rax-host.service)
- **Archived TypeScript/Bun Prototype**: tagged at `v0.1.0-ts`
