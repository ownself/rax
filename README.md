# rax — Remote Agent eXec

Minimal, single-CLI, end-to-end encrypted tunnel for remote coding agents (**remote brain, local hands**).

- **Remote (`rax host`)**: Runs where your model credentials and Agent CLIs (`claude`, `pi`, `codex`, `agy`) live. Exposes a stealth Noise_IK UDP endpoint and per-session ephemeral `127.0.0.1` loopback proxy (`RunTunnel`).
- **Local (`rax run <agent>`)**: Runs on demand in the foreground inside your project directory. Bridges your terminal PTY and executes file, search (`rg`), and shell operations locally under a strict `ExecutorGate`.
- **Pairing (`rax host pair` / `rax pair`)**: Passwordless Ed25519 + X25519 public-key pairing via short-lived one-time pairing tokens. No `~/.ssh` keys required.
- **Relay (`rax relay` / `rax host --with-relay`, Phase 3)**: Stateless E2EE ciphertext relay for NAT-to-NAT machines.

## Quick Start (Phase 1: Claude Code & Pi)

```bash
bun install
bun test

# Generate/show local device identity
bun run rax id

# Remote host: start daemon & issue a one-time pairing token
bun run rax host --listen 0.0.0.0:19765 --public-addr <HOST_IP>:19765 --pair

# Local machine: pair with the remote host
bun run rax pair <rax://pair/...> --name remote-box

# Verify E2EE connectivity, RTT, and available remote agents
bun run rax status
bun run rax ping remote-box

# Run remote Claude Code, Pi, Codex, or Antigravity (agy) against your local project directory (interactive PTY)
bun run rax run claude --host remote-box
bun run rax run pi --host remote-box
bun run rax run codex --host remote-box --codex-mode auto
bun run rax run agy --host remote-box

# Non-interactive one-shot prompts
bun run rax run claude --host remote-box --no-pty -- -p "Summarize this repository" --dangerously-skip-permissions
bun run rax run pi --host remote-box --no-pty -- -p --no-session "Summarize this repository"
bun run rax run agy --host remote-box --no-pty -- --dangerously-skip-permissions -p "Summarize this repository"

# Build a standalone single-file binary (embeds core.wasm & pi-rax-bridge)
bun run build
```

## Multi-Node Relay & Optional Mini-CA (Phase 3)

```bash
# Public host doubles as an E2EE ciphertext relay for NAT-only machines
bun run rax host --listen 0.0.0.0:19765 --public-addr <PUBLIC_IP>:19765 --with-relay --relay-listen 0.0.0.0:19766

# Or run a standalone stateless E2EE relay
bun run rax relay --listen 0.0.0.0:19766

# NAT-only host registers through the relay (automatically upgrades to P2P UDP via probe when possible)
bun run rax host --relay ws://<PUBLIC_IP>:19766/relay --pair

# Optional Mini-CA for zero per-pair setup across 5+ devices
bun run rax ca init --name my-mesh
bun run rax ca issue --pubkey <DEVICE_X25519_PK> --name laptop --role client --days 30
bun run rax ca trust <ROOT_PUBLIC_KEY>
bun run rax ca install <rax://cert/...>
```

## Isolated Remote Deployment

See `deploy/Dockerfile`, `deploy/docker-compose.yml`, and `deploy/rax-host.service` for running `rax host` as an unprivileged user isolated from the remote host's `~/.ssh` and environment.

See [docs/PLAN.md](./docs/PLAN.md) for the full phased architecture and roadmap.
