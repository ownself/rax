# Isolated, unprivileged remote host container for `rax host` (native Rust binary).
# Keeps remote Agent CLIs (Claude Code / Pi / Codex / Antigravity) away from the host's ~/.ssh and system env.

FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor/agent-net-core-rs ./vendor/agent-net-core-rs
COPY extensions/pi-rax-bridge ./extensions/pi-rax-bridge
RUN cargo build --release --locked -p rax

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git ripgrep curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 -s /bin/bash rax

# Install desired agent CLIs inside the container (customize as needed):
# e.g., Node.js + @anthropic-ai/claude-code / @openai/codex / @earendil-works/pi-coding-agent / agy

COPY --from=builder /build/target/release/rax /usr/local/bin/rax
RUN chmod 0755 /usr/local/bin/rax

USER rax
WORKDIR /home/rax
ENV HOME=/home/rax
ENV RAX_HOME=/home/rax/.rax

VOLUME ["/home/rax/.rax"]
EXPOSE 19765/udp
EXPOSE 19766/tcp

ENTRYPOINT ["/usr/local/bin/rax", "host", "--listen", "0.0.0.0:19765"]
