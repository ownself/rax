# Isolated, unprivileged remote host container for `rax host`.
# Keeps remote Agent CLIs (Claude Code / Pi / Codex) away from the host's ~/.ssh and system env.

FROM oven/bun:1-debian AS builder
WORKDIR /build
COPY package.json bun.lock tsconfig.json ./
RUN bun install --frozen-lockfile
COPY src ./src
COPY extensions ./extensions
COPY vendor ./vendor
RUN bun build --compile src/cli/index.ts --outfile /build/rax

FROM node:22-bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git ripgrep curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 -s /bin/bash rax

# Install desired agent CLIs globally inside the container (customize as needed):
# RUN npm install -g @anthropic-ai/claude-code @openai/codex @earendil-works/pi-coding-agent

COPY --from=builder /build/rax /usr/local/bin/rax
RUN chmod 0755 /usr/local/bin/rax

USER rax
WORKDIR /home/rax
ENV HOME=/home/rax
ENV RAX_HOME=/home/rax/.rax

VOLUME ["/home/rax/.rax"]
EXPOSE 19765/udp

ENTRYPOINT ["/usr/local/bin/rax", "host", "--listen", "0.0.0.0:19765"]
