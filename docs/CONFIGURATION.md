# rax v0.2.0 安装、配对与配置指南

本文档面向原生 Rust 单文件版 **rax v0.2.0**，涵盖 Linux / macOS / Windows 安装与升级、三种配对/组网方式、`~/.rax/` 配置文件说明、网络端口与安全边界。

---

## 1. 安装与升级（Rust 0.2.0）

`rax 0.2.0` 编译为单个静态/原生可执行文件（Windows 约 5.7 MB，Linux 约 6.4 MB），**运行期零 Node.js / Bun / Python 依赖**。
（仅在本地客户端使用 `Glob` / `Grep` 工具时建议安装 `ripgrep` (`rg`)；在宿主机上按需安装你准备调用的官方 Agent CLI：`claude`、`pi`、`codex`、`agy`。）

### 方式 A：通过 Scoop / Homebrew 一键安装与更新（推荐）

**Windows (Scoop)：**
```powershell
scoop bucket add ownself-app-distribution https://github.com/ownself/app-distribution
scoop install ownself-app-distribution/rax
# 后续更新：
scoop update && scoop update rax
```

**macOS / Linux (Homebrew)：**
```bash
brew tap ownself/app-distribution https://github.com/ownself/app-distribution
brew install ownself/app-distribution/rax
# 后续更新：
brew update && brew upgrade ownself/app-distribution/rax
```

### 方式 B：手动下载 GitHub Release 预编译二进制

从 GitHub Releases 下载对应平台的压缩包与 `SHA256SUMS`：

| 平台 | 架构 | 文件名 |
| :--- | :--- | :--- |
| Linux | x86_64 | `rax-linux-x64.tar.gz` |
| Linux | ARM64 | `rax-linux-arm64.tar.gz` |
| macOS | Apple Silicon (ARM64) | `rax-macos-arm64.tar.gz` |
| macOS | Intel (x86_64) | `rax-macos-x64.tar.gz` |
| Windows | x86_64 | `rax-windows-x64.zip` |

**Linux / macOS：**
```bash
sha256sum -c SHA256SUMS --ignore-missing
mkdir -p rax-dist && tar -xzf rax-<platform>.tar.gz -C rax-dist
install -m 0755 rax-dist/rax ~/.local/bin/rax
rax --version   # 应输出 rax 0.2.0
```

**Windows (PowerShell)：**
```powershell
Get-FileHash .\rax-windows-x64.zip -Algorithm SHA256
Expand-Archive .\rax-windows-x64.zip -DestinationPath .\rax-dist -Force
New-Item -ItemType Directory -Force "$env:USERPROFILE\.local\bin" | Out-Null
Copy-Item .\rax-dist\rax.exe "$env:USERPROFILE\.local\bin\rax.exe" -Force
# 确保 %USERPROFILE%\.local\bin 在用户 PATH 中，然后新开终端验证：
rax --version   # 应输出 rax 0.2.0
```

### 方式 C：从源码编译（Rust 1.85+，Edition 2024）

**Linux / macOS：**
```bash
# 如未安装 Rust：
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
source "$HOME/.cargo/env"

git clone git@github.com:ownself/rax.git
cd rax
cargo build --release --locked -p rax
install -m 0755 target/release/rax ~/.local/bin/rax
# 或者直接安装到 ~/.cargo/bin/rax：
# cargo install --path crates/rax --locked
```

**Windows：**
```powershell
# 若已装 Visual Studio Build Tools（MSVC）：
scoop install rustup-msvc
# 若未装 MSVC 但有 Scoop MinGW gcc，也可使用：
# scoop install rustup-gnu

git clone git@github.com:ownself/rax.git
cd rax
cargo build --release --locked -p rax
Copy-Item target\release\rax.exe "$env:USERPROFILE\.cargo\bin\rax.exe" -Force
rax --version
```

### 从旧版 TypeScript/Bun (`v0.1.0-ts`) 无缝升级

Rust `0.2.0` 与 `v0.1.0-ts` 保持 **100% 线协议与 `~/.rax/` 数据格式兼容**，**无需重新配对**：
1. **切勿删除 `~/.rax/`**（身份密钥、已配对主机与授权客户端列表均直接复用）。
2. 移除旧版 `bun link` 生成的软链/封装文件：
   - Linux / macOS：`rm -f ~/.bun/bin/rax`
   - Windows：`Remove-Item "$env:USERPROFILE\.bun\bin\rax.bunx", "$env:USERPROFILE\.bun\bin\rax.exe" -ErrorAction SilentlyContinue`
3. 将新编译/下载的原生 Rust `rax`（或 `rax.exe`）放入 `PATH` 目录，宿主机重启 `rax host` 即可。

---

## 2. 配对与组网步骤

在开始前，确认以下网络前提：
- **宿主机直连模式**：宿主机需放行 **UDP `19765`**（或在 `--listen` 指定的 UDP 端口）。
- **NAT 穿透 / 中继模式**：中继节点需放行 **TCP `19766`**（WebSocket `/relay`，所有载荷均为端到端 Noise_IK 密文，中继无法解密）。

### 模式 1：一对一直连配对（最常用）

适用于宿主机具备公网 IP 或局域网可达 IP 的场景。

**步骤 1 — 宿主机启动守护进程并生成一次性配对串：**
```bash
# 首次启动时直接附带 --pair 输出 5 分钟有效的一次性配对串
rax host --listen 0.0.0.0:19765 --public-addr <HOST_PUBLIC_IP>:19765 --name my-host --pair
```

若宿主机已在后台运行，可在宿主机另开终端随时签发新配对串（无需重启 `rax host`）：
```bash
rax host pair --ttl 600   # 有效期 600 秒，默认 300 秒
```
输出形如：
```text
One-time pairing URI (expires ..., TTL 600s):
rax://pair/eyJ2IjoxLC...
```

**步骤 2 — 客户端完成配对：**
```bash
rax pair "rax://pair/eyJ2IjoxLC..." --name my-host
```
配对成功后：
- 客户端在 `~/.rax/hosts.json` 中记录 `my-host` 的公钥与地址；
- 宿主机在 `~/.rax/authorized_peers.json` 中写入客户端的 X25519 公钥，并立即作废本次一次性 token。

**步骤 3 — 验证连通性与远端可用 Agent：**
```bash
rax status
# 示例输出：
# my-host  ONLINE  219.5ms  path=direct  <HOST_IP>:19765  linux/x86_64  agents=[claude,pi,codex,agy]

rax ping my-host --count 4
```

**步骤 4 — 在本地项目目录中启动远端 Agent：**
```bash
cd /path/to/your-local-project

# 仅配对 1 台主机时可省略 --host
rax run claude
rax run pi
rax run codex
rax run agy

# 多台主机时指定别名
rax run claude --host my-host
```

---

### 模式 2：NAT 节点中继配对（无公网 IP 宿主机）

当宿主机位于家用/公司 NAT 后方、无公网 IP 时，可借助一台公网节点作为**无状态端到端加密中继**：

- **方式 2a（已有公网 `rax host` 兼职中继，推荐省机器）：**
  ```bash
  # 公网宿主机同时开启内嵌中继（放行 UDP 19765 + TCP 19766）
  rax host --listen 0.0.0.0:19765 --public-addr <PUBLIC_IP>:19765 --with-relay --relay-listen 0.0.0.0:19766
  ```
- **方式 2b（独立轻量中继节点，不运行 Agent）：**
  ```bash
  rax relay --listen 0.0.0.0:19766
  ```

随后在 **NAT 后方的宿主机** 上通过 `--relay` 注册并签发配对串：
```bash
rax host --relay ws://<PUBLIC_IP>:19766/relay --name office-gpu --pair
```
客户端执行 `rax pair "rax://pair/..." --name office-gpu` 即可连通。若双方 NAT 允许打洞，`agent-net-core` 会自动通过 `probe` 升级为 `path=direct` 直连；无法打洞时自动保持 `path=relay` 全程 E2EE 通信。

---

### 模式 3：多设备在线 Mesh 组网（1 台协调器 + 多客户端/多宿主机）

当你需要管理多台电脑（例如多台开发机 + 多台云主机）并统一吊销成员时，推荐使用 **Online Mesh**（基于 Ed25519 签名的成员证书与 Host 目录）：

**步骤 1 — 在主宿主机（协调器）初始化 Mesh 并启动 `rax host`：**
```bash
rax mesh init --name my-team --public-addr <COORDINATOR_IP>:19765
# 确保宿主守护进程已启动：
rax host --listen 0.0.0.0:19765 --public-addr <COORDINATOR_IP>:19765 --name coord-host
```

**步骤 2 — 在协调器签发一次性加入邀请：**
```bash
# 邀请客户端设备（仅能作为 client 连接各宿主机）
rax mesh invite --role client --name macbook --ttl 600

# 或邀请新的宿主机加入 Mesh（可为所有 Mesh 客户端提供服务）
rax mesh invite --role host --name gpu-box --ttl 600
```
输出一次性 `rax://join/...` 链接。

**步骤 3 — 新设备加入 Mesh：**
```bash
# 客户端加入：自动完成证书签发并同步 Mesh 内所有可用宿主机到 hosts.json
rax join "rax://join/..." --name macbook

# 若加入的是宿主机，建议带上它的公网地址或中继地址供其他成员直连：
rax join "rax://join/..." --name gpu-box --public-addr <GPU_IP>:19765
```

**日常 Mesh 管理命令：**
```bash
rax mesh list                     # 查看已加入的所有 Mesh（支持同时加入多个 Mesh）
rax mesh sync                     # 从协调器拉取最新签名 Host 目录与吊销列表
rax mesh revoke macbook           # 在协调器吊销成员，其他节点同步后立即生效并踢出在线连接
rax mesh leave my-team            # 优雅退出指定 Mesh（通知协调器并清理本地该 Mesh 记录）
```

> **提示**：已有「模式 1 一对一直连配对」与「模式 3 Mesh」可和平共存，互不冲突；初始化 Mesh 不会自动把旧的直连对端转为 Mesh 证书成员，如需纳入统一管理，新旧客户端执行一次 `rax join` 即可。

---

## 3. 解绑、吊销与完全重置

| 操作目标 | 命令 | 效果 |
| :--- | :--- | :--- |
| 客户端解绑某台直连主机 | `rax unpair <alias>` | 通知宿主机移除授权并删本地记录；加 `--local` 仅清本地 |
| 宿主机吊销某台直连客户端 | `rax host revoke <name\|deviceId>` | 移除授权并踢出当前在线连接 |
| 宿主机查看授权列表 | `rax host peers` | 列出所有直连授权客户端 |
| 退出某个 Mesh | `rax mesh leave <mesh>` | 通知协调器吊销本机证书并清理本地该 Mesh 托管主机；加 `--local` 仅清本地 |
| 一键清空本机全部状态 | `rax reset --yes` | 自动尝试通知各 Mesh 退网、通知各直连主机解绑、停止本机残留 `rax host` 进程，并清空 `~/.rax/`；加 `--local` 跳过远端通知，加 `--keep-id` 保留设备密钥身份 |

---

## 4. 配置目录与文件说明（`~/.rax/`）

默认存储目录为 `~/.rax`（Windows 为 `%USERPROFILE%\.rax`），可通过环境变量 `RAX_HOME` 覆盖。

| 文件 | 适用角色 | 用途说明 |
| :--- | :--- | :--- |
| `identity.json` | 客户端 & 宿主机 | 本机持久设备身份（X25519 传输密钥对 + Ed25519 签名密钥对，PKCS#8 DER base64、`deviceId`、`name`），Unix 下权限 `0600` |
| `hosts.json` | 客户端 | 已配对及 Mesh 同步的远端宿主机列表（别名、`deviceId`、公钥、IP/端口、`relayUrl`、所属 `meshId`） |
| `authorized_peers.json` | 宿主机 | 直接配对模式下允许接入的客户端公钥白名单 |
| `pairing_tokens.json` | 宿主机 | 尚未消费的一次性配对令牌哈希与过期时间（消费后立即删除） |
| `host_state.json` | 宿主机 | 当前运行中 `rax host` 的监听地址、公网地址、中继地址与 PID（供 `rax host pair` / `rax reset` 读取） |
| `mesh.json` | 客户端 & 宿主机 | 多 Mesh 成员配置、受信任根公钥、已安装 `DeviceCertificate`、签名 Host 目录与吊销设备 ID |
| `ca_root.json` | 协调器宿主机 | Mesh / Mini-CA 根私钥（仅协调器持有，用于签发设备证书与签名目录），Unix 下权限 `0600` |

---

## 5. 常用环境变量与命令行参数

### 全局环境变量

| 变量 | 说明 |
| :--- | :--- |
| `RAX_HOME` | 覆盖默认配置目录 `~/.rax`（适合单机多身份测试或容器挂载） |
| `TERM` / `COLORTERM` | 客户端在交互式 PTY 模式下自动透传给远端；若远端无头环境缺失，宿主机自动兜底注入 `TERM=xterm-256color`、`COLORTERM=truecolor`、`FORCE_COLOR=3` 并清除 `NO_COLOR` |

### `rax run` 常用参数

```bash
rax run <claude|pi|codex|agy> \
  [--host <alias>] \
  [--workspace <path>] \
  [--allow-outside] \
  [--no-tty] \
  [--codex-mode auto|mcp|exec-server] \
  [-- <透传给远端 Agent 的原生参数...>]
```

- `--workspace <path>`：指定暴露给远端 Agent 的本地工作目录（默认为当前工作目录）。
- `--allow-outside`：允许读写工作区外路径（**敏感凭据目录 `.ssh`/`.aws`/`.gnupg`/`.kube`/`.rax`、私钥文件、明文密钥命令与 `git credential` 仍强制拦截**）。
- `--no-tty`：关闭交互式 PTY，改用标准输入/输出管道，适合脚本化单次调用（例如 `claude -p`、`pi -p`、`codex exec`、`agy -p`）。
- `--codex-mode`：控制 Codex 执行模式；`auto`（默认）在本机检测到 `codex` 时使用 `exec-server`，否则自动回退到零安装的 `mcp` 模式。

---

## 6. 宿主机隔离部署建议

强烈建议将 `rax host` 与日常开发机/生产跳板机隔离，避免远端 Agent CLI 接触宿主本机的无关凭据：
- **Docker Compose**：见 [deploy/Dockerfile](../deploy/Dockerfile) 与 [deploy/docker-compose.yml](../deploy/docker-compose.yml)（非 root 用户 `rax`、`cap_drop: ALL`、`no-new-privileges`）。
- **Systemd**：见 [deploy/rax-host.service](../deploy/rax-host.service)（`ProtectSystem=strict`、`ProtectHome=tmpfs`、`PrivateTmp=yes`）。
