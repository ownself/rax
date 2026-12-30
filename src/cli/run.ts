import { randomBytes } from 'node:crypto';
import os from 'node:os';

import type { RecvStream, SendStream } from '../../vendor/agent-net-core/wasm/node.mts';
import { decodeB64Url, type PairedHost, type RaxStore } from '../config/store.ts';
import { CodexExecServerRelay } from '../exec/codexRelay.ts';
import { LocalExecutor } from '../exec/executor.ts';
import { handleExecMcpRequest } from '../exec/mcpServer.ts';
import { handlePiExecRequest } from '../exec/piRouter.ts';
import {
  StreamKind,
  type AgentKind,
  type CodexMode,
  type ControlMessage,
} from '../protocol/messages.ts';
import {
  attachIncomingStream,
  encodePtyStreamHeader,
  writeReverseHttpResStream,
  type ReverseHttpReqMeta,
} from '../protocol/streams.ts';
import { connectToHost, defaultAuthHandshakePayload } from '../transport/agentNet.ts';
import { enableRawStdoutMode } from './terminal.ts';

export interface RunAgentOptions {
  store: RaxStore;
  host: PairedHost;
  agent: AgentKind;
  agentArgs: string[];
  workspaceRoot: string;
  allowOutside?: boolean;
  codexMode?: CodexMode;
  codexBinaryPath?: string;
  keepaliveIntervalMs?: number;
  tty?: boolean;
  cols?: number;
  rows?: number;
  attachTerminal?: boolean;
  onStdout?: (chunk: Uint8Array) => void;
  onAudit?: (event: { tool: string; allowed: boolean; detail: string }) => void;
  timeoutMs?: number;
}

export interface RunAgentResult {
  exitCode: number | null;
  toolCalls: number;
  deniedCalls: number;
}

export async function runRemoteAgent(options: RunAgentOptions): Promise<RunAgentResult> {
  const identity = options.store.loadOrCreateIdentity();
  let toolCalls = 0;
  let deniedCalls = 0;

  const executor = new LocalExecutor({
    workspaceRoot: options.workspaceRoot,
    allowOutside: options.allowOutside,
    onAudit: (ev) => {
      toolCalls += 1;
      if (!ev.allowed) deniedCalls += 1;
      options.onAudit?.(ev);
    },
  });

  const session = await connectToHost({
    identity,
    hostPublicKey: decodeB64Url(options.host.publicKey),
    hostAddress: options.host.address,
    hostPort: options.host.port,
    relayUrl: options.host.relayUrl,
    handshakePayload: defaultAuthHandshakePayload(options.store, identity, options.host),
    timeoutMs: options.timeoutMs ?? 10_000,
  });

  const sessionId = randomBytes(8).toString('hex');
  const pendingHttp = new Map<number, AbortController>();
  const localCodexPath =
    options.codexBinaryPath ??
    (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('codex') : null) ??
    undefined;
  const codexRelay =
    options.agent === 'codex' && localCodexPath
      ? new CodexExecServerRelay({
          cwd: executor.workspaceRoot,
          codexPath: localCodexPath,
          callbacks: {
            sendMessage: (connId, data) => {
              if (!session.connection.closed) {
                try {
                  session.connection.sendControl({ type: 'ws_message', sessionId, connId, data });
                } catch {
                  /* ignore */
                }
              }
            },
            sendClose: (connId) => {
              if (!session.connection.closed) {
                try {
                  session.connection.sendControl({ type: 'ws_close', sessionId, connId });
                } catch {
                  /* ignore */
                }
              }
            },
          },
        })
      : null;

  const attachTerminal = options.attachTerminal ?? true;
  const tty = options.tty ?? Boolean(attachTerminal && process.stdin.isTTY && process.stdout.isTTY);
  const cols = options.cols ?? (process.stdout.columns || 120);
  const rows = options.rows ?? (process.stdout.rows || 36);
  const writeOut = options.onStdout ?? ((chunk: Uint8Array) => {
    process.stdout.write(chunk);
  });

  let ptyInStream: SendStream | null = null;
  let ptyOutEndedResolve: (() => void) | null = null;
  let ptyOutSeen = false;
  const ptyOutEnded = new Promise<void>((resolve) => {
    ptyOutEndedResolve = resolve;
  });

  const handleReverseHttpReq = async (meta: ReverseHttpReqMeta, body: Buffer): Promise<void> => {
    if (meta.sessionId !== sessionId) return;
    const ac = new AbortController();
    pendingHttp.set(meta.reqId, ac);
    try {
      const pathname = meta.path.split('?')[0] ?? '/';
      let res: { status: number; headers: Array<[string, string]>; body?: Buffer };
      if (pathname === '/mcp/rax_exec') {
        res = await handleExecMcpRequest(executor, meta.method, body.byteLength > 0 ? body : undefined, ac.signal);
      } else if (pathname.startsWith('/exec/')) {
        res = await handlePiExecRequest(executor, meta.method, meta.path, body.byteLength > 0 ? body : undefined, ac.signal);
      } else {
        res = {
          status: 404,
          headers: [['content-type', 'text/plain']],
          body: Buffer.from(`Not found: ${pathname}`, 'utf8'),
        };
      }
      if (!session.connection.closed) {
        const resStream = session.connection.openStream('normal');
        writeReverseHttpResStream(
          resStream,
          {
            sessionId,
            reqId: meta.reqId,
            status: res.status,
            headers: res.headers,
          },
          res.body,
        );
      }
    } catch (err) {
      if (!session.connection.closed) {
        const resStream = session.connection.openStream('normal');
        writeReverseHttpResStream(
          resStream,
          {
            sessionId,
            reqId: meta.reqId,
            status: 500,
            headers: [['content-type', 'text/plain']],
          },
          Buffer.from(err instanceof Error ? err.message : String(err), 'utf8'),
        );
      }
    } finally {
      pendingHttp.delete(meta.reqId);
    }
  };

  session.connection.on('stream', (recvStream: RecvStream) => {
    attachIncomingStream(recvStream, {
      onPtyOut: (sid) => {
        if (sid !== sessionId) return null;
        ptyOutSeen = true;
        return {
          write: (chunk) => writeOut(chunk),
          end: () => ptyOutEndedResolve?.(),
        };
      },
      onReverseHttpReq: (meta, body) => {
        void handleReverseHttpReq(meta, body);
      },
    });
  });

  const exitPromise = new Promise<number | null>((resolve, reject) => {
    const onControl = (msg: ControlMessage) => {
      if (msg.type === 'http_cancel' && msg.sessionId === sessionId) {
        pendingHttp.get(msg.reqId)?.abort();
        pendingHttp.delete(msg.reqId);
      } else if (msg.type === 'ws_open' && msg.sessionId === sessionId) {
        if (codexRelay) {
          codexRelay.open(msg.connId, msg.path);
        } else if (!session.connection.closed) {
          try {
            session.connection.sendControl({ type: 'ws_close', sessionId, connId: msg.connId });
          } catch {
            /* ignore */
          }
        }
      } else if (msg.type === 'ws_message' && msg.sessionId === sessionId) {
        codexRelay?.sendToProcess(msg.connId, msg.data);
      } else if (msg.type === 'ws_close' && msg.sessionId === sessionId) {
        codexRelay?.closeConn(msg.connId);
      } else if (msg.type === 'session_exit' && msg.sessionId === sessionId) {
        cleanup();
        resolve(msg.exitCode);
      } else if (msg.type === 'error' && (!msg.sessionId || msg.sessionId === sessionId)) {
        cleanup();
        reject(new Error(`${msg.code}: ${msg.message}`));
      } else if (msg.type === 'kicked') {
        cleanup();
        reject(new Error(`kicked by host: ${msg.reason}`));
      }
    };
    const onClose = (reason: string) => {
      cleanup();
      reject(new Error(`connection closed before session exited (${reason})`));
    };
    const cleanup = () => {
      session.connection.off('control', onControl);
      session.connection.off('close', onClose);
    };
    session.connection.on('control', onControl);
    session.connection.once('close', onClose);
  });

  let restoreTerminal: (() => void) | null = null;
  let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  const pendingStdinChunks: Uint8Array[] = [];
  let stdinEndedBeforeStream = false;

  try {
    if (attachTerminal) {
      const wasRaw = Boolean(process.stdin.isTTY && (process.stdin as NodeJS.ReadStream).isRaw);
      if (tty && process.stdin.isTTY && typeof (process.stdin as NodeJS.ReadStream).setRawMode === 'function') {
        (process.stdin as NodeJS.ReadStream).setRawMode(true);
      }
      if (tty && process.stdout.isTTY) {
        process.stdout.write('');
      }
      const restoreStdoutMode = tty ? enableRawStdoutMode() : () => {};
      process.stdin.resume();

      const onStdinData = (chunk: Buffer) => {
        if (session.connection.closed) return;
        const bytes = new Uint8Array(chunk);
        if (ptyInStream) {
          try {
            ptyInStream.write(bytes);
          } catch {
            /* ignore */
          }
        } else {
          pendingStdinChunks.push(bytes);
        }
      };
      const onStdinEnd = () => {
        if (!tty) {
          if (ptyInStream) {
            try {
              ptyInStream.finish();
            } catch {
              /* ignore */
            }
          } else {
            stdinEndedBeforeStream = true;
          }
        }
      };
      const onResize = () => {
        if (tty && !session.connection.closed) {
          try {
            session.connection.sendControl({
              type: 'session_resize',
              sessionId,
              cols: process.stdout.columns || 120,
              rows: process.stdout.rows || 36,
            });
          } catch {
            /* ignore */
          }
        }
      };
      const onSignal = () => {
        if (!session.connection.closed) {
          try {
            session.connection.sendControl({ type: 'session_close', sessionId, reason: 'signal' });
          } catch {
            /* ignore */
          }
        }
      };

      process.stdin.on('data', onStdinData);
      process.stdin.once('end', onStdinEnd);
      if (tty) {
        process.stdout.on('resize', onResize);
      } else {
        process.once('SIGINT', onSignal);
        process.once('SIGTERM', onSignal);
      }

      restoreTerminal = () => {
        process.stdin.off('data', onStdinData);
        process.stdin.off('end', onStdinEnd);
        process.stdout.off('resize', onResize);
        process.off('SIGINT', onSignal);
        process.off('SIGTERM', onSignal);
        restoreStdoutMode();
        if (tty && process.stdin.isTTY && typeof (process.stdin as NodeJS.ReadStream).setRawMode === 'function') {
          (process.stdin as NodeJS.ReadStream).setRawMode(wasRaw);
        }
        process.stdin.pause();
      };
    }

    const readyP = session.connection.waitForControl(
      (m): m is Extract<ControlMessage, { type: 'session_ready' }> =>
        m.type === 'session_ready' && m.sessionId === sessionId,
      options.timeoutMs ?? 15_000,
    );

    session.connection.sendControl({
      type: 'session_open',
      sessionId,
      agent: options.agent,
      agentArgs: options.agentArgs,
      workspace: {
        root: executor.workspaceRoot,
        platform: process.platform,
        arch: os.arch(),
        shell: executor.shellInfo.label,
      },
      tty,
      cols,
      rows,
      ...(tty
        ? {
            term: process.env.TERM && process.env.TERM !== 'dumb' ? process.env.TERM : 'xterm-256color',
            colorterm: process.env.COLORTERM || 'truecolor',
          }
        : {}),
      ...(options.codexMode ? { codexMode: options.codexMode } : {}),
      ...(options.agent === 'codex' ? { localHasCodex: Boolean(localCodexPath) } : {}),
    });

    await readyP;

    const keepaliveMs = options.keepaliveIntervalMs ?? 20_000;
    if (keepaliveMs > 0) {
      let seq = 1;
      keepaliveTimer = setInterval(() => {
        if (!session.connection.closed) {
          try {
            session.connection.sendControl({ type: 'ping', seq: seq++, sentAt: Date.now() });
          } catch {
            /* ignore */
          }
        }
      }, keepaliveMs);
      keepaliveTimer.unref?.();
    }

    ptyInStream = session.connection.openStream(0);
    ptyInStream.write(encodePtyStreamHeader(StreamKind.PtyIn, sessionId));

    if (attachTerminal) {
      for (const buffered of pendingStdinChunks) {
        try {
          ptyInStream.write(buffered);
        } catch {
          /* ignore */
        }
      }
      pendingStdinChunks.length = 0;
      if (stdinEndedBeforeStream && !tty) {
        try {
          ptyInStream.finish();
        } catch {
          /* ignore */
        }
      }
    } else if (!tty) {
      // Non-interactive programmatic invocation: finish stdin immediately so `-p` commands don't wait for EOF
      ptyInStream.finish();
    }

    const exitCode = await exitPromise;
    // Allow trailing PtyOut stream chunks to flush cleanly before closing endpoint
    if (ptyOutSeen) {
      await Promise.race([ptyOutEnded, new Promise<void>((r) => setTimeout(r, 300))]);
    }
    return { exitCode, toolCalls, deniedCalls };
  } finally {
    if (keepaliveTimer) {
      clearInterval(keepaliveTimer);
      keepaliveTimer = null;
    }
    restoreTerminal?.();
    codexRelay?.closeAll();
    for (const [, ac] of pendingHttp) {
      ac.abort();
    }
    pendingHttp.clear();
    await session.close();
  }
}
