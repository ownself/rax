import type { SendStream } from '../../vendor/agent-net-core/wasm/node.mts';
import {
  StreamKind,
  type AgentKind,
  type CodexMode,
  type WorkspaceMeta,
} from '../protocol/messages.ts';
import {
  encodePtyStreamHeader,
  writeReverseHttpReqStream,
  type ReverseHttpResMeta,
} from '../protocol/streams.ts';
import type { RaxConnection } from '../transport/agentNet.ts';
import { prepareAgyLaunch } from './launchers/agy.ts';
import { prepareClaudeLaunch, type AgentLaunchSpec } from './launchers/claude.ts';
import { prepareCodexLaunch } from './launchers/codex.ts';
import { preparePiLaunch } from './launchers/pi.ts';
import { createRunTunnel, type RunTunnel, type TunnelHttpRequest, type TunnelHttpResponse } from './tunnel.ts';

interface PendingHttpCall {
  resolve: (res: TunnelHttpResponse) => void;
  reject: (err: Error) => void;
}

export interface RemoteSessionOpenParams {
  sessionId: string;
  agent: AgentKind;
  agentArgs: string[];
  workspace: WorkspaceMeta;
  tty: boolean;
  cols: number;
  rows: number;
  term?: string;
  colorterm?: string;
  codexMode?: CodexMode;
  localHasCodex?: boolean;
}

export class RemoteAgentSession {
  readonly sessionId: string;
  private readonly conn: RaxConnection;
  private tunnel: RunTunnel | null = null;
  private launchSpec: AgentLaunchSpec | null = null;
  private proc: ReturnType<typeof Bun.spawn> | null = null;
  private ptyOutStream: SendStream | null = null;
  private nextReqId = 1;
  private readonly pendingHttp = new Map<number, PendingHttpCall>();
  private closed = false;

  constructor(conn: RaxConnection, private readonly params: RemoteSessionOpenParams) {
    this.conn = conn;
    this.sessionId = params.sessionId;
  }

  async start(): Promise<{ pid: number }> {
    this.tunnel = await createRunTunnel({
      http: (req, signal) => this.forwardHttpToClient(req, signal),
      wsOpen: (connId, wsPath) => {
        if (!this.closed && !this.conn.closed) {
          try {
            this.conn.sendControl({ type: 'ws_open', sessionId: this.sessionId, connId, path: wsPath });
          } catch {
            /* ignore */
          }
        }
      },
      wsMessage: (connId, data) => {
        if (!this.closed && !this.conn.closed) {
          try {
            this.conn.sendControl({ type: 'ws_message', sessionId: this.sessionId, connId, data });
          } catch {
            /* ignore */
          }
        }
      },
      wsClose: (connId) => {
        if (!this.closed && !this.conn.closed) {
          try {
            this.conn.sendControl({ type: 'ws_close', sessionId: this.sessionId, connId });
          } catch {
            /* ignore */
          }
        }
      },
    });

    if (this.params.agent === 'claude') {
      this.launchSpec = prepareClaudeLaunch({
        sessionId: this.sessionId,
        tunnel: this.tunnel,
        workspace: this.params.workspace,
        userArgs: this.params.agentArgs,
      });
    } else if (this.params.agent === 'pi') {
      this.launchSpec = preparePiLaunch({
        sessionId: this.sessionId,
        tunnel: this.tunnel,
        workspace: this.params.workspace,
        userArgs: this.params.agentArgs,
      });
    } else if (this.params.agent === 'codex') {
      this.launchSpec = prepareCodexLaunch({
        sessionId: this.sessionId,
        tunnel: this.tunnel,
        workspace: this.params.workspace,
        userArgs: this.params.agentArgs,
        codexMode: this.params.codexMode,
        localHasCodex: this.params.localHasCodex,
      });
    } else if (this.params.agent === 'agy') {
      this.launchSpec = prepareAgyLaunch({
        sessionId: this.sessionId,
        tunnel: this.tunnel,
        workspace: this.params.workspace,
        userArgs: this.params.agentArgs,
      });
    } else {
      await this.close();
      throw new Error(`unsupported agent: ${String(this.params.agent)}`);
    }

    const ptyOut = this.conn.openStream(0);
    ptyOut.write(encodePtyStreamHeader(StreamKind.PtyOut, this.sessionId));
    this.ptyOutStream = ptyOut;

    const writeOut = (chunk: Uint8Array) => {
      if (this.closed || this.conn.closed || chunk.byteLength === 0) return;
      try {
        ptyOut.write(new Uint8Array(chunk));
      } catch {
        /* connection may be closing */
      }
    };

    if (this.params.tty) {
      const cols = Math.max(20, Math.min(this.params.cols || 120, 400));
      const rows = Math.max(5, Math.min(this.params.rows || 36, 200));
      const ptyEnv: Record<string, string | undefined> = {
        ...this.launchSpec.env,
        TERM: this.params.term && this.params.term !== 'dumb' ? this.params.term : 'xterm-256color',
        COLORTERM: this.params.colorterm || 'truecolor',
        FORCE_COLOR: '3',
      };
      delete ptyEnv.NO_COLOR;
      this.proc = Bun.spawn(this.launchSpec.command, {
        cwd: this.launchSpec.cwd,
        env: ptyEnv,
        terminal: {
          cols,
          rows,
          data(_term, data) {
            writeOut(data);
          },
        },
      });
    } else {
      this.proc = Bun.spawn(this.launchSpec.command, {
        cwd: this.launchSpec.cwd,
        env: this.launchSpec.env,
        stdin: 'pipe',
        stdout: 'pipe',
        stderr: 'pipe',
      });
      void this.pumpReadable(this.proc.stdout, writeOut);
      void this.pumpReadable(this.proc.stderr, writeOut);
    }

    const pid = this.proc.pid;

    void this.proc.exited.then(async (exitCode) => {
      await this.handleExit(exitCode);
    });

    return { pid };
  }

  writeStdin(chunk: Uint8Array): void {
    if (this.closed || !this.proc) return;
    if (this.params.tty) {
      this.proc.terminal?.write(chunk);
    } else {
      const stdin = this.proc.stdin;
      if (stdin && typeof stdin !== 'number') {
        stdin.write(chunk);
      }
    }
  }

  endStdin(): void {
    if (this.closed || !this.proc) return;
    if (!this.params.tty) {
      const stdin = this.proc.stdin;
      if (stdin && typeof stdin !== 'number') {
        stdin.end();
      }
    }
  }

  resize(cols: number, rows: number): void {
    if (this.closed || !this.proc || !this.params.tty) return;
    const c = Math.max(20, Math.min(cols, 400));
    const r = Math.max(5, Math.min(rows, 200));
    try {
      this.proc.terminal?.resize(c, r);
    } catch {
      /* ignore resize race during exit */
    }
  }

  handleReverseHttpResponse(meta: ReverseHttpResMeta, body: Buffer): void {
    const pending = this.pendingHttp.get(meta.reqId);
    if (!pending) return;
    this.pendingHttp.delete(meta.reqId);
    pending.resolve({
      status: meta.status,
      headers: meta.headers,
      body: body.byteLength > 0 ? body : undefined,
    });
  }

  handleClientWsMessage(connId: string, data: string): void {
    if (!this.closed) {
      this.tunnel?.sendWs(connId, data);
    }
  }

  handleClientWsClose(connId: string): void {
    if (!this.closed) {
      this.tunnel?.closeWs(connId);
    }
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const [, pending] of this.pendingHttp) {
      pending.reject(new Error('session closed'));
    }
    this.pendingHttp.clear();

    if (this.proc) {
      try {
        this.proc.kill();
      } catch {
        /* ignore */
      }
      this.proc = null;
    }

    if (this.ptyOutStream && !this.conn.closed) {
      try {
        this.ptyOutStream.finish();
      } catch {
        /* ignore */
      }
    }
    this.ptyOutStream = null;

    if (this.tunnel) {
      const t = this.tunnel;
      this.tunnel = null;
      await t.close();
    }

    this.launchSpec?.cleanup();
    this.launchSpec = null;
  }

  private async handleExit(exitCode: number | null): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const [, pending] of this.pendingHttp) {
      pending.reject(new Error('agent process exited'));
    }
    this.pendingHttp.clear();

    if (this.ptyOutStream && !this.conn.closed) {
      try {
        this.ptyOutStream.finish();
      } catch {
        /* ignore */
      }
    }
    this.ptyOutStream = null;

    if (!this.conn.closed) {
      try {
        this.conn.sendControl({
          type: 'session_exit',
          sessionId: this.sessionId,
          exitCode,
        });
      } catch {
        /* ignore */
      }
    }

    if (this.tunnel) {
      const t = this.tunnel;
      this.tunnel = null;
      await t.close();
    }

    this.launchSpec?.cleanup();
    this.launchSpec = null;
    this.proc = null;
  }

  private async pumpReadable(
    readable: ReadableStream<Uint8Array> | number | undefined,
    onChunk: (chunk: Uint8Array) => void,
  ): Promise<void> {
    if (!readable || typeof readable === 'number') return;
    const reader = readable.getReader();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) onChunk(value);
      }
    } catch {
      /* stream closed */
    } finally {
      reader.releaseLock();
    }
  }

  private forwardHttpToClient(request: TunnelHttpRequest, signal: AbortSignal): Promise<TunnelHttpResponse> {
    if (this.closed || this.conn.closed) {
      return Promise.reject(new Error('session closed'));
    }
    if (signal.aborted) {
      return Promise.reject(new Error('request aborted'));
    }

    const reqId = this.nextReqId++;
    return new Promise<TunnelHttpResponse>((resolve, reject) => {
      const onAbort = () => {
        if (!this.pendingHttp.delete(reqId)) return;
        if (!this.conn.closed) {
          try {
            this.conn.sendControl({
              type: 'http_cancel',
              sessionId: this.sessionId,
              reqId,
            });
          } catch {
            /* ignore */
          }
        }
        reject(new Error('request aborted'));
      };

      signal.addEventListener('abort', onAbort, { once: true });
      this.pendingHttp.set(reqId, {
        resolve: (res) => {
          signal.removeEventListener('abort', onAbort);
          resolve(res);
        },
        reject: (err) => {
          signal.removeEventListener('abort', onAbort);
          reject(err);
        },
      });

      try {
        const stream = this.conn.openStream('normal');
        writeReverseHttpReqStream(
          stream,
          {
            sessionId: this.sessionId,
            reqId,
            method: request.method,
            path: request.path,
            headers: request.headers,
          },
          request.body,
        );
      } catch (err) {
        signal.removeEventListener('abort', onAbort);
        this.pendingHttp.delete(reqId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }
}
