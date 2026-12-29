import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';

import { killProcessTree } from './executor.ts';

export const EXEC_SERVER_WS_PATH = '/ws/exec-server';
const MAX_LINE_CHARS = 16 * 1024 * 1024;

export interface CodexRelayCallbacks {
  sendMessage(connId: string, data: string): void;
  sendClose(connId: string): void;
}

export interface CodexExecServerRelayOptions {
  cwd: string;
  codexPath?: string;
  spawnArgs?: string[];
  callbacks: CodexRelayCallbacks;
}

interface ActiveRelayConn {
  child: ChildProcessWithoutNullStreams;
  buffer: string;
  closed: boolean;
}

/**
 * Bridges remote Codex `exec-server` WebSocket connections to a local, login-free
 * `codex exec-server --listen stdio://` child process running inside the local workspace.
 */
export class CodexExecServerRelay {
  private readonly connections = new Map<string, ActiveRelayConn>();
  private readonly codexPath: string;
  private readonly spawnArgs: string[];
  private closed = false;

  constructor(private readonly options: CodexExecServerRelayOptions) {
    this.codexPath =
      options.codexPath ??
      (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('codex') : null) ??
      'codex';
    this.spawnArgs = options.spawnArgs ?? ['exec-server', '--listen', 'stdio://'];
  }

  open(connId: string, wsPath: string): void {
    if (this.closed) {
      this.options.callbacks.sendClose(connId);
      return;
    }
    const cleanPath = wsPath.split('?')[0];
    if (cleanPath !== EXEC_SERVER_WS_PATH || this.connections.has(connId)) {
      this.options.callbacks.sendClose(connId);
      return;
    }

    let child: ChildProcessWithoutNullStreams;
    try {
      child = spawn(this.codexPath, this.spawnArgs, {
        cwd: this.options.cwd,
        stdio: ['pipe', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
        windowsHide: true,
      });
    } catch {
      this.options.callbacks.sendClose(connId);
      return;
    }

    const entry: ActiveRelayConn = { child, buffer: '', closed: false };
    this.connections.set(connId, entry);

    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk: string) => {
      if (entry.closed) return;
      entry.buffer += chunk;
      while (true) {
        const nl = entry.buffer.indexOf('\n');
        if (nl < 0) break;
        const line = entry.buffer.slice(0, nl).replace(/\r$/, '');
        entry.buffer = entry.buffer.slice(nl + 1);
        if (line.trim()) {
          this.options.callbacks.sendMessage(connId, line);
        }
      }
      if (entry.buffer.length > MAX_LINE_CHARS) {
        this.drop(connId, true);
      }
    });

    child.stderr.resume();
    child.stdin.on('error', () => {
      this.drop(connId, true);
    });
    child.on('error', () => {
      this.drop(connId, true);
    });
    child.on('exit', () => {
      this.drop(connId, true);
    });
  }

  sendToProcess(connId: string, data: string): void {
    const entry = this.connections.get(connId);
    if (!entry || entry.closed) return;
    const payload = data.endsWith('\n') ? data : `${data}\n`;
    try {
      entry.child.stdin.write(payload, 'utf8');
    } catch {
      this.drop(connId, true);
    }
  }

  closeConn(connId: string): void {
    this.drop(connId, false);
  }

  closeAll(): void {
    this.closed = true;
    for (const connId of [...this.connections.keys()]) {
      this.drop(connId, false);
    }
  }

  private drop(connId: string, notifyRemote: boolean): void {
    const entry = this.connections.get(connId);
    if (!entry || entry.closed) return;
    entry.closed = true;
    this.connections.delete(connId);
    try {
      entry.child.stdin.end();
    } catch {
      /* ignore */
    }
    try {
      entry.child.kill();
    } catch {
      /* ignore */
    }
    killProcessTree(entry.child);
    if (notifyRemote) {
      this.options.callbacks.sendClose(connId);
    }
  }
}
