import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { probeHostsStatus } from '../src/cli/index.ts';
import { decodeB64Url, RaxStore } from '../src/config/store.ts';
import { CodexExecServerRelay } from '../src/exec/codexRelay.ts';
import { LocalExecutor } from '../src/exec/executor.ts';
import { handleExecMcpRequest } from '../src/exec/mcpServer.ts';
import { RaxHostDaemon } from '../src/host/daemon.ts';
import { prepareCodexLaunch, resolveEffectiveCodexMode } from '../src/host/launchers/codex.ts';
import { decodePairingUri } from '../src/host/pairing.ts';
import { createRunTunnel } from '../src/host/tunnel.ts';
import { connectToHost } from '../src/transport/agentNet.ts';

const tempDirs: string[] = [];

function mkTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-p2-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

describe('Phase 2: SSE Keepalive, Reverse WS & Codex Dual-Mode', () => {
  test('streams SSE keepalive comments during long MCP tools/call and completes with JSON-RPC message', async () => {
    const ws = mkTempDir('sse');
    const exec = new LocalExecutor({ workspaceRoot: ws });

    const tunnel = await createRunTunnel({
      keepaliveMs: 60,
      http: async (req, signal) => {
        if (req.path === '/mcp/rax_exec') {
          return handleExecMcpRequest(exec, req.method, req.body, signal);
        }
        return { status: 404, headers: [] };
      },
    });

    try {
      const res = await fetch(`${tunnel.url}/mcp/rax_exec`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          authorization: `Bearer ${tunnel.token}`,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 42,
          method: 'tools/call',
          params: { name: 'Bash', arguments: { command: 'sleep 0.25 && echo SSE_KEEPALIVE_OK' } },
        }),
      });

      expect(res.status).toBe(200);
      expect(res.headers.get('content-type')).toContain('text/event-stream');
      const body = await res.text();
      const waitingCount = (body.match(/: waiting/g) ?? []).length;
      expect(waitingCount).toBeGreaterThanOrEqual(2);
      expect(body).toContain('event: message');
      expect(body).toContain('SSE_KEEPALIVE_OK');
    } finally {
      await tunnel.close();
    }
  });

  test('bridges /ws/exec-server WebSocket frames through CodexExecServerRelay', async () => {
    const wsDir = mkTempDir('ws-codex');
    // Mock stdio:// exec-server script echoing JSON-RPC with local cwd proof
    const mockScript = path.join(wsDir, 'mock-exec-server.js');
    fs.writeFileSync(
      mockScript,
      `
      process.stdin.setEncoding('utf8');
      let buf = '';
      process.stdin.on('data', (chunk) => {
        buf += chunk;
        while (true) {
          const i = buf.indexOf('\\n');
          if (i < 0) break;
          const line = buf.slice(0, i).trim();
          buf = buf.slice(i + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          process.stdout.write(JSON.stringify({ id: msg.id, result: { echo: msg.method, cwd: process.cwd() } }) + '\\n');
        }
      });
      `,
      'utf8',
    );

    let relay: CodexExecServerRelay | null = null;
    const tunnel = await createRunTunnel({
      http: async () => ({ status: 404, headers: [] }),
      wsOpen: (connId, wsPath) => relay?.open(connId, wsPath),
      wsMessage: (connId, data) => relay?.sendToProcess(connId, data),
      wsClose: (connId) => relay?.closeConn(connId),
    });

    relay = new CodexExecServerRelay({
      cwd: wsDir,
      codexPath: process.execPath,
      spawnArgs: [mockScript],
      callbacks: {
        sendMessage: (connId, data) => tunnel.sendWs(connId, data),
        sendClose: (connId) => tunnel.closeWs(connId),
      },
    });

    try {
      // Unauthorized WS upgrade must fail
      const unauthRes = await fetch(`${tunnel.url}/ws/exec-server`, {
        headers: { upgrade: 'websocket' },
      });
      expect(unauthRes.status).toBe(401);

      // Authorized WS via /t/<token>/ws/exec-server bridges NDJSON round-trip
      const wsUrl = `${tunnel.wsUrl}/t/${encodeURIComponent(tunnel.token)}/ws/exec-server`;
      const reply = await new Promise<string>((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        const timer = setTimeout(() => {
          ws.close();
          reject(new Error('ws echo timed out'));
        }, 5_000);
        ws.onopen = () => {
          ws.send(JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'exec/ping' }));
        };
        ws.onmessage = (ev) => {
          clearTimeout(timer);
          resolve(String(ev.data));
          ws.close();
        };
        ws.onerror = () => {
          clearTimeout(timer);
          reject(new Error('ws error'));
        };
      });

      const parsed = JSON.parse(reply) as { id: number; result: { echo: string; cwd: string } };
      expect(parsed.id).toBe(7);
      expect(parsed.result.echo).toBe('exec/ping');
      expect(fs.realpathSync(parsed.result.cwd)).toBe(fs.realpathSync(wsDir));
    } finally {
      relay.closeAll();
      await tunnel.close();
    }
  });

  test('prepares Codex launcher in both MCP and exec-server modes', async () => {
    expect(resolveEffectiveCodexMode('auto', false)).toBe('mcp');
    expect(resolveEffectiveCodexMode('auto', true)).toBe('exec-server');
    expect(resolveEffectiveCodexMode('mcp', true)).toBe('mcp');
    expect(resolveEffectiveCodexMode('exec-server', false)).toBe('exec-server');

    const tunnel = await createRunTunnel(async () => ({ status: 200, headers: [] }));
    try {
      const mcpSpec = prepareCodexLaunch({
        sessionId: 'sess-mcp-01',
        tunnel,
        workspace: { root: '/proj', platform: 'win32', arch: 'x64', shell: 'bash' },
        userArgs: ['exec', 'hello'],
        codexMode: 'mcp',
      });
      expect(mcpSpec.env.RAX_CODEX_MODE).toBe('mcp');
      expect(mcpSpec.env.RAX_EXEC_SERVER_URL).toBeUndefined();
      expect(mcpSpec.command.join(' ')).toContain('/mcp/rax_exec');
      mcpSpec.cleanup();

      const esSpec = prepareCodexLaunch({
        sessionId: 'sess-es-02',
        tunnel,
        workspace: { root: '/proj', platform: 'win32', arch: 'x64', shell: 'bash' },
        userArgs: [],
        codexMode: 'auto',
        localHasCodex: true,
      });
      expect(esSpec.env.RAX_CODEX_MODE).toBe('exec-server');
      expect(esSpec.env.RAX_EXEC_SERVER_URL).toContain('/ws/exec-server');
      esSpec.cleanup();
    } finally {
      await tunnel.close();
    }
  });

  test('probeHostsStatus reports online host RTT/agents and offline host gracefully', async () => {
    const hostStore = new RaxStore(mkTempDir('st-host'));
    const clientStore = new RaxStore(mkTempDir('st-client'));

    const daemon = new RaxHostDaemon({
      store: hostStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'live-box',
      revokeCheckIntervalMs: 0,
    });
    const bound = await daemon.start();

    try {
      const { uri } = daemon.createPairingUri(120, `127.0.0.1:${bound.port}`);
      const bundle = decodePairingUri(uri);
      const clientId = clientStore.loadOrCreateIdentity('probe-client');
      const pairSess = await connectToHost({
        identity: clientId,
        hostPublicKey: decodeB64Url(bundle.pk),
        hostAddress: bound.address,
        hostPort: bound.port,
        handshakePayload: { k: 'pair', t: bundle.tok, n: clientId.name },
        timeoutMs: 4_000,
      });
      await pairSess.close();

      clientStore.upsertHost({
        alias: 'live-box',
        publicKey: bundle.pk,
        deviceId: daemon.identity.deviceId,
        address: bound.address,
        port: bound.port,
        pairedAt: new Date().toISOString(),
      });
      clientStore.upsertHost({
        alias: 'dead-box',
        publicKey: bundle.pk,
        deviceId: 'deadbeef00000000',
        address: '127.0.0.1',
        port: 1,
        pairedAt: new Date().toISOString(),
      });

      const statuses = await probeHostsStatus(clientStore, 700);
      expect(statuses).toHaveLength(2);
      const live = statuses.find((s) => s.alias === 'live-box')!;
      const dead = statuses.find((s) => s.alias === 'dead-box')!;
      expect(live.online).toBe(true);
      expect(live.rttMs).toBeGreaterThanOrEqual(0);
      expect(Array.isArray(live.availableAgents)).toBe(true);
      expect(dead.online).toBe(false);
    } finally {
      await daemon.stop();
    }
  });
});
