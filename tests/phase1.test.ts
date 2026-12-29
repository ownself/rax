import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { runRemoteAgent } from '../src/cli/run.ts';
import { decodeB64Url, RaxStore } from '../src/config/store.ts';
import { LocalExecutor } from '../src/exec/executor.ts';
import { handleExecMcpRequest } from '../src/exec/mcpServer.ts';
import { RaxHostDaemon } from '../src/host/daemon.ts';
import { decodePairingUri } from '../src/host/pairing.ts';
import { createRunTunnel } from '../src/host/tunnel.ts';
import { connectToHost } from '../src/transport/agentNet.ts';

const tempDirs: string[] = [];

function mkTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-p1-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Phase 1: LocalExecutor & ExecutorGate', () => {
  test('supports Read, Write, Edit, ReadDir, Glob, Grep, Bash inside workspace', async () => {
    const ws = mkTempDir('ws');
    const exec = new LocalExecutor({ workspaceRoot: ws });

    const w = await exec.callTool('Write', { file_path: 'src/app.ts', content: 'const greeting = "hello";\nconsole.log(greeting);\n' });
    expect(w.isError).toBeUndefined();

    const r = await exec.callTool('Read', { file_path: 'src/app.ts' });
    expect(r.isError).toBeUndefined();
    expect(r.content[0]?.text).toContain('1\tconst greeting = "hello";');

    const e = await exec.callTool('Edit', { file_path: 'src/app.ts', old_string: '"hello"', new_string: '"rax-world"' });
    expect(e.isError).toBeUndefined();
    expect(fs.readFileSync(path.join(ws, 'src/app.ts'), 'utf8')).toContain('"rax-world"');

    const ls = await exec.callTool('ReadDir', { path: 'src' });
    expect(ls.content[0]?.text).toContain('app.ts');

    const glob = await exec.callTool('Glob', { pattern: '**/*.ts' });
    expect(glob.isError).toBeUndefined();
    expect(glob.content[0]?.text).toContain('src/app.ts');

    const grep = await exec.callTool('Grep', { pattern: 'rax-world' });
    expect(grep.isError).toBeUndefined();
    expect(grep.content[0]?.text).toContain('rax-world');

    const bash = await exec.callTool('Bash', { command: 'echo RAX_BASH_OK' });
    expect(bash.isError).toBeUndefined();
    expect(bash.content[0]?.text).toContain('RAX_BASH_OK');
  });

  test('blocks workspace escapes, sensitive credential paths, and credential shell commands', async () => {
    const fakeHome = mkTempDir('home');
    const ws = mkTempDir('ws-gate');
    const outsideFile = path.join(fakeHome, 'outside.txt');
    const sshDir = path.join(fakeHome, '.ssh');
    fs.mkdirSync(sshDir, { recursive: true });
    const sshKey = path.join(sshDir, 'id_rsa');
    fs.writeFileSync(outsideFile, 'outside-secret', 'utf8');
    fs.writeFileSync(sshKey, 'PRIVATE_SSH_KEY', 'utf8');

    const execStrict = new LocalExecutor({ workspaceRoot: ws, homeDir: fakeHome });
    const outsideRead = await execStrict.callTool('Read', { file_path: outsideFile });
    expect(outsideRead.isError).toBe(true);
    expect(outsideRead.content[0]?.text).toContain('outside workspace');

    const traversalRead = await execStrict.callTool('Read', { file_path: '../outside.txt' });
    expect(traversalRead.isError).toBe(true);

    // Even with allowOutside=true, sensitive credential paths remain blocked
    const execLoose = new LocalExecutor({ workspaceRoot: ws, allowOutside: true, homeDir: fakeHome });
    const sshRead = await execLoose.callTool('Read', { file_path: sshKey });
    expect(sshRead.isError).toBe(true);
    expect(sshRead.content[0]?.text).toContain('sensitive credential');

    const credCmd1 = await execStrict.callTool('Bash', { command: 'git credential fill' });
    expect(credCmd1.isError).toBe(true);

    const credCmd2 = await execStrict.callTool('Bash', { command: 'cat ~/.ssh/id_rsa' });
    expect(credCmd2.isError).toBe(true);
  });

  test('aborts long-running Bash command via AbortSignal', async () => {
    const ws = mkTempDir('ws-abort');
    const exec = new LocalExecutor({ workspaceRoot: ws });
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 250);

    const started = performance.now();
    const res = await exec.callTool('Bash', { command: 'sleep 30' }, ac.signal);
    const elapsed = performance.now() - started;

    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toContain('aborted');
    expect(elapsed).toBeLessThan(4_000);
  });
});

describe('Phase 1: RunTunnel & Streamable HTTP MCP (/mcp/rax_exec)', () => {
  test('enforces Bearer token, serves MCP JSON-RPC, and propagates notifications/cancelled', async () => {
    const ws = mkTempDir('ws-mcp');
    fs.writeFileSync(path.join(ws, 'note.txt'), 'MCP_TUNNEL_OK', 'utf8');
    const exec = new LocalExecutor({ workspaceRoot: ws });

    const tunnel = await createRunTunnel(async (req, signal) => {
      if (req.path === '/mcp/rax_exec') {
        return handleExecMcpRequest(exec, req.method, req.body, signal);
      }
      return { status: 404, headers: [], body: Buffer.from('not found') };
    });

    try {
      // Missing auth -> 401
      const unauth = await fetch(`${tunnel.url}/mcp/rax_exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
      });
      expect(unauth.status).toBe(401);

      // Initialize + tools/list + Read
      const initRes = await fetch(`${tunnel.url}/mcp/rax_exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tunnel.token}` },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }),
      });
      expect(initRes.status).toBe(200);
      const initJson = (await initRes.json()) as { result: { serverInfo: { name: string } } };
      expect(initJson.result.serverInfo.name).toBe('rax_exec');

      const readRes = await fetch(`${tunnel.url}/mcp/rax_exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tunnel.token}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'Read', arguments: { file_path: 'note.txt' } },
        }),
      });
      const readJson = (await readRes.json()) as { result: { content: Array<{ text: string }> } };
      expect(readJson.result.content[0]?.text).toContain('MCP_TUNNEL_OK');

      // Cancel in-flight Bash via MCP notifications/cancelled
      const slowCallP = fetch(`${tunnel.url}/mcp/rax_exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tunnel.token}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 99,
          method: 'tools/call',
          params: { name: 'Bash', arguments: { command: 'sleep 30' } },
        }),
      });
      await new Promise((r) => setTimeout(r, 250));
      const cancelRes = await fetch(`${tunnel.url}/mcp/rax_exec`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tunnel.token}` },
        body: JSON.stringify({
          jsonrpc: '2.0',
          method: 'notifications/cancelled',
          params: { requestId: 99, reason: 'user cancelled' },
        }),
      });
      expect(cancelRes.status).toBe(202);
      const slowResp = await slowCallP;
      const slowBody = await slowResp.text();
      expect(slowBody).toContain('aborted');
    } finally {
      await tunnel.close();
    }
  });
});

describe('Phase 1: Live Claude Code E2E over Agent-Net E2EE Tunnel', () => {
  test(
    'remote Claude Code reads and writes files in local workspace via mcp__rax_exec over Noise_IK UDP',
    async () => {
      if (!Bun.which('claude')) {
        console.warn('Skipping live Claude Code E2E test: `claude` binary not on PATH');
        return;
      }

      const hostStore = new RaxStore(mkTempDir('host-home'));
      const clientStore = new RaxStore(mkTempDir('client-home'));
      const localWorkspace = mkTempDir('local-project');
      const marker = 'RAX_E2EE_VERIFIED_84729';
      fs.writeFileSync(path.join(localWorkspace, 'secret_code.txt'), `${marker}\n`, 'utf8');

      const daemon = new RaxHostDaemon({
        store: hostStore,
        listenAddress: '127.0.0.1',
        listenPort: 0,
        name: 'local-as-remote',
        revokeCheckIntervalMs: 0,
      });

      const bound = await daemon.start();
      try {
        // Pair client with host
        const { uri } = daemon.createPairingUri(120, `127.0.0.1:${bound.port}`);
        const bundle = decodePairingUri(uri);
        const clientId = clientStore.loadOrCreateIdentity('dev-client');
        const pairSession = await connectToHost({
          identity: clientId,
          hostPublicKey: decodeB64Url(bundle.pk),
          hostAddress: bound.address,
          hostPort: bound.port,
          handshakePayload: { k: 'pair', t: bundle.tok, n: clientId.name },
          timeoutMs: 5_000,
        });
        await pairSession.close();

        const pairedHost = {
          alias: 'local-as-remote',
          publicKey: bundle.pk,
          deviceId: daemon.identity.deviceId,
          address: bound.address,
          port: bound.port,
          pairedAt: new Date().toISOString(),
        };

        const outputChunks: Buffer[] = [];
        const auditLog: Array<{ tool: string; allowed: boolean; detail: string }> = [];

        const result = await runRemoteAgent({
          store: clientStore,
          host: pairedHost,
          agent: 'claude',
          agentArgs: [
            '-p',
            'Use the mcp__rax_exec__Read tool to read secret_code.txt, then use mcp__rax_exec__Write to create echo.txt containing the exact value you read, and reply with that exact value.',
            '--dangerously-skip-permissions',
            '--no-session-persistence',
          ],
          workspaceRoot: localWorkspace,
          tty: false,
          attachTerminal: false,
          onStdout: (chunk) => outputChunks.push(Buffer.from(chunk)),
          onAudit: (ev) => auditLog.push(ev),
        });

        const stdout = Buffer.concat(outputChunks).toString('utf8');
        expect(result.exitCode).toBe(0);
        expect(result.toolCalls).toBeGreaterThanOrEqual(2);
        expect(auditLog.some((e) => e.tool === 'Read' && e.allowed)).toBe(true);
        expect(auditLog.some((e) => e.tool === 'Write' && e.allowed)).toBe(true);
        expect(stdout).toContain(marker);
        expect(fs.readFileSync(path.join(localWorkspace, 'echo.txt'), 'utf8')).toContain(marker);

        // Also verify PTY streaming mode (`tty: true` using Bun.Terminal)
        const ptyChunks: Buffer[] = [];
        const ptyRes = await runRemoteAgent({
          store: clientStore,
          host: pairedHost,
          agent: 'claude',
          agentArgs: ['--version'],
          workspaceRoot: localWorkspace,
          tty: true,
          cols: 100,
          rows: 30,
          attachTerminal: false,
          onStdout: (chunk) => ptyChunks.push(Buffer.from(chunk)),
        });
        const ptyOut = Buffer.concat(ptyChunks).toString('utf8');
        expect(ptyRes.exitCode).toBe(0);
        expect(ptyOut).toContain('Claude Code');
      } finally {
        await daemon.stop();
      }
    },
    90_000,
  );
});
