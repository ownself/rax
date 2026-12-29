import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { runRemoteAgent } from '../src/cli/run.ts';
import { decodeB64Url, RaxStore } from '../src/config/store.ts';
import { LocalExecutor } from '../src/exec/executor.ts';
import { handlePiExecRequest } from '../src/exec/piRouter.ts';
import { RaxHostDaemon } from '../src/host/daemon.ts';
import { decodePairingUri } from '../src/host/pairing.ts';
import { createRunTunnel } from '../src/host/tunnel.ts';
import { connectToHost } from '../src/transport/agentNet.ts';

const tempDirs: string[] = [];

function mkTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-pi-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Phase 1b: Pi /exec/* Router & RunTunnel', () => {
  test('serves read/write/edit/ls/find/grep/bash, enforces gate, and aborts on disconnect', async () => {
    const ws = mkTempDir('ws');
    const fakeHome = mkTempDir('home');
    fs.mkdirSync(path.join(fakeHome, '.ssh'), { recursive: true });
    fs.writeFileSync(path.join(fakeHome, '.ssh', 'id_rsa'), 'SECRET', 'utf8');

    const exec = new LocalExecutor({ workspaceRoot: ws, homeDir: fakeHome });
    const tunnel = await createRunTunnel(async (req, signal) => {
      if (req.path.startsWith('/exec/')) {
        return handlePiExecRequest(exec, req.method, req.path, req.body, signal);
      }
      return { status: 404, headers: [], body: Buffer.from('not found') };
    });

    const call = async (op: string, body: Record<string, unknown>, signal?: AbortSignal) => {
      const res = await fetch(`${tunnel.url}/exec/${op}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${tunnel.token}` },
        body: JSON.stringify(body),
        signal,
      });
      return (await res.json()) as { ok: boolean; isError?: boolean; content?: Array<{ text?: string }>; error?: { message: string } };
    };

    try {
      const w = await call('write', { path: 'hello.ts', content: 'export const x = "alpha";\n' });
      expect(w.ok).toBe(true);

      const r = await call('read', { path: 'hello.ts' });
      expect(r.ok).toBe(true);
      expect(r.content?.[0]?.text).toContain('alpha');

      const e = await call('edit', { path: 'hello.ts', oldText: '"alpha"', newText: '"beta"' });
      expect(e.ok).toBe(true);

      const grep = await call('grep', { pattern: 'beta' });
      expect(grep.ok).toBe(true);
      expect(grep.content?.[0]?.text).toContain('beta');

      const ls = await call('ls', {});
      expect(ls.ok).toBe(true);
      expect(ls.content?.[0]?.text).toContain('hello.ts');

      const find = await call('find', { pattern: '*.ts' });
      expect(find.ok).toBe(true);
      expect(find.content?.[0]?.text).toContain('hello.ts');

      const bash = await call('bash', { command: 'echo PI_EXEC_OK' });
      expect(bash.ok).toBe(true);
      expect(bash.content?.[0]?.text).toContain('PI_EXEC_OK');

      // Gate blocks sensitive path
      const denied = await call('read', { path: path.join(fakeHome, '.ssh', 'id_rsa') });
      expect(denied.ok).toBe(false);
      expect(denied.error?.message).toContain('sensitive credential');

      // Abort cancels running bash command promptly
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 250);
      const started = performance.now();
      await expect(call('bash', { command: 'sleep 30' }, ac.signal)).rejects.toThrow();
      expect(performance.now() - started).toBeLessThan(4_000);
    } finally {
      await tunnel.close();
    }
  });
});

describe('Phase 1b: Live Pi E2E over Agent-Net E2EE Tunnel', () => {
  test(
    'remote Pi reads and writes files in local workspace via pi-rax-bridge over Noise_IK UDP',
    async () => {
      if (!Bun.which('pi')) {
        console.warn('Skipping live Pi E2E test: `pi` binary not on PATH');
        return;
      }

      const hostStore = new RaxStore(mkTempDir('host-home'));
      const clientStore = new RaxStore(mkTempDir('client-home'));
      const localWorkspace = mkTempDir('local-project');
      const marker = 'RAX_PI_VERIFIED_91827';
      fs.writeFileSync(path.join(localWorkspace, 'pi_marker.txt'), `${marker}\n`, 'utf8');

      const daemon = new RaxHostDaemon({
        store: hostStore,
        listenAddress: '127.0.0.1',
        listenPort: 0,
        name: 'local-pi-host',
        revokeCheckIntervalMs: 0,
      });

      const bound = await daemon.start();
      try {
        const { uri } = daemon.createPairingUri(120, `127.0.0.1:${bound.port}`);
        const bundle = decodePairingUri(uri);
        const clientId = clientStore.loadOrCreateIdentity('pi-client');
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
          alias: 'local-pi-host',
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
          agent: 'pi',
          agentArgs: [
            '-p',
            '--no-session',
            'Use the read tool to read pi_marker.txt, then use the write tool to create pi_echo.txt containing the exact value you read, and reply with that exact value.',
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
        expect(fs.readFileSync(path.join(localWorkspace, 'pi_echo.txt'), 'utf8')).toContain(marker);

        // Also verify PTY streaming mode (`tty: true`) with Pi
        const ptyChunks: Buffer[] = [];
        const ptyRes = await runRemoteAgent({
          store: clientStore,
          host: pairedHost,
          agent: 'pi',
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
        expect(ptyOut.trim().length).toBeGreaterThan(0);
      } finally {
        await daemon.stop();
      }
    },
    90_000,
  );
});
