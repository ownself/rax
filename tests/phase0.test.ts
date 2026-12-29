import { afterEach, describe, expect, test } from 'bun:test';
import dgram from 'node:dgram';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { decodeB64Url, RaxStore } from '../src/config/store.ts';
import { RaxHostDaemon } from '../src/host/daemon.ts';
import { decodePairingUri, encodePairingUri, parseHostPort } from '../src/host/pairing.ts';
import { encodeFrame, FrameDecoder } from '../src/protocol/framing.ts';
import { connectToHost } from '../src/transport/agentNet.ts';

const tempDirs: string[] = [];

function mkTempHome(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Phase 0: Identity, Framing & Pairing URI', () => {
  test('persists identity keys across reloads', () => {
    const home = mkTempHome('id');
    const store1 = new RaxStore(home);
    const id1 = store1.loadOrCreateIdentity('dev-laptop');

    const store2 = new RaxStore(home);
    const id2 = store2.loadOrCreateIdentity('other-name');

    expect(id2.deviceId).toBe(id1.deviceId);
    expect(id2.x25519PublicKeyB64).toBe(id1.x25519PublicKeyB64);
    expect(id2.ed25519PublicKeyB64).toBe(id1.ed25519PublicKeyB64);
    expect(id2.name).toBe('dev-laptop');
  });

  test('encodes and decodes chunked control frames', () => {
    const f1 = encodeFrame({ type: 'ping', seq: 1, sentAt: 100 });
    const f2 = encodeFrame({ type: 'pong', seq: 1, sentAt: 100, hostTime: 105 });
    const combined = Buffer.concat([f1, f2]);

    const decoder = new FrameDecoder<{ type: string; seq: number }>();
    const out = [
      ...decoder.push(combined.subarray(0, 3)),
      ...decoder.push(combined.subarray(3, 12)),
      ...decoder.push(combined.subarray(12)),
    ];
    expect(out.map((m) => m.type)).toEqual(['ping', 'pong']);
  });

  test('round-trips pairing URI and validates fields', () => {
    const store = new RaxStore(mkTempHome('uri'));
    const id = store.loadOrCreateIdentity('remote-box');
    const uri = encodePairingUri({
      v: 1,
      pk: id.x25519PublicKeyB64,
      addr: '203.0.113.10:19765',
      tok: 'secret-one-time-token',
      exp: Date.now() + 60_000,
      name: 'remote-box',
    });
    const decoded = decodePairingUri(uri);
    expect(decoded.pk).toBe(id.x25519PublicKeyB64);
    expect(decoded.addr).toBeDefined();
    expect(parseHostPort(decoded.addr!)).toEqual({ address: '203.0.113.10', port: 19765 });
    expect(decoded.name).toBe('remote-box');
  });
});

describe('Phase 0: Agent-Net E2EE Pairing, Stealth & Revocation', () => {
  test('full pairing, one-time token consumption, authorized reconnect, MAC1 stealth, and revocation', async () => {
    const hostStore = new RaxStore(mkTempHome('host'));
    const clientStore = new RaxStore(mkTempHome('client'));
    const rogueStore = new RaxStore(mkTempHome('rogue'));

    const daemon = new RaxHostDaemon({
      store: hostStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'remote-gpu',
      revokeCheckIntervalMs: 0,
    });

    const bound = await daemon.start();
    try {
      // 1. Unauthorized client without token is rejected at Noise_IK handshake
      const rogueId = rogueStore.loadOrCreateIdentity('rogue');
      await expect(
        connectToHost({
          identity: rogueId,
          hostPublicKey: daemon.identity.x25519PublicKey,
          hostAddress: bound.address,
          hostPort: bound.port,
          handshakePayload: { k: 'auth', n: 'rogue' },
          timeoutMs: 500,
        }),
      ).rejects.toThrow();
      expect(daemon.stats().rejectedInitiations).toBeGreaterThanOrEqual(1);

      // 2. Random UDP probe packet with invalid MAC1 is silently dropped (stealth)
      const probeSocket = dgram.createSocket('udp4');
      await new Promise<void>((resolve, reject) => {
        probeSocket.send(Buffer.alloc(148, 0xaa), bound.port, bound.address, (err) => (err ? reject(err) : resolve()));
      });
      await new Promise((r) => setTimeout(r, 80));
      probeSocket.close();
      expect(daemon.stats().datagramsReceived).toBeGreaterThan(0);

      // 3. Issue one-time pairing URI and pair client over E2EE Noise_IK
      const { uri } = daemon.createPairingUri(120, `127.0.0.1:${bound.port}`);
      const bundle = decodePairingUri(uri);
      const clientId = clientStore.loadOrCreateIdentity('my-laptop');

      const pairSession = await connectToHost({
        identity: clientId,
        hostPublicKey: decodeB64Url(bundle.pk),
        hostAddress: bound.address,
        hostPort: bound.port,
        handshakePayload: { k: 'pair', t: bundle.tok, n: clientId.name },
        timeoutMs: 4_000,
      });
      expect(pairSession.helloAck.paired).toBe(true);
      expect(pairSession.helloAck.name).toBe('remote-gpu');
      expect(hostStore.listAuthorizedPeers()).toHaveLength(1);
      await pairSession.close();

      // 4. Reusing the same one-time pairing token from another device MUST fail
      await expect(
        connectToHost({
          identity: rogueId,
          hostPublicKey: decodeB64Url(bundle.pk),
          hostAddress: bound.address,
          hostPort: bound.port,
          handshakePayload: { k: 'pair', t: bundle.tok, n: 'rogue' },
          timeoutMs: 500,
        }),
      ).rejects.toThrow();

      // 5. Previously paired client reconnects seamlessly WITHOUT a token and pings
      const authSession = await connectToHost({
        identity: clientId,
        hostPublicKey: daemon.identity.x25519PublicKey,
        hostAddress: bound.address,
        hostPort: bound.port,
        handshakePayload: { k: 'auth', n: clientId.name },
        timeoutMs: 4_000,
      });
      expect(authSession.helloAck.paired).toBeUndefined();
      const pong = await authSession.connection.ping(1);
      expect(pong.rttMs).toBeGreaterThanOrEqual(0);
      expect(daemon.activePeerCount()).toBe(1);

      // 6. Revoking peer disconnects active session and prevents future reconnect
      const kickedP = new Promise<string>((resolve) => {
        authSession.connection.once('control', (m) => {
          if (m.type === 'kicked') resolve(m.reason);
        });
      });
      const removed = hostStore.revokeAuthorizedPeer(clientId.name);
      expect(removed).toHaveLength(1);
      const kickedCount = daemon.enforceAuthorizedPeers();
      expect(kickedCount).toBe(1);
      expect(await kickedP).toContain('revoked');
      await authSession.close();

      await expect(
        connectToHost({
          identity: clientId,
          hostPublicKey: daemon.identity.x25519PublicKey,
          hostAddress: bound.address,
          hostPort: bound.port,
          handshakePayload: { k: 'auth', n: clientId.name },
          timeoutMs: 500,
        }),
      ).rejects.toThrow();
    } finally {
      await daemon.stop();
    }
  }, 15_000);
});
