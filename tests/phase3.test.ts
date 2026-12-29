import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  initCaRoot,
  installDeviceCertificate,
  issueDeviceCertificate,
  revokeMeshDevice,
  trustCaRoot,
} from '../src/config/ca.ts';
import { decodeB64Url, RaxStore } from '../src/config/store.ts';
import { RaxHostDaemon } from '../src/host/daemon.ts';
import { decodePairingUri } from '../src/host/pairing.ts';
import { RaxRelayServer } from '../src/relay/server.ts';
import { connectToHost, defaultAuthHandshakePayload } from '../src/transport/agentNet.ts';

const tempDirs: string[] = [];

function mkTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-p3-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

describe('Phase 3: Stateless E2EE Relay, P2P Upgrade & Mini-CA Mesh', () => {
  test('NAT-to-NAT pairing and encrypted ping purely over stateless E2EE relay (UDP disabled)', async () => {
    const relay = new RaxRelayServer({ listenAddress: '127.0.0.1', listenPort: 0 });
    const relayInfo = await relay.start();

    const hostStore = new RaxStore(mkTempDir('relay-host'));
    const clientStore = new RaxStore(mkTempDir('relay-client'));

    const daemon = new RaxHostDaemon({
      store: hostStore,
      udp: false,
      relayUrl: relayInfo.url,
      name: 'nat-only-host',
      revokeCheckIntervalMs: 0,
    });
    await daemon.start();

    try {
      // Verify health endpoint
      const health = (await (await fetch(`http://127.0.0.1:${relayInfo.port}/health`)).json()) as {
        ok: boolean;
        peersOnline: number;
      };
      expect(health.ok).toBe(true);
      expect(health.peersOnline).toBe(1);

      // Pair using relay-only URI (no addr field!)
      const { uri } = daemon.createPairingUri(120);
      const bundle = decodePairingUri(uri);
      expect(bundle.addr).toBeUndefined();
      expect(bundle.relay).toBe(relayInfo.url);

      const clientId = clientStore.loadOrCreateIdentity('nat-only-client');
      const pairSession = await connectToHost({
        identity: clientId,
        hostPublicKey: decodeB64Url(bundle.pk),
        relayUrl: bundle.relay,
        udp: false,
        handshakePayload: { k: 'pair', t: bundle.tok, n: clientId.name },
        timeoutMs: 5_000,
      });
      expect(pairSession.helloAck.paired).toBe(true);
      expect(pairSession.connection.transportKind()).toBe('relay');
      await pairSession.close();

      // Reconnect over relay and ping
      const authSession = await connectToHost({
        identity: clientId,
        hostPublicKey: daemon.identity.x25519PublicKey,
        relayUrl: relayInfo.url,
        udp: false,
        handshakePayload: { k: 'auth', n: clientId.name },
        timeoutMs: 5_000,
      });
      expect(authSession.connection.transportKind()).toBe('relay');
      const pong = await authSession.connection.ping(1);
      expect(pong.rttMs).toBeGreaterThanOrEqual(0);
      await authSession.close();

      const stats = relay.stats();
      expect(stats.packetsForwarded).toBeGreaterThan(0);
      expect(stats.bytesForwarded).toBeGreaterThan(0);
    } finally {
      await daemon.stop();
      await relay.stop();
    }
  });

  test('host --with-relay enables embedded relay and Connection.probe upgrades relay session to direct P2P UDP', async () => {
    const publicHostStore = new RaxStore(mkTempDir('pub-host'));
    const natHostStore = new RaxStore(mkTempDir('nat-host'));
    const clientStore = new RaxStore(mkTempDir('probe-client'));

    // Public host runs both `rax host` and embedded relay (`--with-relay`)
    const publicDaemon = new RaxHostDaemon({
      store: publicHostStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      withRelay: true,
      relayListenAddress: '127.0.0.1',
      relayListenPort: 0,
      name: 'public-hub',
      revokeCheckIntervalMs: 0,
    });
    await publicDaemon.start();
    const embeddedRelayUrl = publicDaemon.embeddedRelayUrl()!;
    expect(embeddedRelayUrl).toContain('ws://127.0.0.1:');

    // Second machine registers on public host's embedded relay AND keeps UDP open for P2P hole-punching
    const natDaemon = new RaxHostDaemon({
      store: natHostStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      relayUrl: embeddedRelayUrl,
      name: 'home-workstation',
      revokeCheckIntervalMs: 0,
    });
    await natDaemon.start();

    try {
      const { uri } = natDaemon.createPairingUri(120, undefined, embeddedRelayUrl);
      const bundle = decodePairingUri(uri);
      const clientId = clientStore.loadOrCreateIdentity('office-laptop');

      // Connect via embedded relay first (preferRelay=true), while UDP is enabled so candidates are exchanged & probed
      const session = await connectToHost({
        identity: clientId,
        hostPublicKey: decodeB64Url(bundle.pk),
        relayUrl: embeddedRelayUrl,
        preferRelay: true,
        udp: true,
        handshakePayload: { k: 'pair', t: bundle.tok, n: clientId.name },
        timeoutMs: 5_000,
      });

      // Wait briefly for Agent-Net's `Connection.probe` direct path migration (cost 0 < relay cost 1)
      let upgraded = false;
      for (let i = 0; i < 30; i++) {
        await session.connection.ping(i + 1);
        if (session.connection.transportKind() === 'direct') {
          upgraded = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(upgraded).toBe(true);
      await session.close();
    } finally {
      await natDaemon.stop();
      await publicDaemon.stop();
    }
  });

  test('Mini-CA DeviceCertificate admits new device without per-pair setup and enforces revocation', async () => {
    const adminStore = new RaxStore(mkTempDir('ca-admin'));
    const hostStore = new RaxStore(mkTempDir('ca-host'));
    const clientStore = new RaxStore(mkTempDir('ca-client'));

    // 1. Initialize CA root on admin node; host trusts only the root public key
    const root = initCaRoot(adminStore, 'ownself-mesh');
    trustCaRoot(hostStore, root.rootPublicKey, 'ownself-mesh');

    // 2. Client creates its identity and receives a CA-signed DeviceCertificate
    const clientId = clientStore.loadOrCreateIdentity('mesh-laptop');
    const { uri: certUri } = issueDeviceCertificate(adminStore, {
      publicKeyB64: clientId.x25519PublicKeyB64,
      name: 'mesh-laptop',
      role: 'client',
      days: 7,
    });
    installDeviceCertificate(clientStore, certUri);

    const daemon = new RaxHostDaemon({
      store: hostStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'mesh-host',
      revokeCheckIntervalMs: 0,
    });
    const bound = await daemon.start();

    try {
      // 3. Client connects to Host WITHOUT ever running `rax pair`!
      expect(hostStore.listAuthorizedPeers()).toHaveLength(0);
      const payload = defaultAuthHandshakePayload(clientStore, clientId);
      expect(payload.k).toBe('cert');

      const session = await connectToHost({
        identity: clientId,
        hostPublicKey: daemon.identity.x25519PublicKey,
        hostAddress: bound.address,
        hostPort: bound.port,
        handshakePayload: payload,
        timeoutMs: 4_000,
      });
      const pong = await session.connection.ping(1);
      expect(pong.rttMs).toBeGreaterThanOrEqual(0);

      // 4. Revoking the deviceId on the host kicks active session and blocks reconnect
      const kickedP = new Promise<string>((resolve) => {
        session.connection.once('control', (m) => {
          if (m.type === 'kicked') resolve(m.reason);
        });
      });
      revokeMeshDevice(hostStore, clientId.deviceId);
      expect(daemon.enforceAuthorizedPeers()).toBe(1);
      expect(await kickedP).toContain('revoked');
      await session.close();

      await expect(
        connectToHost({
          identity: clientId,
          hostPublicKey: daemon.identity.x25519PublicKey,
          hostAddress: bound.address,
          hostPort: bound.port,
          handshakePayload: payload,
          timeoutMs: 500,
        }),
      ).rejects.toThrow();
    } finally {
      await daemon.stop();
    }
  });
});
