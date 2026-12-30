import { afterEach, describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { probeHostsStatus } from '../src/cli/index.ts';
import { joinMesh, leaveMesh, resetAllLocalState, syncMeshes, unpairHost } from '../src/cli/mesh.ts';
import {
  createMeshInvite,
  initMesh,
  listMeshMemberships,
  revokeMeshMemberOnCoordinator,
} from '../src/config/ca.ts';
import { decodeB64Url, RaxStore } from '../src/config/store.ts';
import { RaxHostDaemon } from '../src/host/daemon.ts';
import { decodePairingUri } from '../src/host/pairing.ts';
import { connectToHost, defaultAuthHandshakePayload } from '../src/transport/agentNet.ts';

const tempDirs: string[] = [];

function mkTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-p5-${prefix}-`));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 6, retryDelay: 50 });
  }
});

describe('Phase 5: Online Multi-Mesh (Option A), Unpair & Reset', () => {
  test('one-shot mesh join enrolls host & client, syncs directory, and propagates revocation', async () => {
    const coordStore = new RaxStore(mkTempDir('coord'));
    const host2Store = new RaxStore(mkTempDir('host2'));
    const clientStore = new RaxStore(mkTempDir('client'));

    const coordDaemon = new RaxHostDaemon({
      store: coordStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'coord-sv',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });
    const host2Daemon = new RaxHostDaemon({
      store: host2Store,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'gpu-tokyo',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });

    const coordBound = await coordDaemon.start();
    const host2Bound = await host2Daemon.start();

    try {
      // 1. Coordinator initializes Mesh
      const mesh = initMesh(coordStore, {
        name: 'personal',
        coordinatorName: 'coord-sv',
        address: '127.0.0.1',
        port: coordBound.port,
      });
      expect(mesh.isCoordinator).toBe(true);
      expect(mesh.directory?.hosts).toHaveLength(1);

      // 2. Second host joins Mesh with one-shot invite
      const hostInvite = createMeshInvite(coordStore, {
        meshQuery: 'personal',
        role: 'host',
        name: 'gpu-tokyo',
        publicAddrOverride: `127.0.0.1:${coordBound.port}`,
      });
      const host2Join = await joinMesh(host2Store, hostInvite.uri, {
        name: 'gpu-tokyo',
        publicAddress: `127.0.0.1:${host2Bound.port}`,
      });
      expect(host2Join.meshName).toBe('personal');
      expect(host2Join.role).toBe('host');

      // Invite token is one-time: reusing it must fail
      await expect(joinMesh(clientStore, hostInvite.uri, { name: 'replay', timeoutMs: 600 })).rejects.toThrow();

      // 3. New client joins Mesh with one-shot invite and automatically receives BOTH hosts
      const clientInvite = createMeshInvite(coordStore, {
        meshQuery: 'personal',
        role: 'client',
        name: 'laptop-1',
        publicAddrOverride: `127.0.0.1:${coordBound.port}`,
      });
      const clientJoin = await joinMesh(clientStore, clientInvite.uri, { name: 'laptop-1' });
      expect(clientJoin.syncedHosts).toBe(2);
      expect(clientStore.listHosts().map((h) => h.alias).sort()).toEqual(['coord-sv', 'gpu-tokyo']);

      // 4. Client probes BOTH hosts without ever running `rax pair`
      const statuses = await probeHostsStatus(clientStore, 4_000);
      expect(statuses).toHaveLength(2);
      expect(statuses.every((s) => s.online)).toBe(true);

      // 5. Coordinator revokes client; host2 syncs directory and rejects client
      const clientId = clientStore.loadOrCreateIdentity();
      revokeMeshMemberOnCoordinator(coordStore, 'laptop-1', 'personal');
      const updated = await host2Daemon.syncJoinedMeshes();
      expect(updated).toBe(1);

      const afterRevoke = await probeHostsStatus(clientStore, 1_500);
      expect(afterRevoke.every((s) => !s.online)).toBe(true);

      // Ensure client cannot connect to host2 directly either
      const host2Rec = clientStore.getHost('gpu-tokyo')!;
      await expect(
        connectToHost({
          identity: clientId,
          hostPublicKey: decodeB64Url(host2Rec.publicKey),
          hostAddress: host2Rec.address,
          hostPort: host2Rec.port,
          handshakePayload: defaultAuthHandshakePayload(clientStore, clientId, host2Rec),
          timeoutMs: 600,
        }),
      ).rejects.toThrow();
    } finally {
      await host2Daemon.stop();
      await coordDaemon.stop();
    }
  });

  test('supports simultaneous multi-mesh coexistence, alias disambiguation, scoped leave, unpair, and full reset', async () => {
    const meshACoordStore = new RaxStore(mkTempDir('meshA'));
    const meshBCoordStore = new RaxStore(mkTempDir('meshB'));
    const standaloneStore = new RaxStore(mkTempDir('standalone'));
    const clientStore = new RaxStore(mkTempDir('multi-client'));

    const daemonA = new RaxHostDaemon({
      store: meshACoordStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'gpu',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });
    const daemonB = new RaxHostDaemon({
      store: meshBCoordStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'gpu', // intentional name collision with meshA
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });
    const daemonStandalone = new RaxHostDaemon({
      store: standaloneStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'solo-box',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });

    const boundA = await daemonA.start();
    const boundB = await daemonB.start();
    const boundS = await daemonStandalone.start();

    try {
      initMesh(meshACoordStore, { name: 'personal', coordinatorName: 'gpu', address: '127.0.0.1', port: boundA.port });
      initMesh(meshBCoordStore, { name: 'work', coordinatorName: 'gpu', address: '127.0.0.1', port: boundB.port });

      const invA = createMeshInvite(meshACoordStore, {
        meshQuery: 'personal',
        role: 'client',
        publicAddrOverride: `127.0.0.1:${boundA.port}`,
      });
      const invB = createMeshInvite(meshBCoordStore, {
        meshQuery: 'work',
        role: 'client',
        publicAddrOverride: `127.0.0.1:${boundB.port}`,
      });

      // Join both meshes on the SAME client
      await joinMesh(clientStore, invA.uri, { name: 'dev-laptop' });
      await joinMesh(clientStore, invB.uri, { name: 'dev-laptop' });

      // Also standalone-pair with solo-box
      const { uri: pairUri } = daemonStandalone.createPairingUri(120, `127.0.0.1:${boundS.port}`);
      const bundle = decodePairingUri(pairUri);
      const clientId = clientStore.loadOrCreateIdentity();
      const pairSess = await connectToHost({
        identity: clientId,
        hostPublicKey: decodeB64Url(bundle.pk),
        hostAddress: boundS.address,
        hostPort: boundS.port,
        handshakePayload: { k: 'pair', t: bundle.tok, n: clientId.name },
        timeoutMs: 4_000,
      });
      await pairSess.close();
      clientStore.upsertHost({
        alias: 'solo-box',
        publicKey: bundle.pk,
        deviceId: daemonStandalone.identity.deviceId,
        address: boundS.address,
        port: boundS.port,
        hostName: 'solo-box',
        pairedAt: new Date().toISOString(),
      });

      // Verify alias disambiguation and all 3 hosts reachable concurrently with distinct credentials
      const aliases = clientStore.listHosts().map((h) => h.alias).sort();
      expect(aliases).toEqual(['gpu', 'solo-box', 'work/gpu']);

      const allStatuses = await probeHostsStatus(clientStore, 4_000);
      expect(allStatuses).toHaveLength(3);
      expect(allStatuses.every((s) => s.online)).toBe(true);

      // Sync both meshes works cleanly
      const syncResults = await syncMeshes(clientStore);
      expect(syncResults).toHaveLength(2);
      expect(syncResults.every((r) => r.ok)).toBe(true);

      // Leave `personal` mesh: notifies coordinator, removes ONLY personal host, keeps `work` & `solo-box`
      const leaveA = await leaveMesh(clientStore, 'personal');
      expect(leaveA.remoteNotified).toBe(true);
      expect(leaveA.removedHosts).toBe(1);
      expect(listMeshMemberships(clientStore).map((m) => m.meshName)).toEqual(['work']);
      expect(clientStore.listHosts().map((h) => h.alias).sort()).toEqual(['solo-box', 'work/gpu']);

      const afterLeaveA = await probeHostsStatus(clientStore, 4_000);
      expect(afterLeaveA).toHaveLength(2);
      expect(afterLeaveA.every((s) => s.online)).toBe(true);

      // Standalone unpair removes solo-box both locally and on remote host
      expect(standaloneStore.listAuthorizedPeers()).toHaveLength(1);
      const unpairRes = await unpairHost(clientStore, 'solo-box');
      expect(unpairRes.remoteNotified).toBe(true);
      expect(standaloneStore.listAuthorizedPeers()).toHaveLength(0);
      expect(clientStore.listHosts().map((h) => h.alias)).toEqual(['work/gpu']);

      // Full reset (--keep-id=false): leaves remaining `work` mesh, wipes all local files including identity.json
      const resetRes = await resetAllLocalState(clientStore, { stopLocalDaemon: false });
      expect(resetRes.meshesLeft).toHaveLength(1);
      expect(resetRes.meshesLeft[0]?.remoteNotified).toBe(true);
      expect(resetRes.identityKept).toBe(false);
      expect(listMeshMemberships(clientStore)).toHaveLength(0);
      expect(clientStore.listHosts()).toHaveLength(0);
      expect(fs.existsSync(clientStore.paths.identityFile)).toBe(false);

      // Coordinator of `work` now has client in revokedDeviceIds
      const workCoordMesh = listMeshMemberships(meshBCoordStore)[0]!;
      expect(workCoordMesh.directory?.revokedDeviceIds).toContain(clientId.deviceId);
    } finally {
      await daemonStandalone.stop();
      await daemonB.stop();
      await daemonA.stop();
    }
  });

  test('host joined to two meshes kicks only clients from the mesh it leaves, and reset --keep-id preserves identity', async () => {
    const coordAStore = new RaxStore(mkTempDir('hleave-coordA'));
    const coordBStore = new RaxStore(mkTempDir('hleave-coordB'));
    const sharedHostStore = new RaxStore(mkTempDir('hleave-shared'));
    const clientAStore = new RaxStore(mkTempDir('hleave-clientA'));
    const clientBStore = new RaxStore(mkTempDir('hleave-clientB'));

    const coordA = new RaxHostDaemon({
      store: coordAStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'coord-a',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });
    const coordB = new RaxHostDaemon({
      store: coordBStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'coord-b',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });
    const sharedHost = new RaxHostDaemon({
      store: sharedHostStore,
      listenAddress: '127.0.0.1',
      listenPort: 0,
      name: 'shared-gpu',
      revokeCheckIntervalMs: 0,
      meshSyncIntervalMs: 0,
    });

    const boundA = await coordA.start();
    const boundB = await coordB.start();
    const boundShared = await sharedHost.start();

    try {
      initMesh(coordAStore, { name: 'mesh-a', coordinatorName: 'coord-a', address: '127.0.0.1', port: boundA.port });
      initMesh(coordBStore, { name: 'mesh-b', coordinatorName: 'coord-b', address: '127.0.0.1', port: boundB.port });

      // shared-gpu joins BOTH mesh-a and mesh-b as a host
      const hostInvA = createMeshInvite(coordAStore, {
        meshQuery: 'mesh-a',
        role: 'host',
        name: 'shared-gpu',
        publicAddrOverride: `127.0.0.1:${boundA.port}`,
      });
      const hostInvB = createMeshInvite(coordBStore, {
        meshQuery: 'mesh-b',
        role: 'host',
        name: 'shared-gpu',
        publicAddrOverride: `127.0.0.1:${boundB.port}`,
      });
      await joinMesh(sharedHostStore, hostInvA.uri, {
        name: 'shared-gpu',
        publicAddress: `127.0.0.1:${boundShared.port}`,
      });
      await joinMesh(sharedHostStore, hostInvB.uri, {
        name: 'shared-gpu',
        publicAddress: `127.0.0.1:${boundShared.port}`,
      });

      // clientA joins mesh-a; clientB joins mesh-b
      const cliInvA = createMeshInvite(coordAStore, {
        meshQuery: 'mesh-a',
        role: 'client',
        publicAddrOverride: `127.0.0.1:${boundA.port}`,
      });
      const cliInvB = createMeshInvite(coordBStore, {
        meshQuery: 'mesh-b',
        role: 'client',
        publicAddrOverride: `127.0.0.1:${boundB.port}`,
      });
      await joinMesh(clientAStore, cliInvA.uri, { name: 'client-a' });
      await joinMesh(clientBStore, cliInvB.uri, { name: 'client-b' });

      const hostRecA = clientAStore.getHost('shared-gpu')!;
      const hostRecB = clientBStore.getHost('shared-gpu')!;
      const idA = clientAStore.loadOrCreateIdentity();
      const idB = clientBStore.loadOrCreateIdentity();

      const sessA = await connectToHost({
        identity: idA,
        hostPublicKey: decodeB64Url(hostRecA.publicKey),
        hostAddress: hostRecA.address,
        hostPort: hostRecA.port,
        handshakePayload: defaultAuthHandshakePayload(clientAStore, idA, hostRecA),
        timeoutMs: 4_000,
      });
      const sessB = await connectToHost({
        identity: idB,
        hostPublicKey: decodeB64Url(hostRecB.publicKey),
        hostAddress: hostRecB.address,
        hostPort: hostRecB.port,
        handshakePayload: defaultAuthHandshakePayload(clientBStore, idB, hostRecB),
        timeoutMs: 4_000,
      });

      try {
        // shared-gpu leaves mesh-a -> ONLY clientA should be kicked; clientB remains alive
        const kickedA = new Promise<string>((resolve) => {
          sessA.connection.once('control', (m) => {
            if (m.type === 'kicked') resolve(m.reason);
          });
        });

        const hostLeave = await leaveMesh(sharedHostStore, 'mesh-a');
        expect(hostLeave.remoteNotified).toBe(true);
        expect(sharedHost.enforceAuthorizedPeers()).toBe(1);
        expect(await kickedA).toContain('revoked');

        // clientB still pings shared-gpu successfully
        const pongB = await sessB.connection.ping(1, 3_000);
        expect(pongB.rttMs).toBeGreaterThanOrEqual(0);

        // coord-a removed shared-gpu from mesh-a directory
        const meshADir = listMeshMemberships(coordAStore)[0]!.directory!;
        expect(meshADir.hosts.some((h) => h.name === 'shared-gpu')).toBe(false);
      } finally {
        await sessA.close();
        await sessB.close();
      }

      // Host reset with --keep-id leaves mesh-b and preserves identity.json
      const prevHostId = sharedHostStore.loadOrCreateIdentity().deviceId;
      const resetRes = await resetAllLocalState(sharedHostStore, {
        keepIdentity: true,
        stopLocalDaemon: false,
      });
      expect(resetRes.meshesLeft).toHaveLength(1);
      expect(resetRes.meshesLeft[0]?.meshName).toBe('mesh-b');
      expect(resetRes.identityKept).toBe(true);
      expect(fs.existsSync(sharedHostStore.paths.identityFile)).toBe(true);
      expect(sharedHostStore.loadOrCreateIdentity().deviceId).toBe(prevHostId);
      expect(listMeshMemberships(sharedHostStore)).toHaveLength(0);
    } finally {
      await sharedHost.stop();
      await coordB.stop();
      await coordA.stop();
    }
  });
});
