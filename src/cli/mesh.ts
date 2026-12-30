import os from 'node:os';

import {
  applyMeshDirectory,
  decodeMeshInviteUri,
  findMeshMembership,
  listMeshMemberships,
  removeMeshMembership,
  upsertMeshMembership,
  verifySignedMeshDirectory,
  type CertRole,
  type MeshMembership,
} from '../config/ca.ts';
import { decodeB64Url, deviceIdFromPublicKey, type RaxStore } from '../config/store.ts';
import { parseHostPort } from '../host/pairing.ts';
import type { ControlMessage } from '../protocol/messages.ts';
import { connectToHost, defaultAuthHandshakePayload } from '../transport/agentNet.ts';

export interface UnpairResult {
  alias: string;
  deviceId: string;
  remoteNotified: boolean;
  remoteError?: string;
}

export async function unpairHost(
  store: RaxStore,
  aliasOrId: string,
  options: { localOnly?: boolean; timeoutMs?: number } = {},
): Promise<UnpairResult> {
  const host = store.getHost(aliasOrId);
  if (!host) {
    throw new Error(`unknown host "${aliasOrId}"; run \`rax hosts\` to list paired hosts`);
  }
  if (host.meshId && !options.localOnly) {
    throw new Error(
      `host "${host.alias}" belongs to mesh "${host.meshName ?? host.meshId}"; use \`rax mesh leave ${host.meshName ?? host.meshId}\` to leave that mesh (or pass --local to remove only this local entry)`,
    );
  }

  let remoteNotified = false;
  let remoteError: string | undefined;

  if (!options.localOnly) {
    const identity = store.loadOrCreateIdentity();
    try {
      const session = await connectToHost({
        identity,
        hostPublicKey: decodeB64Url(host.publicKey),
        hostAddress: host.address,
        hostPort: host.port,
        relayUrl: host.relayUrl,
        handshakePayload: defaultAuthHandshakePayload(store, identity, host),
        timeoutMs: options.timeoutMs ?? 3_000,
      });
      try {
        const ackP = session.connection.waitForControl(
          (m): m is Extract<ControlMessage, { type: 'unpair_ack' }> => m.type === 'unpair_ack',
          options.timeoutMs ?? 3_000,
        );
        session.connection.sendControl({ type: 'unpair' });
        await ackP;
        remoteNotified = true;
      } finally {
        await session.close();
      }
    } catch (err: unknown) {
      remoteError = err instanceof Error ? err.message : String(err);
    }
  }

  store.removeHost(host.alias);
  return {
    alias: host.alias,
    deviceId: host.deviceId,
    remoteNotified,
    ...(remoteError ? { remoteError } : {}),
  };
}

export interface JoinMeshResult {
  meshId: string;
  meshName: string;
  role: CertRole;
  deviceName: string;
  syncedHosts: number;
  directoryVersion: number;
  transportPath: 'direct' | 'relay' | 'unknown';
}

export async function joinMesh(
  store: RaxStore,
  uri: string,
  options: {
    name?: string;
    publicAddress?: string;
    relayUrl?: string;
    timeoutMs?: number;
  } = {},
): Promise<JoinMeshResult> {
  const bundle = decodeMeshInviteUri(uri);
  if (Date.now() > bundle.exp) {
    throw new Error('mesh invite URI has expired; generate a fresh one on the coordinator with `rax mesh invite`');
  }

  const identity = store.loadOrCreateIdentity(options.name);
  const deviceName = options.name?.trim() || bundle.name || identity.name || os.hostname();
  const parsedCoordAddr = bundle.addr ? parseHostPort(bundle.addr) : null;
  const coordPkBytes = decodeB64Url(bundle.coordPk);

  let hostEndpoint: { address?: string; port?: number; relayUrl?: string; name?: string } | undefined;
  if (bundle.role === 'host' || bundle.role === 'both') {
    const state = store.loadHostState();
    let addr = options.publicAddress ?? state?.publicAddress;
    let parsedHost: { address: string; port: number } | null = null;
    if (addr) {
      parsedHost = parseHostPort(addr, state?.listenPort || 19765);
    } else if (state && state.listenPort > 0) {
      parsedHost = {
        address: state.listenAddress === '0.0.0.0' ? '127.0.0.1' : state.listenAddress,
        port: state.listenPort,
      };
    }
    const relayUrl = options.relayUrl ?? state?.relayUrl;
    if (parsedHost || relayUrl) {
      hostEndpoint = {
        ...(parsedHost ? { address: parsedHost.address, port: parsedHost.port } : {}),
        ...(relayUrl ? { relayUrl } : {}),
        name: deviceName,
      };
    }
  }

  const timeoutMs = options.timeoutMs ?? 8_000;
  const session = await connectToHost({
    identity,
    hostPublicKey: coordPkBytes,
    hostAddress: parsedCoordAddr?.address,
    hostPort: parsedCoordAddr?.port,
    relayUrl: bundle.relay,
    handshakePayload: {
      k: 'mesh_join',
      t: bundle.tok,
      n: deviceName,
      m: bundle.meshId,
    },
    timeoutMs,
  });

  try {
    const transportPath = session.connection.transportKind();
    const ackP = new Promise<Extract<ControlMessage, { type: 'mesh_join_ack' }>>((resolve, reject) => {
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error('timed out waiting for mesh_join_ack'));
      }, timeoutMs);
      const onControl = (m: ControlMessage) => {
        if (m.type === 'mesh_join_ack' && m.meshId === bundle.meshId) {
          cleanup();
          resolve(m);
        } else if (m.type === 'error') {
          cleanup();
          reject(new Error(`${m.code}: ${m.message}`));
        }
      };
      const onClose = (reason: string) => {
        cleanup();
        reject(new Error(`connection closed during mesh join (${reason})`));
      };
      const cleanup = () => {
        clearTimeout(timer);
        session.connection.off('control', onControl);
        session.connection.off('close', onClose);
      };
      session.connection.on('control', onControl);
      session.connection.once('close', onClose);
    });

    session.connection.sendControl({
      type: 'mesh_join_req',
      meshId: bundle.meshId,
      deviceName,
      ...(hostEndpoint ? { hostEndpoint } : {}),
    });

    const ack = await ackP;
    if (ack.certificate.rootPk !== bundle.rootPk) {
      throw new Error('received certificate rootPk does not match invite rootPk');
    }
    if (ack.certificate.pk !== identity.x25519PublicKeyB64) {
      throw new Error('received certificate public key does not match local device');
    }
    const dirCheck = verifySignedMeshDirectory(ack.directory, bundle.rootPk);
    if (!dirCheck.ok) {
      throw new Error(`invalid signed mesh directory: ${dirCheck.reason}`);
    }

    const membership: MeshMembership = {
      meshId: bundle.meshId,
      meshName: ack.meshName,
      rootPk: bundle.rootPk,
      role: ack.certificate.role,
      isCoordinator: false,
      coordinator: {
        deviceId: deviceIdFromPublicKey(coordPkBytes),
        publicKey: bundle.coordPk,
        name: session.helloAck.name || bundle.meshName,
        ...(parsedCoordAddr ? { address: parsedCoordAddr.address, port: parsedCoordAddr.port } : {}),
        ...(bundle.relay ? { relayUrl: bundle.relay } : {}),
      },
      certificate: ack.certificate,
      joinedAt: new Date().toISOString(),
    };
    upsertMeshMembership(store, membership);

    const applied = applyMeshDirectory(store, ack.directory, identity.deviceId);
    return {
      meshId: bundle.meshId,
      meshName: ack.meshName,
      role: ack.certificate.role,
      deviceName: ack.certificate.name,
      syncedHosts: applied.syncedHosts,
      directoryVersion: ack.directory.version,
      transportPath,
    };
  } finally {
    await session.close();
  }
}

export interface SyncMeshEntry {
  meshId: string;
  meshName: string;
  ok: boolean;
  version?: number;
  syncedHosts?: number;
  removedHosts?: number;
  error?: string;
}

export async function syncMeshes(
  store: RaxStore,
  meshQuery?: string,
  timeoutMs = 3_000,
): Promise<SyncMeshEntry[]> {
  const all = listMeshMemberships(store);
  const targets = meshQuery
    ? all.filter((m) => m.meshId === meshQuery || m.meshName === meshQuery)
    : all;

  const identity = store.loadOrCreateIdentity();
  const results: SyncMeshEntry[] = [];

  for (const m of targets) {
    if (m.isCoordinator) {
      results.push({
        meshId: m.meshId,
        meshName: m.meshName,
        ok: true,
        version: m.directory?.version ?? 0,
        syncedHosts: m.directory?.hosts.length ?? 0,
        removedHosts: 0,
      });
      continue;
    }

    // Try coordinator first, then fall back to any other known host in this mesh
    const candidates: Array<{ publicKey: string; address?: string; port?: number; relayUrl?: string }> = [];
    if (m.coordinator.address || m.coordinator.relayUrl) {
      candidates.push(m.coordinator);
    }
    for (const h of m.directory?.hosts ?? []) {
      if (h.deviceId === identity.deviceId || h.publicKey === m.coordinator.publicKey) continue;
      if (h.address || h.relayUrl) {
        candidates.push(h);
      }
    }

    let synced = false;
    let lastError = 'no reachable mesh host';
    for (const cand of candidates) {
      try {
        const sess = await connectToHost({
          identity,
          hostPublicKey: decodeB64Url(cand.publicKey),
          hostAddress: cand.address,
          hostPort: cand.port,
          relayUrl: cand.relayUrl,
          handshakePayload: defaultAuthHandshakePayload(store, identity, { meshId: m.meshId }),
          timeoutMs,
        });
        try {
          const ackP = sess.connection.waitForControl(
            (msg): msg is Extract<ControlMessage, { type: 'mesh_sync_ack' }> =>
              msg.type === 'mesh_sync_ack' && msg.meshId === m.meshId,
            timeoutMs,
          );
          sess.connection.sendControl({
            type: 'mesh_sync_req',
            meshId: m.meshId,
            sinceVersion: m.directory?.version,
          });
          const ack = await ackP;
          const applied = applyMeshDirectory(store, ack.directory, identity.deviceId);
          results.push({
            meshId: m.meshId,
            meshName: ack.directory.meshName,
            ok: applied.applied,
            version: ack.directory.version,
            syncedHosts: applied.syncedHosts,
            removedHosts: applied.removedHosts,
            ...(applied.reason ? { error: applied.reason } : {}),
          });
          synced = true;
          break;
        } finally {
          await sess.close();
        }
      } catch (err: unknown) {
        lastError = err instanceof Error ? err.message : String(err);
      }
    }

    if (!synced) {
      results.push({
        meshId: m.meshId,
        meshName: m.meshName,
        ok: false,
        error: lastError,
      });
    }
  }

  return results;
}

export interface LeaveMeshResult {
  meshId: string;
  meshName: string;
  wasCoordinator: boolean;
  remoteNotified: boolean;
  remoteError?: string;
  removedHosts: number;
}

export async function leaveMesh(
  store: RaxStore,
  meshQuery: string,
  options: { localOnly?: boolean; timeoutMs?: number } = {},
): Promise<LeaveMeshResult> {
  const membership = findMeshMembership(store, meshQuery);
  if (!membership) {
    throw new Error(`unknown mesh "${meshQuery}"; run \`rax mesh list\` to view joined meshes`);
  }

  let remoteNotified = false;
  let remoteError: string | undefined;

  if (!options.localOnly && !membership.isCoordinator && membership.certificate) {
    const identity = store.loadOrCreateIdentity();
    if (membership.coordinator.address || membership.coordinator.relayUrl) {
      try {
        const sess = await connectToHost({
          identity,
          hostPublicKey: decodeB64Url(membership.coordinator.publicKey),
          hostAddress: membership.coordinator.address,
          hostPort: membership.coordinator.port,
          relayUrl: membership.coordinator.relayUrl,
          handshakePayload: defaultAuthHandshakePayload(store, identity, { meshId: membership.meshId }),
          timeoutMs: options.timeoutMs ?? 3_000,
        });
        try {
          const ackP = sess.connection.waitForControl(
            (msg): msg is Extract<ControlMessage, { type: 'mesh_leave_ack' }> =>
              msg.type === 'mesh_leave_ack' && msg.meshId === membership.meshId,
            options.timeoutMs ?? 3_000,
          );
          sess.connection.sendControl({ type: 'mesh_leave_req', meshId: membership.meshId });
          await ackP;
          remoteNotified = true;
        } finally {
          await sess.close();
        }
      } catch (err: unknown) {
        remoteError = err instanceof Error ? err.message : String(err);
      }
    }
  }

  const { removedHosts } = removeMeshMembership(store, membership.meshId);
  return {
    meshId: membership.meshId,
    meshName: membership.meshName,
    wasCoordinator: membership.isCoordinator,
    remoteNotified,
    ...(remoteError ? { remoteError } : {}),
    removedHosts,
  };
}

export interface ResetResult {
  meshesLeft: LeaveMeshResult[];
  hostsUnpaired: UnpairResult[];
  daemonStoppedPid: number | null;
  removedFiles: string[];
  identityKept: boolean;
}

export async function resetAllLocalState(
  store: RaxStore,
  options: {
    localOnly?: boolean;
    keepIdentity?: boolean;
    stopLocalDaemon?: boolean;
    timeoutMs?: number;
  } = {},
): Promise<ResetResult> {
  const timeoutMs = options.timeoutMs ?? 3_000;
  const meshesLeft: LeaveMeshResult[] = [];
  const hostsUnpaired: UnpairResult[] = [];

  // 1. Leave all meshes (notify coordinators first if online)
  const memberships = [...listMeshMemberships(store)];
  for (const m of memberships) {
    try {
      const res = await leaveMesh(store, m.meshId, {
        localOnly: options.localOnly,
        timeoutMs,
      });
      meshesLeft.push(res);
    } catch {
      /* continue resetting remaining state */
    }
  }

  // 2. Unpair all remaining standalone hosts (notify remote hosts if online)
  const standaloneHosts = store.listHosts().filter((h) => !h.meshId);
  for (const h of standaloneHosts) {
    try {
      const res = await unpairHost(store, h.alias, {
        localOnly: options.localOnly,
        timeoutMs,
      });
      hostsUnpaired.push(res);
    } catch {
      /* continue resetting remaining state */
    }
  }

  // 3. Capture local daemon PID before wiping host_state.json
  const hostState = store.loadHostState();
  const removedFiles = store.clearAllLocalState({ keepIdentity: options.keepIdentity });

  // 4. Gracefully terminate local running `rax host` daemon if alive
  let daemonStoppedPid: number | null = null;
  if (
    options.stopLocalDaemon !== false &&
    hostState?.pid &&
    Number.isInteger(hostState.pid) &&
    hostState.pid > 0 &&
    hostState.pid !== process.pid
  ) {
    try {
      process.kill(hostState.pid, 0);
      process.kill(hostState.pid, 'SIGTERM');
      daemonStoppedPid = hostState.pid;
    } catch {
      /* process not running or no permission */
    }
  }

  return {
    meshesLeft,
    hostsUnpaired,
    daemonStoppedPid,
    removedFiles,
    identityKept: Boolean(options.keepIdentity),
  };
}
