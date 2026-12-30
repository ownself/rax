import { EventEmitter } from 'node:events';
import os from 'node:os';

import type { Address, Connection, Endpoint, EndpointStats, PeerAddress, RecvStream } from '../../vendor/agent-net-core/wasm/node.mts';
import {
  applyMeshDirectory,
  consumeMeshInvite,
  enrollMeshMember,
  findMeshMembership,
  isDeviceRevokedForRoot,
  listMeshMemberships,
  loadMeshConfig,
  meshIdFromRootPk,
  revokeMeshMemberOnCoordinator,
  verifyDeviceCertificate,
  type CertRole,
  type MeshInviteTicket,
} from '../config/ca.ts';
import {
  decodeB64Url,
  deviceIdFromPublicKey,
  encodeB64Url,
  type LoadedIdentity,
  type RaxStore,
} from '../config/store.ts';
import {
  decodeHandshakePayload,
  RAX_PROTOCOL_VERSION,
  type ControlMessage,
} from '../protocol/messages.ts';
import { attachIncomingStream } from '../protocol/streams.ts';
import { RelayClient } from '../relay/client.ts';
import { RaxRelayServer } from '../relay/server.ts';
import {
  collectLocalUdpCandidates,
  connectToHost,
  createServerEndpoint,
  defaultAuthHandshakePayload,
  RaxConnection,
} from '../transport/agentNet.ts';
import { resolveAgyBinary } from './launchers/agy.ts';
import { encodePairingUri, formatHostPort } from './pairing.ts';
import { RemoteAgentSession } from './session.ts';

export interface HostDaemonOptions {
  store: RaxStore;
  listenAddress?: string;
  listenPort?: number;
  publicAddress?: string;
  relayUrl?: string;
  withRelay?: boolean;
  relayListenAddress?: string;
  relayListenPort?: number;
  udp?: boolean;
  name?: string;
  revokeCheckIntervalMs?: number;
  meshSyncIntervalMs?: number;
}

export function detectAvailableAgents(): string[] {
  const candidates = ['claude', 'pi', 'codex'];
  const found: string[] = [];
  for (const bin of candidates) {
    if (typeof Bun !== 'undefined' && typeof Bun.which === 'function') {
      if (Bun.which(bin)) found.push(bin);
    }
  }
  if (resolveAgyBinary()) {
    found.push('agy');
  }
  return found;
}

export class RaxHostDaemon extends EventEmitter {
  readonly identity: LoadedIdentity;
  readonly store: RaxStore;
  readonly hostName: string;
  private endpoint: Endpoint | null = null;
  private relayClient: RelayClient | null = null;
  private embeddedRelay: RaxRelayServer | null = null;
  private readonly activeConnections = new Set<RaxConnection>();
  private readonly revokedConnections = new WeakSet<RaxConnection>();
  private readonly freshlyPairedKeys = new Set<string>();
  private readonly caAuthorizedPeers = new Map<string, { rootPk: string; meshId: string; role: CertRole }>();
  private readonly pendingMeshJoins = new Map<string, { ticket: MeshInviteTicket; name: string }>();
  private revokeTimer: ReturnType<typeof setInterval> | null = null;
  private meshSyncTimer: ReturnType<typeof setInterval> | null = null;
  private publicAddress?: string;
  private relayUrl?: string;

  constructor(private readonly options: HostDaemonOptions) {
    super();
    this.store = options.store;
    this.identity = options.store.loadOrCreateIdentity(options.name);
    this.hostName = options.name ?? this.identity.name;
    this.publicAddress = options.publicAddress;
    this.relayUrl = options.relayUrl;
  }

  address(): Address {
    if (!this.endpoint) throw new Error('host daemon is not started');
    return this.endpoint.address();
  }

  embeddedRelayUrl(): string | null {
    return this.embeddedRelay ? this.embeddedRelay.url : null;
  }

  stats(): EndpointStats {
    if (!this.endpoint) throw new Error('host daemon is not started');
    return this.endpoint.stats();
  }

  activePeerCount(): number {
    return this.activeConnections.size;
  }

  async start(): Promise<Address> {
    if (this.endpoint) return this.options.udp === false ? { address: 'relay', port: 0 } : this.endpoint.address();

    const useUdp = this.options.udp !== false;
    const listenAddress = this.options.listenAddress ?? '0.0.0.0';
    const listenPort = this.options.listenPort ?? 19765;

    const endpoint = await createServerEndpoint(
      this.identity,
      useUdp ? { address: listenAddress, port: listenPort } : null,
      (peer) => this.admitPeer(peer),
    );
    this.endpoint = endpoint;

    endpoint.on('connection', (rawConn: Connection) => {
      this.attachConnection(rawConn);
    });

    endpoint.on('error', (err: Error) => {
      this.emit('error', err);
    });

    if (this.options.withRelay) {
      this.embeddedRelay = new RaxRelayServer({
        listenAddress: this.options.relayListenAddress ?? listenAddress,
        listenPort: this.options.relayListenPort ?? 19766,
      });
      await this.embeddedRelay.start();
    }

    if (this.relayUrl) {
      this.relayClient = new RelayClient({
        relayUrl: this.relayUrl,
        identity: this.identity,
        endpoint,
        linkCost: 1,
        autoReconnect: true,
      });
      await this.relayClient.connect();
    }

    const bound: Address = useUdp ? endpoint.address() : { address: 'relay', port: 0 };
    this.store.saveHostState({
      listenAddress: bound.address,
      listenPort: bound.port,
      ...(this.publicAddress ? { publicAddress: this.publicAddress } : {}),
      ...(this.relayUrl ? { relayUrl: this.relayUrl } : {}),
      name: this.hostName,
      pid: process.pid,
      updatedAt: new Date().toISOString(),
    });

    const intervalMs = this.options.revokeCheckIntervalMs ?? 2_000;
    if (intervalMs > 0) {
      this.revokeTimer = setInterval(() => this.enforceAuthorizedPeers(), intervalMs);
      this.revokeTimer.unref?.();
    }

    const meshSyncMs = this.options.meshSyncIntervalMs ?? 30_000;
    if (meshSyncMs > 0) {
      this.meshSyncTimer = setInterval(() => {
        void this.syncJoinedMeshes();
      }, meshSyncMs);
      this.meshSyncTimer.unref?.();
    }

    return bound;
  }

  async syncJoinedMeshes(): Promise<number> {
    const joined = listMeshMemberships(this.store).filter((m) => !m.isCoordinator && m.certificate);
    let updated = 0;
    for (const m of joined) {
      if (!m.coordinator.address && !m.coordinator.relayUrl) continue;
      try {
        const sess = await connectToHost({
          identity: this.identity,
          hostPublicKey: decodeB64Url(m.coordinator.publicKey),
          hostAddress: m.coordinator.address,
          hostPort: m.coordinator.port,
          relayUrl: m.coordinator.relayUrl,
          handshakePayload: defaultAuthHandshakePayload(this.store, this.identity, { meshId: m.meshId }),
          timeoutMs: 4_000,
        });
        try {
          const ackP = sess.connection.waitForControl(
            (msg): msg is Extract<ControlMessage, { type: 'mesh_sync_ack' }> =>
              msg.type === 'mesh_sync_ack' && msg.meshId === m.meshId,
            4_000,
          );
          sess.connection.sendControl({
            type: 'mesh_sync_req',
            meshId: m.meshId,
            sinceVersion: m.directory?.version,
          });
          const ack = await ackP;
          const res = applyMeshDirectory(this.store, ack.directory, this.identity.deviceId);
          if (res.applied) updated += 1;
        } finally {
          await sess.close();
        }
      } catch {
        /* coordinator may be offline; keep cached directory */
      }
    }
    if (updated > 0) {
      this.enforceAuthorizedPeers();
    }
    return updated;
  }

  createPairingUri(
    ttlSeconds = 300,
    publicAddrOverride?: string,
    relayUrlOverride?: string,
  ): { uri: string; expiresAt: number } {
    const relay = relayUrlOverride ?? this.relayUrl;
    let targetAddr = publicAddrOverride ?? this.publicAddress;
    if (!targetAddr && this.options.udp !== false) {
      const bound = this.address();
      targetAddr = formatHostPort(bound.address === '0.0.0.0' ? '127.0.0.1' : bound.address, bound.port);
    }
    const { rawToken, record } = this.store.createPairingTicket(ttlSeconds);
    const uri = encodePairingUri({
      v: 1,
      pk: this.identity.x25519PublicKeyB64,
      ...(targetAddr ? { addr: targetAddr } : {}),
      ...(relay ? { relay } : {}),
      tok: rawToken,
      exp: record.expiresAt,
      name: this.hostName,
    });
    return { uri, expiresAt: record.expiresAt };
  }

  enforceAuthorizedPeers(): number {
    const authorized = new Set(this.store.listAuthorizedPeers().map((p) => p.publicKey));
    const mesh = loadMeshConfig(this.store);
    const trustedRootSet = new Set(mesh.trustedRoots.map((r) => r.rootPk));
    let kicked = 0;
    for (const conn of [...this.activeConnections]) {
      if (this.pendingMeshJoins.has(conn.remotePublicKeyB64)) continue;
      const allowedByPeerList = authorized.has(conn.remotePublicKeyB64);
      const caInfo = this.caAuthorizedPeers.get(conn.remotePublicKeyB64);
      const allowedByCa = Boolean(
        caInfo &&
          trustedRootSet.has(caInfo.rootPk) &&
          !isDeviceRevokedForRoot(mesh, caInfo.rootPk, conn.remoteDeviceId),
      );
      if (!allowedByPeerList && !allowedByCa) {
        this.activeConnections.delete(conn);
        this.revokedConnections.add(conn);
        this.caAuthorizedPeers.delete(conn.remotePublicKeyB64);
        try {
          conn.sendControl({ type: 'kicked', reason: 'peer access revoked' });
        } catch {
          /* ignore send failure on closing conn */
        }
        void Promise.race([
          conn.closeWhenDrained(),
          new Promise<void>((resolve) => setTimeout(resolve, 200)),
        ]).finally(() => {
          if (!conn.closed) conn.close();
        });
        kicked += 1;
      }
    }
    return kicked;
  }

  async stop(): Promise<void> {
    if (this.revokeTimer) {
      clearInterval(this.revokeTimer);
      this.revokeTimer = null;
    }
    if (this.meshSyncTimer) {
      clearInterval(this.meshSyncTimer);
      this.meshSyncTimer = null;
    }
    for (const conn of this.activeConnections) {
      conn.close();
    }
    this.activeConnections.clear();
    this.caAuthorizedPeers.clear();
    this.pendingMeshJoins.clear();
    if (this.relayClient) {
      this.relayClient.close();
      this.relayClient = null;
    }
    if (this.embeddedRelay) {
      const r = this.embeddedRelay;
      this.embeddedRelay = null;
      await r.stop();
    }
    if (this.endpoint) {
      const ep = this.endpoint;
      this.endpoint = null;
      await ep.close();
    }
  }

  private admitPeer(peer: { publicKey: Uint8Array; payload: Uint8Array; from: PeerAddress }): boolean {
    const pkB64 = encodeB64Url(peer.publicKey);
    const deviceId = deviceIdFromPublicKey(peer.publicKey);
    const decoded = decodeHandshakePayload(peer.payload);

    // 1. One-time Mesh invite enrollment (check before existing auth so a re-joining device can enroll cleanly)
    if (decoded?.k === 'mesh_join') {
      const ticket = consumeMeshInvite(this.store, decoded.m, decoded.t);
      if (!ticket) {
        this.emit('auth_rejected', { deviceId, reason: 'invalid_or_expired_mesh_invite', from: peer.from });
        return false;
      }
      this.pendingMeshJoins.set(pkB64, { ticket, name: decoded.n.trim() || deviceId });
      return true;
    }

    // 2. Mini-CA / Multi-Mesh DeviceCertificate authentication
    if (decoded?.k === 'cert') {
      const mesh = loadMeshConfig(this.store);
      const clientCheck = verifyDeviceCertificate(decoded.c, peer.publicKey, mesh, 'client');
      const hostCheck = clientCheck.ok ? clientCheck : verifyDeviceCertificate(decoded.c, peer.publicKey, mesh, 'host');
      if (hostCheck.ok) {
        this.caAuthorizedPeers.set(pkB64, {
          rootPk: decoded.c.rootPk,
          meshId: meshIdFromRootPk(decoded.c.rootPk),
          role: decoded.c.role,
        });
        this.emit('peer_ca_admitted', { deviceId, name: decoded.c.name, from: peer.from });
        return true;
      }
      this.emit('auth_rejected', { deviceId, reason: clientCheck.reason ?? 'invalid_cert', from: peer.from });
      return false;
    }

    // 3. Already authorized standalone peer
    const existing = this.store.isPeerAuthorized(pkB64);
    if (existing) {
      this.store.touchAuthorizedPeer(pkB64);
      return true;
    }

    // 4. First-time standalone pairing via encrypted Noise_IK handshake payload
    if (decoded?.k === 'pair') {
      const ok = this.store.consumePairingTicket(decoded.t);
      if (!ok) {
        this.emit('auth_rejected', { deviceId, reason: 'invalid_or_expired_pairing_token', from: peer.from });
        return false;
      }
      const nowIso = new Date().toISOString();
      this.store.upsertAuthorizedPeer({
        publicKey: pkB64,
        deviceId,
        name: decoded.n.trim() || deviceId,
        addedAt: nowIso,
        lastSeenAt: nowIso,
      });
      this.freshlyPairedKeys.add(pkB64);
      this.emit('peer_paired', { deviceId, name: decoded.n, publicKey: pkB64, from: peer.from });
      return true;
    }

    this.emit('auth_rejected', { deviceId, reason: 'unauthorized_peer', from: peer.from });
    return false;
  }

  private isConnectionStillAuthorized(conn: RaxConnection, requireClientRole = false): boolean {
    if (this.pendingMeshJoins.has(conn.remotePublicKeyB64)) return !requireClientRole;
    if (this.store.isPeerAuthorized(conn.remotePublicKeyB64)) return true;
    const caInfo = this.caAuthorizedPeers.get(conn.remotePublicKeyB64);
    if (caInfo) {
      if (requireClientRole && caInfo.role === 'host') return false;
      const mesh = loadMeshConfig(this.store);
      const trusted = mesh.trustedRoots.some((r) => r.rootPk === caInfo.rootPk);
      return trusted && !isDeviceRevokedForRoot(mesh, caInfo.rootPk, conn.remoteDeviceId);
    }
    return false;
  }

  private attachConnection(rawConn: Connection): void {
    const conn = new RaxConnection(rawConn);
    this.activeConnections.add(conn);
    const wasPairedNow = this.freshlyPairedKeys.delete(conn.remotePublicKeyB64);
    const sessions = new Map<string, RemoteAgentSession>();

    conn.on('stream', (recvStream: RecvStream) => {
      if (this.revokedConnections.has(conn)) return;
      attachIncomingStream(recvStream, {
        onPtyIn: (sessionId) => {
          const session = sessions.get(sessionId);
          if (!session) return null;
          return {
            write: (chunk) => session.writeStdin(chunk),
            end: () => session.endStdin(),
          };
        },
        onReverseHttpRes: (meta, body) => {
          sessions.get(meta.sessionId)?.handleReverseHttpResponse(meta, body);
        },
      });
    });

    conn.on('control', (msg: ControlMessage) => {
      if (this.revokedConnections.has(conn)) return;
      if (msg.type === 'hello') {
        if (!this.isConnectionStillAuthorized(conn)) {
          conn.sendControl({ type: 'kicked', reason: 'peer access revoked' });
          conn.close();
          return;
        }
        const hostCandidates =
          this.endpoint && this.options.udp !== false
            ? collectLocalUdpCandidates(this.endpoint, this.relayClient?.observedIp)
            : [];
        conn.sendControl({
          type: 'hello_ack',
          version: RAX_PROTOCOL_VERSION,
          deviceId: this.identity.deviceId,
          name: this.hostName,
          platform: process.platform,
          arch: os.arch(),
          ...(wasPairedNow ? { paired: true } : {}),
          availableAgents: detectAvailableAgents(),
          ...(hostCandidates.length > 0 ? { candidates: hostCandidates } : {}),
        });
        // Probe client's UDP candidates for direct P2P upgrade when connected via relay
        if (this.options.udp !== false && conn.transportKind() === 'relay' && msg.candidates?.length) {
          for (const cand of msg.candidates) {
            conn.probe(cand);
          }
        }
        this.emit('peer_connected', {
          deviceId: conn.remoteDeviceId,
          name: msg.name,
          platform: msg.platform,
          paired: wasPairedNow,
        });
      } else if (msg.type === 'ping') {
        conn.sendControl({
          type: 'pong',
          seq: msg.seq,
          sentAt: msg.sentAt,
          hostTime: Date.now(),
        });
      } else if (msg.type === 'unpair') {
        const removed = this.store.revokeAuthorizedPeer(conn.remotePublicKeyB64);
        conn.sendControl({ type: 'unpair_ack', removed: removed.length > 0 });
        void Promise.race([
          conn.closeWhenDrained(),
          new Promise<void>((resolve) => setTimeout(resolve, 200)),
        ]).finally(() => {
          if (!conn.closed) conn.close();
        });
      } else if (msg.type === 'mesh_join_req') {
        const pending = this.pendingMeshJoins.get(conn.remotePublicKeyB64);
        if (!pending || pending.ticket.meshId !== msg.meshId) {
          conn.sendControl({
            type: 'error',
            code: 'MESH_JOIN_UNAUTHORIZED',
            message: 'no valid mesh invite ticket for this connection',
          });
          return;
        }
        this.pendingMeshJoins.delete(conn.remotePublicKeyB64);
        try {
          const enrolled = enrollMeshMember(this.store, {
            meshId: pending.ticket.meshId,
            publicKeyB64: conn.remotePublicKeyB64,
            name: msg.deviceName.trim() || pending.ticket.name || pending.name,
            role: pending.ticket.role,
            certDays: pending.ticket.certDays,
            hostEndpoint: msg.hostEndpoint,
          });
          this.caAuthorizedPeers.set(conn.remotePublicKeyB64, {
            rootPk: enrolled.certificate.rootPk,
            meshId: enrolled.directory.meshId,
            role: enrolled.certificate.role,
          });
          conn.sendControl({
            type: 'mesh_join_ack',
            meshId: enrolled.directory.meshId,
            meshName: enrolled.meshName,
            certificate: enrolled.certificate,
            directory: enrolled.directory,
          });
          this.emit('mesh_member_joined', {
            meshId: enrolled.directory.meshId,
            meshName: enrolled.meshName,
            deviceId: conn.remoteDeviceId,
            name: enrolled.certificate.name,
            role: enrolled.certificate.role,
          });
        } catch (err: unknown) {
          conn.sendControl({
            type: 'error',
            code: 'MESH_JOIN_FAILED',
            message: err instanceof Error ? err.message : String(err),
          });
        }
      } else if (msg.type === 'mesh_sync_req') {
        if (!this.isConnectionStillAuthorized(conn)) {
          conn.sendControl({ type: 'kicked', reason: 'peer access revoked' });
          conn.close();
          return;
        }
        const membership = findMeshMembership(this.store, msg.meshId);
        if (!membership?.directory) {
          conn.sendControl({
            type: 'error',
            code: 'MESH_NOT_FOUND',
            message: `no directory for mesh "${msg.meshId}"`,
          });
          return;
        }
        conn.sendControl({
          type: 'mesh_sync_ack',
          meshId: membership.meshId,
          directory: membership.directory,
        });
      } else if (msg.type === 'mesh_leave_req') {
        if (!this.isConnectionStillAuthorized(conn)) {
          conn.sendControl({ type: 'kicked', reason: 'peer access revoked' });
          conn.close();
          return;
        }
        const caInfo = this.caAuthorizedPeers.get(conn.remotePublicKeyB64);
        if (caInfo && caInfo.meshId !== msg.meshId) {
          conn.sendControl({
            type: 'error',
            code: 'MESH_LEAVE_FORBIDDEN',
            message: 'certificate does not belong to requested mesh',
          });
          return;
        }
        try {
          revokeMeshMemberOnCoordinator(this.store, conn.remoteDeviceId, msg.meshId);
          this.caAuthorizedPeers.delete(conn.remotePublicKeyB64);
          conn.sendControl({ type: 'mesh_leave_ack', meshId: msg.meshId, ok: true });
          void Promise.race([
            conn.closeWhenDrained(),
            new Promise<void>((resolve) => setTimeout(resolve, 200)),
          ]).finally(() => {
            if (!conn.closed) conn.close();
          });
          this.enforceAuthorizedPeers();
        } catch (err: unknown) {
          conn.sendControl({
            type: 'error',
            code: 'MESH_LEAVE_FAILED',
            message: err instanceof Error ? err.message : String(err),
          });
        }
      } else if (msg.type === 'session_open') {
        if (!this.isConnectionStillAuthorized(conn, true)) {
          conn.sendControl({ type: 'kicked', reason: 'peer access revoked' });
          conn.close();
          return;
        }
        const session = new RemoteAgentSession(conn, {
          sessionId: msg.sessionId,
          agent: msg.agent,
          agentArgs: msg.agentArgs,
          workspace: msg.workspace,
          tty: msg.tty,
          cols: msg.cols,
          rows: msg.rows,
          term: msg.term,
          colorterm: msg.colorterm,
          codexMode: msg.codexMode,
          localHasCodex: msg.localHasCodex,
        });
        sessions.set(msg.sessionId, session);
        void session
          .start()
          .then(({ pid }) => {
            if (!conn.closed) {
              conn.sendControl({ type: 'session_ready', sessionId: msg.sessionId, pid });
            }
            this.emit('session_started', {
              sessionId: msg.sessionId,
              agent: msg.agent,
              deviceId: conn.remoteDeviceId,
              pid,
            });
          })
          .catch(async (err: unknown) => {
            sessions.delete(msg.sessionId);
            await session.close();
            if (!conn.closed) {
              conn.sendControl({
                type: 'error',
                code: 'SESSION_OPEN_FAILED',
                message: err instanceof Error ? err.message : String(err),
                sessionId: msg.sessionId,
              });
            }
          });
      } else if (msg.type === 'session_resize') {
        sessions.get(msg.sessionId)?.resize(msg.cols, msg.rows);
      } else if (msg.type === 'ws_message') {
        sessions.get(msg.sessionId)?.handleClientWsMessage(msg.connId, msg.data);
      } else if (msg.type === 'ws_close') {
        sessions.get(msg.sessionId)?.handleClientWsClose(msg.connId);
      } else if (msg.type === 'session_close') {
        const s = sessions.get(msg.sessionId);
        if (s) {
          sessions.delete(msg.sessionId);
          void s.close();
        }
      }
    });

    conn.once('close', (reason: string) => {
      this.activeConnections.delete(conn);
      this.pendingMeshJoins.delete(conn.remotePublicKeyB64);
      for (const s of sessions.values()) {
        void s.close();
      }
      sessions.clear();
      this.emit('peer_disconnected', { deviceId: conn.remoteDeviceId, reason });
    });
  }
}
