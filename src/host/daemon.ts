import { EventEmitter } from 'node:events';
import os from 'node:os';

import type { Address, Connection, Endpoint, EndpointStats, PeerAddress, RecvStream } from '../../vendor/agent-net-core/wasm/node.mts';
import {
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
import { createServerEndpoint, RaxConnection } from '../transport/agentNet.ts';
import { encodePairingUri, formatHostPort } from './pairing.ts';
import { RemoteAgentSession } from './session.ts';

export interface HostDaemonOptions {
  store: RaxStore;
  listenAddress?: string;
  listenPort?: number;
  publicAddress?: string;
  name?: string;
  revokeCheckIntervalMs?: number;
}

export function detectAvailableAgents(): string[] {
  const candidates = ['claude', 'pi', 'codex'];
  const found: string[] = [];
  for (const bin of candidates) {
    if (typeof Bun !== 'undefined' && typeof Bun.which === 'function') {
      if (Bun.which(bin)) found.push(bin);
    }
  }
  return found;
}

export class RaxHostDaemon extends EventEmitter {
  readonly identity: LoadedIdentity;
  readonly store: RaxStore;
  readonly hostName: string;
  private endpoint: Endpoint | null = null;
  private readonly activeConnections = new Set<RaxConnection>();
  private readonly revokedConnections = new WeakSet<RaxConnection>();
  private readonly freshlyPairedKeys = new Set<string>();
  private revokeTimer: ReturnType<typeof setInterval> | null = null;
  private publicAddress?: string;

  constructor(private readonly options: HostDaemonOptions) {
    super();
    this.store = options.store;
    this.identity = options.store.loadOrCreateIdentity(options.name);
    this.hostName = options.name ?? this.identity.name;
    this.publicAddress = options.publicAddress;
  }

  address(): Address {
    if (!this.endpoint) throw new Error('host daemon is not started');
    return this.endpoint.address();
  }

  stats(): EndpointStats {
    if (!this.endpoint) throw new Error('host daemon is not started');
    return this.endpoint.stats();
  }

  activePeerCount(): number {
    return this.activeConnections.size;
  }

  async start(): Promise<Address> {
    if (this.endpoint) return this.endpoint.address();

    const listenAddress = this.options.listenAddress ?? '0.0.0.0';
    const listenPort = this.options.listenPort ?? 19765;

    const endpoint = await createServerEndpoint(
      this.identity,
      { address: listenAddress, port: listenPort },
      (peer) => this.admitPeer(peer),
    );
    this.endpoint = endpoint;

    endpoint.on('connection', (rawConn: Connection) => {
      this.attachConnection(rawConn);
    });

    endpoint.on('error', (err: Error) => {
      this.emit('error', err);
    });

    const bound = endpoint.address();
    this.store.saveHostState({
      listenAddress: bound.address,
      listenPort: bound.port,
      ...(this.publicAddress ? { publicAddress: this.publicAddress } : {}),
      name: this.hostName,
      pid: process.pid,
      updatedAt: new Date().toISOString(),
    });

    const intervalMs = this.options.revokeCheckIntervalMs ?? 2_000;
    if (intervalMs > 0) {
      this.revokeTimer = setInterval(() => this.enforceAuthorizedPeers(), intervalMs);
      this.revokeTimer.unref?.();
    }

    return bound;
  }

  createPairingUri(ttlSeconds = 300, publicAddrOverride?: string): { uri: string; expiresAt: number } {
    const bound = this.address();
    const targetAddr = publicAddrOverride ?? this.publicAddress ?? formatHostPort(bound.address === '0.0.0.0' ? '127.0.0.1' : bound.address, bound.port);
    const { rawToken, record } = this.store.createPairingTicket(ttlSeconds);
    const uri = encodePairingUri({
      v: 1,
      pk: this.identity.x25519PublicKeyB64,
      addr: targetAddr,
      tok: rawToken,
      exp: record.expiresAt,
      name: this.hostName,
    });
    return { uri, expiresAt: record.expiresAt };
  }

  enforceAuthorizedPeers(): number {
    const authorized = new Set(this.store.listAuthorizedPeers().map((p) => p.publicKey));
    let kicked = 0;
    for (const conn of [...this.activeConnections]) {
      if (!authorized.has(conn.remotePublicKeyB64)) {
        this.activeConnections.delete(conn);
        this.revokedConnections.add(conn);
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
    for (const conn of this.activeConnections) {
      conn.close();
    }
    this.activeConnections.clear();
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

    // 1. Already authorized peer
    const existing = this.store.isPeerAuthorized(pkB64);
    if (existing) {
      this.store.touchAuthorizedPeer(pkB64);
      return true;
    }

    // 2. First-time pairing via encrypted Noise_IK handshake payload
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
        if (!this.store.isPeerAuthorized(conn.remotePublicKeyB64)) {
          conn.sendControl({ type: 'kicked', reason: 'peer access revoked' });
          conn.close();
          return;
        }
        conn.sendControl({
          type: 'hello_ack',
          version: RAX_PROTOCOL_VERSION,
          deviceId: this.identity.deviceId,
          name: this.hostName,
          platform: process.platform,
          arch: os.arch(),
          ...(wasPairedNow ? { paired: true } : {}),
          availableAgents: detectAvailableAgents(),
        });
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
      } else if (msg.type === 'session_open') {
        if (!this.store.isPeerAuthorized(conn.remotePublicKeyB64)) {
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
      for (const s of sessions.values()) {
        void s.close();
      }
      sessions.clear();
      this.emit('peer_disconnected', { deviceId: conn.remoteDeviceId, reason });
    });
  }
}
