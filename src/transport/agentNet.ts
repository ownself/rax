import dns from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import os from 'node:os';

import {
  Endpoint,
  isLinkAddress,
  type Address,
  type Connection,
  type CloseReason,
  type EndpointOptions,
  type PeerAddress,
  type RecvStream,
  type SendStream,
} from '../../vendor/agent-net-core/wasm/node.mts';
import bundledWasmPath from '../../vendor/agent-net-core/dist/core.wasm' with { type: 'file' };
import { selectCertificateForHost } from '../config/ca.ts';
import {
  deviceIdFromPublicKey,
  encodeB64Url,
  type LoadedIdentity,
  type PairedHost,
  type RaxStore,
} from '../config/store.ts';
import { encodeFrame, FrameDecoder } from '../protocol/framing.ts';
import {
  encodeHandshakePayload,
  RAX_PROTOCOL_PROLOGUE,
  RAX_PROTOCOL_VERSION,
  type ControlMessage,
  type HandshakePayload,
  type UdpCandidate,
} from '../protocol/messages.ts';
import { RelayClient } from '../relay/client.ts';

export const RAX_MAX_PACKET_SIZE = 1200; // QUIC-safe UDP payload size (avoids cross-border/PPPoE/VPN PMTUD blackholes)
let cachedModule: WebAssembly.Module | null = null;

export function loadRaxCoreModule(): WebAssembly.Module {
  if (!cachedModule) {
    const wasmSource = process.env.RAX_WASM_PATH ?? process.env.AGENT_NET_WASM ?? bundledWasmPath;
    cachedModule = new WebAssembly.Module(readFileSync(wasmSource));
  }
  return cachedModule;
}

export function collectLocalUdpCandidates(endpoint: Endpoint, observedIp?: string): UdpCandidate[] {
  let bound: Address;
  try {
    bound = endpoint.address();
  } catch {
    return [];
  }
  const seen = new Set<string>();
  const out: UdpCandidate[] = [];
  const push = (address: string) => {
    const clean = address.replace(/^::ffff:/, '');
    if (isIP(clean) !== 4) return;
    if (seen.has(clean)) return;
    seen.add(clean);
    out.push({ address: clean, port: bound.port });
  };

  if (bound.address === '127.0.0.1') {
    push('127.0.0.1');
  } else if (bound.address !== '0.0.0.0' && bound.address !== '::') {
    push(bound.address);
  } else {
    const ifaces = os.networkInterfaces();
    for (const list of Object.values(ifaces)) {
      for (const info of list ?? []) {
        if (info.family === 'IPv4' && !info.internal) {
          push(info.address);
        }
      }
    }
    if (out.length === 0) push('127.0.0.1');
  }

  if (observedIp) push(observedIp);
  return out.slice(0, 6);
}

export function defaultAuthHandshakePayload(
  store: RaxStore | undefined,
  identity: LoadedIdentity,
  targetHost?: Pick<PairedHost, 'meshId'>,
): HandshakePayload {
  if (store) {
    const cert = selectCertificateForHost(store, identity, targetHost);
    if (cert) {
      return { k: 'cert', c: cert };
    }
  }
  return { k: 'auth', n: identity.name };
}

export async function resolveUdpAddress(host: string, port: number): Promise<Address> {
  if (isIP(host) !== 0) {
    return { address: host, port };
  }
  const result = await dns.lookup(host, { family: 4 });
  return { address: result.address, port };
}

export class RaxConnection extends EventEmitter {
  private readonly decoder = new FrameDecoder<ControlMessage>();
  readonly remotePublicKey: Uint8Array;
  readonly remotePublicKeyB64: string;
  readonly remoteDeviceId: string;

  constructor(readonly raw: Connection) {
    super();
    this.remotePublicKey = new Uint8Array(raw.remotePublicKey);
    this.remotePublicKeyB64 = encodeB64Url(this.remotePublicKey);
    this.remoteDeviceId = deviceIdFromPublicKey(this.remotePublicKey);

    raw.on('data', (chunk: Uint8Array) => {
      try {
        const messages = this.decoder.push(chunk);
        for (const msg of messages) {
          this.emit('control', msg);
        }
      } catch (err) {
        this.emit('protocol_error', err);
        this.close();
      }
    });

    raw.on('stream', (stream: RecvStream) => {
      this.emit('stream', stream);
    });

    raw.on('close', (reason: CloseReason) => {
      this.emit('close', reason);
    });
  }

  get closed(): boolean {
    return this.raw.closed;
  }

  get established(): boolean {
    return this.raw.established;
  }

  sendControl(message: ControlMessage): void {
    if (this.raw.closed) throw new Error('connection is closed');
    this.raw.write(encodeFrame(message));
  }

  openStream(priority: 'interactive' | 'normal' | 'background' | number = 'normal'): SendStream {
    return this.raw.openStream(priority);
  }

  waitForControl<T extends ControlMessage>(
    predicate: (msg: ControlMessage) => msg is T,
    timeoutMs = 10_000,
  ): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      if (this.raw.closed) {
        reject(new Error('connection closed while waiting for control message'));
        return;
      }
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error(`timed out waiting for control message after ${timeoutMs}ms`));
      }, timeoutMs);

      const onControl = (msg: ControlMessage) => {
        if (predicate(msg)) {
          cleanup();
          resolve(msg);
        } else if (msg.type === 'error' || msg.type === 'kicked') {
          cleanup();
          reject(new Error(msg.type === 'kicked' ? `kicked: ${msg.reason}` : `${msg.code}: ${msg.message}`));
        }
      };

      const onClose = (reason: CloseReason) => {
        cleanup();
        reject(new Error(`connection closed (${reason})`));
      };

      const cleanup = () => {
        clearTimeout(timer);
        this.off('control', onControl);
        this.off('close', onClose);
      };

      this.on('control', onControl);
      this.once('close', onClose);
    });
  }

  async ping(seq: number, timeoutMs = 5_000): Promise<{ rttMs: number; hostTime: number }> {
    const start = performance.now();
    const sentAt = Date.now();
    const replyP = this.waitForControl(
      (m): m is Extract<ControlMessage, { type: 'pong' }> => m.type === 'pong' && m.seq === seq,
      timeoutMs,
    );
    this.sendControl({ type: 'ping', seq, sentAt });
    const reply = await replyP;
    return {
      rttMs: performance.now() - start,
      hostTime: reply.hostTime,
    };
  }

  peerAddress(): PeerAddress | null {
    return this.raw.peerAddress();
  }

  transportKind(): 'direct' | 'relay' | 'unknown' {
    const peer = this.raw.peerAddress();
    if (!peer) return 'unknown';
    return isLinkAddress(peer) ? 'relay' : 'direct';
  }

  probe(address: PeerAddress): boolean {
    return this.raw.probe(address);
  }

  close(): void {
    this.raw.close();
  }

  closeWhenDrained(): Promise<void> {
    return this.raw.closeWhenDrained();
  }
}

export interface ConnectHostOptions {
  identity: LoadedIdentity;
  hostPublicKey: Uint8Array;
  hostAddress?: string;
  hostPort?: number;
  relayUrl?: string;
  preferRelay?: boolean;
  udp?: boolean;
  handshakePayload: HandshakePayload;
  timeoutMs?: number;
}

export interface ConnectedSession {
  endpoint: Endpoint;
  connection: RaxConnection;
  relayClient: RelayClient | null;
  helloAck: Extract<ControlMessage, { type: 'hello_ack' }>;
  close(): Promise<void>;
}

async function waitEstablished(rawConn: Connection, label: string, timeoutMs: number): Promise<void> {
  if (rawConn.established) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`handshake timed out connecting to ${label}`));
    }, timeoutMs);

    const onEstablished = () => {
      cleanup();
      resolve();
    };
    const onClose = (reason: CloseReason) => {
      cleanup();
      reject(new Error(`handshake rejected or failed (${reason})`));
    };
    const cleanup = () => {
      clearTimeout(timer);
      rawConn.off('established', onEstablished);
      rawConn.off('close', onClose);
    };

    rawConn.once('established', onEstablished);
    rawConn.once('close', onClose);
  });
}

export async function connectToHost(options: ConnectHostOptions): Promise<ConnectedSession> {
  const timeoutMs = options.timeoutMs ?? 8_000;
  const hasDirect = Boolean(options.hostAddress && options.hostPort !== undefined && options.hostPort > 0);
  const useUdp = options.udp !== false;
  if (!hasDirect && !options.relayUrl) {
    throw new Error('connectToHost requires either hostAddress/hostPort or relayUrl');
  }

  const resolvedDirect =
    hasDirect && useUdp ? await resolveUdpAddress(options.hostAddress!, options.hostPort!) : null;
  const bindAddress = resolvedDirect?.address.includes(':') ? '::' : '0.0.0.0';

  const endpoint = await Endpoint.create({
    identity: options.identity.x25519PrivateKey,
    prologue: RAX_PROTOCOL_PROLOGUE,
    maxPacketSize: RAX_MAX_PACKET_SIZE,
    ...(useUdp ? { bind: { address: bindAddress, port: 0 } } : { udp: false }),
    module: loadRaxCoreModule(),
  });

  const payloadBytes = encodeHandshakePayload(options.handshakePayload);
  let relayClient: RelayClient | null = null;
  let rawConn: Connection | null = null;

  const connectViaDirect = async (): Promise<Connection> => {
    if (!resolvedDirect) throw new Error('direct UDP address unavailable');
    const conn = endpoint.connect(options.hostPublicKey, resolvedDirect, payloadBytes);
    try {
      await waitEstablished(conn, `${options.hostAddress}:${options.hostPort}`, timeoutMs);
      return conn;
    } catch (err) {
      conn.close();
      throw err;
    }
  };

  const connectViaRelay = async (): Promise<{ conn: Connection; client: RelayClient }> => {
    if (!options.relayUrl) throw new Error('relayUrl not configured');
    const client = new RelayClient({
      relayUrl: options.relayUrl,
      identity: options.identity,
      endpoint,
      linkCost: 1,
      timeoutMs,
    });
    await client.connect();
    const link = client.getOrCreateLink(options.hostPublicKey);
    const conn = endpoint.connect(options.hostPublicKey, link.address, payloadBytes);
    try {
      await waitEstablished(conn, `relay:${options.relayUrl}`, timeoutMs);
      return { conn, client };
    } catch (err) {
      conn.close();
      client.close();
      throw err;
    }
  };

  try {
    if (resolvedDirect && !options.preferRelay) {
      try {
        rawConn = await connectViaDirect();
      } catch (directErr) {
        if (!options.relayUrl) throw directErr;
        const viaRelay = await connectViaRelay();
        rawConn = viaRelay.conn;
        relayClient = viaRelay.client;
      }
    } else {
      const viaRelay = await connectViaRelay();
      rawConn = viaRelay.conn;
      relayClient = viaRelay.client;
    }

    const connection = new RaxConnection(rawConn);
    const ackP = connection.waitForControl(
      (m): m is Extract<ControlMessage, { type: 'hello_ack' }> => m.type === 'hello_ack',
      timeoutMs,
    );
    const localCandidates = useUdp ? collectLocalUdpCandidates(endpoint, relayClient?.observedIp) : [];
    connection.sendControl({
      type: 'hello',
      version: RAX_PROTOCOL_VERSION,
      deviceId: options.identity.deviceId,
      name: options.identity.name,
      platform: process.platform,
      arch: os.arch(),
      ...(localCandidates.length > 0 ? { candidates: localCandidates } : {}),
    });
    const helloAck = await ackP;

    // If connected over relay and direct UDP is enabled, probe remote candidates for P2P upgrade (cost 0 < 1)
    if (useUdp && connection.transportKind() === 'relay' && helloAck.candidates?.length) {
      for (const cand of helloAck.candidates) {
        connection.probe(cand);
      }
    }

    return {
      endpoint,
      connection,
      relayClient,
      helloAck,
      close: async () => {
        if (!connection.closed) {
          connection.close();
        }
        relayClient?.close();
        await endpoint.close();
      },
    };
  } catch (err) {
    rawConn?.close();
    relayClient?.close();
    await endpoint.close();
    throw err;
  }
}

export async function createServerEndpoint(
  identity: LoadedIdentity,
  bind: Partial<Address> | null,
  admit: (peer: { publicKey: Uint8Array; payload: Uint8Array; from: PeerAddress }) => boolean,
): Promise<Endpoint> {
  const opts: EndpointOptions = {
    identity: identity.x25519PrivateKey,
    prologue: RAX_PROTOCOL_PROLOGUE,
    maxPacketSize: RAX_MAX_PACKET_SIZE,
    ...(bind ? { bind } : { udp: false }),
    module: loadRaxCoreModule(),
    accept: { admit },
  };
  return Endpoint.create(opts);
}
