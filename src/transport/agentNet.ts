import dns from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import os from 'node:os';

import {
  Endpoint,
  type Address,
  type Connection,
  type CloseReason,
  type EndpointOptions,
  type PeerAddress,
  type RecvStream,
  type SendStream,
} from '../../vendor/agent-net-core/wasm/node.mts';
import { deviceIdFromPublicKey, encodeB64Url, type LoadedIdentity } from '../config/store.ts';
import { encodeFrame, FrameDecoder } from '../protocol/framing.ts';
import {
  encodeHandshakePayload,
  RAX_PROTOCOL_PROLOGUE,
  RAX_PROTOCOL_VERSION,
  type ControlMessage,
  type HandshakePayload,
} from '../protocol/messages.ts';

const DEFAULT_WASM_URL = new URL('../../vendor/agent-net-core/dist/core.wasm', import.meta.url);
let cachedModule: WebAssembly.Module | null = null;

export function loadRaxCoreModule(): WebAssembly.Module {
  if (!cachedModule) {
    const wasmSource = process.env.RAX_WASM_PATH ?? process.env.AGENT_NET_WASM ?? DEFAULT_WASM_URL;
    cachedModule = new WebAssembly.Module(readFileSync(wasmSource));
  }
  return cachedModule;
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
  hostAddress: string;
  hostPort: number;
  handshakePayload: HandshakePayload;
  timeoutMs?: number;
}

export interface ConnectedSession {
  endpoint: Endpoint;
  connection: RaxConnection;
  helloAck: Extract<ControlMessage, { type: 'hello_ack' }>;
  close(): Promise<void>;
}

export async function connectToHost(options: ConnectHostOptions): Promise<ConnectedSession> {
  const timeoutMs = options.timeoutMs ?? 8_000;
  const resolved = await resolveUdpAddress(options.hostAddress, options.hostPort);
  const endpoint = await Endpoint.create({
    identity: options.identity.x25519PrivateKey,
    prologue: RAX_PROTOCOL_PROLOGUE,
    bind: { address: resolved.address.includes(':') ? '::' : '0.0.0.0', port: 0 },
    module: loadRaxCoreModule(),
  });

  const payloadBytes = encodeHandshakePayload(options.handshakePayload);
  const rawConn = endpoint.connect(options.hostPublicKey, resolved, payloadBytes);

  try {
    await new Promise<void>((resolve, reject) => {
      if (rawConn.established) {
        resolve();
        return;
      }
      const timer = setTimeout(() => {
        cleanup();
        reject(new Error(`handshake timed out connecting to ${options.hostAddress}:${options.hostPort}`));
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

    const connection = new RaxConnection(rawConn);
    const ackP = connection.waitForControl(
      (m): m is Extract<ControlMessage, { type: 'hello_ack' }> => m.type === 'hello_ack',
      timeoutMs,
    );
    connection.sendControl({
      type: 'hello',
      version: RAX_PROTOCOL_VERSION,
      deviceId: options.identity.deviceId,
      name: options.identity.name,
      platform: process.platform,
      arch: os.arch(),
    });
    const helloAck = await ackP;

    return {
      endpoint,
      connection,
      helloAck,
      close: async () => {
        if (!connection.closed) {
          connection.close();
        }
        await endpoint.close();
      },
    };
  } catch (err) {
    rawConn.close();
    await endpoint.close();
    throw err;
  }
}

export async function createServerEndpoint(
  identity: LoadedIdentity,
  bind: Partial<Address>,
  admit: (peer: { publicKey: Uint8Array; payload: Uint8Array; from: PeerAddress }) => boolean,
): Promise<Endpoint> {
  const opts: EndpointOptions = {
    identity: identity.x25519PrivateKey,
    prologue: RAX_PROTOCOL_PROLOGUE,
    bind,
    module: loadRaxCoreModule(),
    accept: { admit },
  };
  return Endpoint.create(opts);
}
