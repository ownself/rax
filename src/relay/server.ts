import { createPublicKey, randomBytes, verify } from 'node:crypto';
import { EventEmitter } from 'node:events';

import { decodeB64Url } from '../config/store.ts';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const PUBKEY_LEN = 32;
const MAX_RELAY_FRAME_BYTES = 4096;

export interface RelayServerOptions {
  listenAddress?: string;
  listenPort?: number;
}

export interface RelayServerStats {
  peersOnline: number;
  packetsForwarded: number;
  bytesForwarded: number;
  droppedUnknownDest: number;
  rejectedAuth: number;
}

interface RelayWsData {
  nonce: string;
  remoteIp: string;
  registeredPkHex: string | null;
  registeredPkBytes: Uint8Array | null;
}

export function relayRegisterMessage(nonce: string, x25519PkB64: string): Buffer {
  return Buffer.from(`rax-relay-v1:${nonce}:${x25519PkB64}`, 'utf8');
}

function verifyEd25519Signature(edPubKeyRaw: Uint8Array, message: Buffer, sigBytes: Uint8Array): boolean {
  if (edPubKeyRaw.byteLength !== 32 || sigBytes.byteLength !== 64) return false;
  try {
    const keyObj = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(edPubKeyRaw)]),
      format: 'der',
      type: 'spki',
    });
    return verify(null, message, keyObj, Buffer.from(sigBytes));
  } catch {
    return false;
  }
}

/**
 * Stateless, zero-plaintext E2EE ciphertext datagram relay.
 * Routes binary frames `[destX25519PubKey (32B)][opaque Noise/Agent-Net datagram]`
 * to `[srcX25519PubKey (32B)][opaque Noise/Agent-Net datagram]`.
 */
export class RaxRelayServer extends EventEmitter {
  private server: ReturnType<typeof Bun.serve<RelayWsData>> | null = null;
  private readonly peers = new Map<string, Bun.ServerWebSocket<RelayWsData>>();
  private packetsForwarded = 0;
  private bytesForwarded = 0;
  private droppedUnknownDest = 0;
  private rejectedAuth = 0;

  constructor(private readonly options: RelayServerOptions = {}) {
    super();
  }

  get url(): string {
    if (!this.server) throw new Error('relay server is not started');
    const host = this.options.listenAddress === '0.0.0.0' ? '127.0.0.1' : (this.options.listenAddress ?? '127.0.0.1');
    return `ws://${host.includes(':') ? `[${host}]` : host}:${this.server.port}/relay`;
  }

  get port(): number {
    if (!this.server) throw new Error('relay server is not started');
    return this.server.port!;
  }

  stats(): RelayServerStats {
    return {
      peersOnline: this.peers.size,
      packetsForwarded: this.packetsForwarded,
      bytesForwarded: this.bytesForwarded,
      droppedUnknownDest: this.droppedUnknownDest,
      rejectedAuth: this.rejectedAuth,
    };
  }

  async start(): Promise<{ address: string; port: number; url: string }> {
    if (this.server) {
      return {
        address: this.options.listenAddress ?? '0.0.0.0',
        port: this.server.port!,
        url: this.url,
      };
    }

    const hostname = this.options.listenAddress ?? '0.0.0.0';
    const port = this.options.listenPort ?? 19766;
    const self = this;

    this.server = Bun.serve<RelayWsData>({
      hostname,
      port,
      idleTimeout: 120,
      fetch(req, srv) {
        const parsed = new URL(req.url);
        if (parsed.pathname === '/health') {
          return Response.json({ ok: true, ...self.stats() });
        }
        if (req.headers.get('upgrade')?.toLowerCase() === 'websocket') {
          const remoteIp = srv.requestIP(req)?.address ?? '';
          const upgraded = srv.upgrade(req, {
            data: {
              nonce: randomBytes(24).toString('base64url'),
              remoteIp,
              registeredPkHex: null,
              registeredPkBytes: null,
            },
          });
          if (upgraded) return undefined as unknown as Response;
          return new Response('WebSocket upgrade failed', { status: 400 });
        }
        return new Response('rax E2EE relay (connect via WebSocket on /relay)', { status: 200 });
      },
      websocket: {
        maxPayloadLength: MAX_RELAY_FRAME_BYTES,
        open(ws) {
          ws.send(JSON.stringify({ type: 'challenge', nonce: ws.data.nonce }));
        },
        message(ws, message) {
          if (typeof message === 'string') {
            self.handleControl(ws, message);
            return;
          }
          self.handleBinaryDatagram(ws, message instanceof Uint8Array ? message : new Uint8Array(message));
        },
        close(ws) {
          if (ws.data.registeredPkHex && self.peers.get(ws.data.registeredPkHex) === ws) {
            self.peers.delete(ws.data.registeredPkHex);
            self.emit('peer_left', { pkHex: ws.data.registeredPkHex });
          }
        },
      },
    });

    return {
      address: hostname,
      port: this.server.port!,
      url: this.url,
    };
  }

  async stop(): Promise<void> {
    if (!this.server) return;
    for (const ws of this.peers.values()) {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    }
    this.peers.clear();
    const srv = this.server;
    this.server = null;
    srv.stop(true);
  }

  private handleControl(ws: Bun.ServerWebSocket<RelayWsData>, raw: string): void {
    let msg: { type?: string; pk?: string; edPk?: string; sig?: string };
    try {
      msg = JSON.parse(raw) as { type?: string; pk?: string; edPk?: string; sig?: string };
    } catch {
      ws.close(1002, 'invalid json');
      return;
    }

    if (msg.type === 'ping') {
      ws.send(JSON.stringify({ type: 'pong' }));
      return;
    }

    if (msg.type !== 'register' || typeof msg.pk !== 'string' || typeof msg.edPk !== 'string' || typeof msg.sig !== 'string') {
      this.rejectedAuth += 1;
      ws.send(JSON.stringify({ type: 'error', message: 'invalid register payload' }));
      ws.close(1008, 'invalid register');
      return;
    }

    const x25519Pk = decodeB64Url(msg.pk);
    const edPk = decodeB64Url(msg.edPk);
    const sig = decodeB64Url(msg.sig);
    if (x25519Pk.byteLength !== PUBKEY_LEN || !verifyEd25519Signature(edPk, relayRegisterMessage(ws.data.nonce, msg.pk), sig)) {
      this.rejectedAuth += 1;
      ws.send(JSON.stringify({ type: 'error', message: 'invalid signature' }));
      ws.close(1008, 'bad signature');
      return;
    }

    const pkHex = Buffer.from(x25519Pk).toString('hex');
    const prev = this.peers.get(pkHex);
    if (prev && prev !== ws) {
      try {
        prev.close(1000, 'superseded');
      } catch {
        /* ignore */
      }
    }
    ws.data.registeredPkHex = pkHex;
    ws.data.registeredPkBytes = x25519Pk;
    this.peers.set(pkHex, ws);
    ws.send(JSON.stringify({ type: 'registered', observedIp: ws.data.remoteIp }));
    this.emit('peer_registered', { pkHex, observedIp: ws.data.remoteIp });
  }

  private handleBinaryDatagram(ws: Bun.ServerWebSocket<RelayWsData>, frame: Uint8Array): void {
    const srcPk = ws.data.registeredPkBytes;
    if (!srcPk || frame.byteLength <= PUBKEY_LEN) return;

    const destHex = Buffer.from(frame.subarray(0, PUBKEY_LEN)).toString('hex');
    const destWs = this.peers.get(destHex);
    if (!destWs || destWs.readyState !== 1) {
      this.droppedUnknownDest += 1;
      return;
    }

    const payloadLen = frame.byteLength - PUBKEY_LEN;
    const out = Buffer.allocUnsafe(PUBKEY_LEN + payloadLen);
    out.set(srcPk, 0);
    out.set(frame.subarray(PUBKEY_LEN), PUBKEY_LEN);
    destWs.send(out);
    this.packetsForwarded += 1;
    this.bytesForwarded += payloadLen;
  }
}
