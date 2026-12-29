import { sign } from 'node:crypto';
import { EventEmitter } from 'node:events';

import type { Endpoint, Link } from '../../vendor/agent-net-core/wasm/node.mts';
import { encodeB64Url, type LoadedIdentity } from '../config/store.ts';
import { relayRegisterMessage } from './server.ts';

const PUBKEY_LEN = 32;

export interface RelayClientOptions {
  relayUrl: string;
  identity: LoadedIdentity;
  endpoint: Endpoint;
  linkCost?: number;
  autoReconnect?: boolean;
  timeoutMs?: number;
}

/**
 * Connects a local Agent-Net Endpoint to a stateless `rax relay` server over WebSocket.
 * Maps each remote peer X25519 public key to an `Endpoint.createLink()` virtual path (cost=1),
 * allowing transparent E2EE traffic and seamless upgrade to direct UDP (cost=0) via `Connection.probe`.
 */
export class RelayClient extends EventEmitter {
  private ws: WebSocket | null = null;
  private readonly links = new Map<string, Link>();
  private readonly linkCost: number;
  private closed = false;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  observedIp = '';

  constructor(private readonly options: RelayClientOptions) {
    super();
    this.linkCost = options.linkCost ?? 1;
  }

  get connected(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  async connect(): Promise<{ observedIp: string }> {
    const timeoutMs = this.options.timeoutMs ?? 8_000;
    const normalizedUrl = this.options.relayUrl.replace(/^http:\/\//, 'ws://').replace(/^https:\/\//, 'wss://');

    return new Promise<{ observedIp: string }>((resolve, reject) => {
      if (this.closed) {
        reject(new Error('relay client is closed'));
        return;
      }

      const ws = new WebSocket(normalizedUrl);
      ws.binaryType = 'arraybuffer';
      this.ws = ws;
      let registered = false;

      const timer = setTimeout(() => {
        if (!registered) {
          try {
            ws.close();
          } catch {
            /* ignore */
          }
          reject(new Error(`relay registration timed out (${normalizedUrl})`));
        }
      }, timeoutMs);

      ws.onmessage = (ev) => {
        if (typeof ev.data === 'string') {
          let msg: { type?: string; nonce?: string; observedIp?: string; message?: string };
          try {
            msg = JSON.parse(ev.data) as typeof msg;
          } catch {
            return;
          }
          if (msg.type === 'challenge' && typeof msg.nonce === 'string') {
            const toSign = relayRegisterMessage(msg.nonce, this.options.identity.x25519PublicKeyB64);
            const sig = sign(null, toSign, this.options.identity.ed25519PrivateKey);
            ws.send(
              JSON.stringify({
                type: 'register',
                pk: this.options.identity.x25519PublicKeyB64,
                edPk: this.options.identity.ed25519PublicKeyB64,
                sig: encodeB64Url(sig),
              }),
            );
          } else if (msg.type === 'registered') {
            registered = true;
            clearTimeout(timer);
            this.observedIp = msg.observedIp ?? '';
            this.startKeepalive();
            this.emit('connected', { observedIp: this.observedIp });
            resolve({ observedIp: this.observedIp });
          } else if (msg.type === 'error' && !registered) {
            clearTimeout(timer);
            reject(new Error(`relay auth error: ${msg.message ?? 'unknown'}`));
          }
          return;
        }

        const bytes =
          ev.data instanceof ArrayBuffer
            ? new Uint8Array(ev.data)
            : ev.data instanceof Uint8Array
              ? ev.data
              : new Uint8Array(ev.data as ArrayBufferLike);
        if (bytes.byteLength <= PUBKEY_LEN) return;

        const srcPk = bytes.subarray(0, PUBKEY_LEN);
        const datagram = bytes.subarray(PUBKEY_LEN);
        const link = this.getOrCreateLink(srcPk);
        link.deliver(datagram);
      };

      ws.onerror = () => {
        if (!registered) {
          clearTimeout(timer);
          reject(new Error(`failed to connect to relay ${normalizedUrl}`));
        }
      };

      ws.onclose = () => {
        this.stopKeepalive();
        if (this.ws === ws) this.ws = null;
        if (!registered) {
          clearTimeout(timer);
          reject(new Error(`relay connection closed before registration (${normalizedUrl})`));
          return;
        }
        this.emit('disconnected');
        if (!this.closed && this.options.autoReconnect) {
          this.scheduleReconnect();
        }
      };
    });
  }

  getOrCreateLink(remotePublicKey: Uint8Array): Link {
    const pkCopy = new Uint8Array(remotePublicKey.subarray(0, PUBKEY_LEN));
    const pkHex = Buffer.from(pkCopy).toString('hex');
    const existing = this.links.get(pkHex);
    if (existing && !existing.closed) return existing;

    const link = this.options.endpoint.createLink((datagram) => {
      if (this.closed || !this.ws || this.ws.readyState !== WebSocket.OPEN) return;
      const frame = new Uint8Array(PUBKEY_LEN + datagram.byteLength);
      frame.set(pkCopy, 0);
      frame.set(datagram, PUBKEY_LEN);
      try {
        this.ws.send(frame);
      } catch {
        /* drop datagram; Agent-Net reliable layer retransmits */
      }
    }, this.linkCost);

    this.links.set(pkHex, link);
    return link;
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stopKeepalive();
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    for (const link of this.links.values()) {
      link.close();
    }
    this.links.clear();
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        /* ignore */
      }
      this.ws = null;
    }
  }

  private startKeepalive(): void {
    this.stopKeepalive();
    this.pingTimer = setInterval(() => {
      if (this.ws && this.ws.readyState === WebSocket.OPEN) {
        try {
          this.ws.send(JSON.stringify({ type: 'ping' }));
        } catch {
          /* ignore */
        }
      }
    }, 25_000);
    this.pingTimer.unref?.();
  }

  private stopKeepalive(): void {
    if (this.pingTimer) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private scheduleReconnect(): void {
    if (this.closed || this.reconnectTimer) return;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.closed) return;
      void this.connect().catch(() => {
        if (!this.closed) this.scheduleReconnect();
      });
    }, 2_000);
    this.reconnectTimer.unref?.();
  }
}
