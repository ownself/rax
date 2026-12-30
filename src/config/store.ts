import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  type KeyObject,
} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { resolveRaxPaths, type RaxPaths } from './paths.ts';

const X25519_PUBLIC_KEY_LEN = 32;
const ED25519_PUBLIC_KEY_LEN = 32;

export interface StoredIdentity {
  version: 1;
  deviceId: string;
  name: string;
  x25519PrivateKeyPkcs8: string;
  x25519PublicKey: string;
  ed25519PrivateKeyPkcs8: string;
  ed25519PublicKey: string;
  createdAt: string;
}

export interface LoadedIdentity {
  deviceId: string;
  name: string;
  x25519PrivateKey: KeyObject;
  x25519PublicKey: Uint8Array;
  x25519PublicKeyB64: string;
  ed25519PrivateKey: KeyObject;
  ed25519PublicKey: Uint8Array;
  ed25519PublicKeyB64: string;
  createdAt: string;
}

export interface AuthorizedPeer {
  publicKey: string; // base64url 32-byte X25519 public key
  deviceId: string;
  name: string;
  addedAt: string;
  lastSeenAt?: string;
}

export interface PairedHost {
  alias: string;
  publicKey: string; // base64url 32-byte X25519 public key
  deviceId: string;
  address?: string;
  port?: number;
  relayUrl?: string;
  hostName?: string;
  meshId?: string;
  meshName?: string;
  pairedAt: string;
}

export interface PairingTicketRecord {
  id: string;
  tokenHash: string; // sha256 hex of raw token
  expiresAt: number; // unix ms
  createdAt: string;
}

export interface HostRuntimeState {
  listenAddress: string;
  listenPort: number;
  publicAddress?: string;
  relayUrl?: string;
  name: string;
  pid: number;
  updatedAt: string;
}

export function deviceIdFromPublicKey(publicKey: Uint8Array): string {
  return createHash('sha256').update(publicKey).digest('hex').slice(0, 16);
}

export function encodeB64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

export function decodeB64Url(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, 'base64url'));
}

export function sha256Hex(input: string | Uint8Array): string {
  return createHash('sha256').update(input).digest('hex');
}

function ensureDir(dir: string): void {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

function atomicWriteJson(filePath: string, data: unknown, mode = 0o600): void {
  ensureDir(path.dirname(filePath));
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, { mode });
  fs.renameSync(tmpPath, filePath);
}

function readJsonFile<T>(filePath: string, fallback: T): T {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    return JSON.parse(raw) as T;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return fallback;
    throw err;
  }
}

export class RaxStore {
  readonly paths: RaxPaths;

  constructor(homeOverride?: string) {
    this.paths = resolveRaxPaths(homeOverride);
  }

  loadOrCreateIdentity(defaultName?: string): LoadedIdentity {
    const existing = readJsonFile<StoredIdentity | null>(this.paths.identityFile, null);
    if (existing) {
      const x25519PrivateKey = createPrivateKey({
        key: Buffer.from(existing.x25519PrivateKeyPkcs8, 'base64url'),
        format: 'der',
        type: 'pkcs8',
      });
      const ed25519PrivateKey = createPrivateKey({
        key: Buffer.from(existing.ed25519PrivateKeyPkcs8, 'base64url'),
        format: 'der',
        type: 'pkcs8',
      });
      const x25519PublicKey = decodeB64Url(existing.x25519PublicKey);
      const ed25519PublicKey = decodeB64Url(existing.ed25519PublicKey);
      return {
        deviceId: existing.deviceId,
        name: existing.name,
        x25519PrivateKey,
        x25519PublicKey,
        x25519PublicKeyB64: existing.x25519PublicKey,
        ed25519PrivateKey,
        ed25519PublicKey,
        ed25519PublicKeyB64: existing.ed25519PublicKey,
        createdAt: existing.createdAt,
      };
    }

    const x25519 = generateKeyPairSync('x25519');
    const ed25519 = generateKeyPairSync('ed25519');

    const x25519PrivDer = x25519.privateKey.export({ format: 'der', type: 'pkcs8' });
    const x25519PubDer = createPublicKey(x25519.privateKey).export({ format: 'der', type: 'spki' });
    const x25519PubRaw = new Uint8Array(x25519PubDer.subarray(x25519PubDer.length - X25519_PUBLIC_KEY_LEN));

    const ed25519PrivDer = ed25519.privateKey.export({ format: 'der', type: 'pkcs8' });
    const ed25519PubDer = createPublicKey(ed25519.privateKey).export({ format: 'der', type: 'spki' });
    const ed25519PubRaw = new Uint8Array(ed25519PubDer.subarray(ed25519PubDer.length - ED25519_PUBLIC_KEY_LEN));

    const stored: StoredIdentity = {
      version: 1,
      deviceId: deviceIdFromPublicKey(x25519PubRaw),
      name: defaultName ?? os.hostname(),
      x25519PrivateKeyPkcs8: encodeB64Url(x25519PrivDer),
      x25519PublicKey: encodeB64Url(x25519PubRaw),
      ed25519PrivateKeyPkcs8: encodeB64Url(ed25519PrivDer),
      ed25519PublicKey: encodeB64Url(ed25519PubRaw),
      createdAt: new Date().toISOString(),
    };
    atomicWriteJson(this.paths.identityFile, stored, 0o600);

    return {
      deviceId: stored.deviceId,
      name: stored.name,
      x25519PrivateKey: x25519.privateKey,
      x25519PublicKey: x25519PubRaw,
      x25519PublicKeyB64: stored.x25519PublicKey,
      ed25519PrivateKey: ed25519.privateKey,
      ed25519PublicKey: ed25519PubRaw,
      ed25519PublicKeyB64: stored.ed25519PublicKey,
      createdAt: stored.createdAt,
    };
  }

  // ---- Authorized Peers (Host side) ----

  listAuthorizedPeers(): AuthorizedPeer[] {
    return readJsonFile<AuthorizedPeer[]>(this.paths.authorizedPeersFile, []);
  }

  isPeerAuthorized(publicKeyB64: string): AuthorizedPeer | undefined {
    return this.listAuthorizedPeers().find((p) => p.publicKey === publicKeyB64);
  }

  upsertAuthorizedPeer(peer: AuthorizedPeer): void {
    const peers = this.listAuthorizedPeers().filter((p) => p.publicKey !== peer.publicKey);
    peers.push(peer);
    atomicWriteJson(this.paths.authorizedPeersFile, peers, 0o600);
  }

  touchAuthorizedPeer(publicKeyB64: string): void {
    const peers = this.listAuthorizedPeers();
    const target = peers.find((p) => p.publicKey === publicKeyB64);
    if (!target) return;
    target.lastSeenAt = new Date().toISOString();
    atomicWriteJson(this.paths.authorizedPeersFile, peers, 0o600);
  }

  revokeAuthorizedPeer(query: string): AuthorizedPeer[] {
    const peers = this.listAuthorizedPeers();
    const removed: AuthorizedPeer[] = [];
    const remaining: AuthorizedPeer[] = [];
    for (const p of peers) {
      if (p.deviceId === query || p.name === query || p.publicKey === query) {
        removed.push(p);
      } else {
        remaining.push(p);
      }
    }
    if (removed.length > 0) {
      atomicWriteJson(this.paths.authorizedPeersFile, remaining, 0o600);
    }
    return removed;
  }

  // ---- Pairing Tickets (Host side) ----

  listPairingTickets(now = Date.now()): PairingTicketRecord[] {
    return readJsonFile<PairingTicketRecord[]>(this.paths.pairingTicketsFile, []).filter((t) => t.expiresAt > now);
  }

  createPairingTicket(ttlSeconds = 300, now = Date.now()): { rawToken: string; record: PairingTicketRecord } {
    const rawToken = encodeB64Url(randomBytes(24));
    const record: PairingTicketRecord = {
      id: randomBytes(6).toString('hex'),
      tokenHash: sha256Hex(rawToken),
      expiresAt: now + ttlSeconds * 1000,
      createdAt: new Date(now).toISOString(),
    };
    const active = this.listPairingTickets(now);
    active.push(record);
    atomicWriteJson(this.paths.pairingTicketsFile, active, 0o600);
    return { rawToken, record };
  }

  consumePairingTicket(rawToken: string, now = Date.now()): boolean {
    const hash = sha256Hex(rawToken);
    const active = this.listPairingTickets(now);
    const idx = active.findIndex((t) => t.tokenHash === hash && t.expiresAt > now);
    if (idx < 0) return false;
    active.splice(idx, 1);
    atomicWriteJson(this.paths.pairingTicketsFile, active, 0o600);
    return true;
  }

  // ---- Paired Hosts (Client side) ----

  listHosts(): PairedHost[] {
    return readJsonFile<PairedHost[]>(this.paths.hostsFile, []);
  }

  getHost(alias: string): PairedHost | undefined {
    return this.listHosts().find((h) => h.alias === alias || h.deviceId === alias);
  }

  upsertHost(host: PairedHost): void {
    const hosts = this.listHosts().filter((h) => h.alias !== host.alias);
    hosts.push(host);
    atomicWriteJson(this.paths.hostsFile, hosts, 0o600);
  }

  removeHost(aliasOrDeviceId: string): boolean {
    const hosts = this.listHosts();
    const next = hosts.filter((h) => h.alias !== aliasOrDeviceId && h.deviceId !== aliasOrDeviceId);
    if (next.length === hosts.length) return false;
    atomicWriteJson(this.paths.hostsFile, next, 0o600);
    return true;
  }

  removeHostsByMesh(meshId: string): number {
    const hosts = this.listHosts();
    const next = hosts.filter((h) => h.meshId !== meshId);
    const removed = hosts.length - next.length;
    if (removed > 0) {
      atomicWriteJson(this.paths.hostsFile, next, 0o600);
    }
    return removed;
  }

  clearAllLocalState(options: { keepIdentity?: boolean } = {}): string[] {
    const targets = [
      this.paths.hostsFile,
      this.paths.authorizedPeersFile,
      this.paths.pairingTicketsFile,
      this.paths.hostStateFile,
      path.join(this.paths.home, 'mesh.json'),
      path.join(this.paths.home, 'mesh_invites.json'),
      path.join(this.paths.home, 'ca_root.json'),
      path.join(this.paths.home, 'ca_roots.json'),
      ...(options.keepIdentity ? [] : [this.paths.identityFile]),
    ];
    const removed: string[] = [];
    for (const file of targets) {
      try {
        if (fs.existsSync(file)) {
          fs.unlinkSync(file);
          removed.push(path.basename(file));
        }
      } catch {
        /* ignore unlink errors */
      }
    }
    return removed;
  }

  // ---- Host runtime state (helps `rax host pair` infer active public addr/port) ----

  saveHostState(state: HostRuntimeState): void {
    atomicWriteJson(this.paths.hostStateFile, state, 0o600);
  }

  loadHostState(): HostRuntimeState | null {
    return readJsonFile<HostRuntimeState | null>(this.paths.hostStateFile, null);
  }
}
