import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { parseHostPort } from '../host/pairing.ts';
import {
  decodeB64Url,
  deviceIdFromPublicKey,
  encodeB64Url,
  sha256Hex,
  type LoadedIdentity,
  type PairedHost,
  type RaxStore,
} from './store.ts';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export const CERT_URI_PREFIX = 'rax://cert/';
export const JOIN_URI_PREFIX = 'rax://join/';

export type CertRole = 'host' | 'client' | 'both';

export interface DeviceCertificate {
  v: 1;
  id: string; // deviceId = first 16 hex of sha256(pk)
  name: string;
  pk: string; // base64url 32-byte X25519 public key
  role: CertRole;
  iat: number; // unix ms
  exp: number; // unix ms
  rootPk: string; // base64url 32-byte Ed25519 CA root public key
  sig: string; // base64url 64-byte Ed25519 signature
}

export interface MeshHostEntry {
  deviceId: string;
  publicKey: string; // base64url 32-byte X25519
  name: string;
  address?: string;
  port?: number;
  relayUrl?: string;
  addedAt: string;
}

export interface MeshMemberRecord {
  deviceId: string;
  publicKey: string;
  name: string;
  role: CertRole;
  joinedAt: string;
  revokedAt?: string;
}

export interface SignedMeshDirectory {
  v: 1;
  meshId: string; // first 16 hex of sha256(rootPk)
  meshName: string;
  rootPk: string; // base64url 32-byte Ed25519 CA root public key
  version: number;
  updatedAt: number;
  hosts: MeshHostEntry[];
  revokedDeviceIds: string[];
  sig: string; // base64url 64-byte Ed25519 signature
}

export interface MeshCoordinatorInfo {
  deviceId: string;
  publicKey: string;
  name: string;
  address?: string;
  port?: number;
  relayUrl?: string;
}

export interface MeshMembership {
  meshId: string;
  meshName: string;
  rootPk: string;
  role: CertRole;
  isCoordinator: boolean;
  coordinator: MeshCoordinatorInfo;
  certificate?: DeviceCertificate;
  directory?: SignedMeshDirectory;
  members?: MeshMemberRecord[]; // populated on coordinator
  joinedAt: string;
}

export interface MeshInviteTicket {
  id: string;
  meshId: string;
  tokenHash: string;
  role: CertRole;
  name?: string;
  certDays: number;
  expiresAt: number;
  createdAt: string;
}

export interface MeshInviteBundle {
  v: 1;
  meshId: string;
  meshName: string;
  rootPk: string;
  coordPk: string; // coordinator X25519 public key
  addr?: string; // host:port
  relay?: string; // ws:// or wss:// relay URL
  tok: string; // one-time token
  role: CertRole;
  name?: string;
  exp: number;
}

export interface CaRootFile {
  version: 1;
  meshId?: string;
  name: string;
  rootPrivateKeyPkcs8: string;
  rootPublicKey: string;
  createdAt: string;
}

export interface MeshTrustConfig {
  version: 1;
  trustedRoots: Array<{ rootPk: string; name?: string; addedAt: string }>;
  certificate?: DeviceCertificate; // legacy single-cert slot (kept for backwards compatibility)
  revokedDeviceIds: string[];
  meshes?: MeshMembership[];
}

function caRootPath(store: RaxStore): string {
  return path.join(store.paths.home, 'ca_root.json');
}

function caRootsPath(store: RaxStore): string {
  return path.join(store.paths.home, 'ca_roots.json');
}

function meshConfigPath(store: RaxStore): string {
  return path.join(store.paths.home, 'mesh.json');
}

function meshInvitesPath(store: RaxStore): string {
  return path.join(store.paths.home, 'mesh_invites.json');
}

function atomicWrite(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, filePath);
}

function readJson<T>(filePath: string, fallback: T): T {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return fallback;
    throw err;
  }
}

export function meshIdFromRootPk(rootPkB64: string): string {
  return deviceIdFromPublicKey(decodeB64Url(rootPkB64));
}

export function certSigningPayload(cert: Omit<DeviceCertificate, 'sig'>): Buffer {
  return Buffer.from(
    `rax-cert-v1:${cert.v}:${cert.id}:${cert.name}:${cert.pk}:${cert.role}:${cert.iat}:${cert.exp}:${cert.rootPk}`,
    'utf8',
  );
}

export function directorySigningPayload(dir: Omit<SignedMeshDirectory, 'sig'>): Buffer {
  const canonicalHosts = [...dir.hosts]
    .sort((a, b) => a.deviceId.localeCompare(b.deviceId))
    .map((h) => ({
      deviceId: h.deviceId,
      publicKey: h.publicKey,
      name: h.name,
      ...(h.address ? { address: h.address } : {}),
      ...(h.port !== undefined ? { port: h.port } : {}),
      ...(h.relayUrl ? { relayUrl: h.relayUrl } : {}),
      addedAt: h.addedAt,
    }));
  const canonicalRevoked = [...new Set(dir.revokedDeviceIds)].sort();
  return Buffer.from(
    `rax-mesh-dir-v1:${JSON.stringify({
      v: dir.v,
      meshId: dir.meshId,
      meshName: dir.meshName,
      rootPk: dir.rootPk,
      version: dir.version,
      updatedAt: dir.updatedAt,
      hosts: canonicalHosts,
      revokedDeviceIds: canonicalRevoked,
    })}`,
    'utf8',
  );
}

export function encodeCertUri(cert: DeviceCertificate): string {
  return `${CERT_URI_PREFIX}${encodeB64Url(Buffer.from(JSON.stringify(cert), 'utf8'))}`;
}

export function decodeCertUri(uri: string): DeviceCertificate {
  const trimmed = uri.trim();
  if (!trimmed.startsWith(CERT_URI_PREFIX)) {
    throw new Error(`certificate URI must start with "${CERT_URI_PREFIX}"`);
  }
  const parsed = JSON.parse(
    Buffer.from(decodeB64Url(trimmed.slice(CERT_URI_PREFIX.length))).toString('utf8'),
  ) as Partial<DeviceCertificate>;
  if (
    parsed.v !== 1 ||
    typeof parsed.id !== 'string' ||
    typeof parsed.name !== 'string' ||
    typeof parsed.pk !== 'string' ||
    (parsed.role !== 'host' && parsed.role !== 'client' && parsed.role !== 'both') ||
    typeof parsed.iat !== 'number' ||
    typeof parsed.exp !== 'number' ||
    typeof parsed.rootPk !== 'string' ||
    typeof parsed.sig !== 'string'
  ) {
    throw new Error('malformed DeviceCertificate fields');
  }
  return parsed as DeviceCertificate;
}

export function encodeMeshInviteUri(bundle: MeshInviteBundle): string {
  return `${JOIN_URI_PREFIX}${encodeB64Url(Buffer.from(JSON.stringify(bundle), 'utf8'))}`;
}

export function decodeMeshInviteUri(uri: string): MeshInviteBundle {
  const trimmed = uri.trim();
  if (!trimmed.startsWith(JOIN_URI_PREFIX)) {
    throw new Error(`mesh invite URI must start with "${JOIN_URI_PREFIX}"`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(decodeB64Url(trimmed.slice(JOIN_URI_PREFIX.length))).toString('utf8'));
  } catch {
    throw new Error('malformed mesh invite URI payload');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('invalid mesh invite object');
  }
  const b = parsed as Partial<MeshInviteBundle>;
  if (
    b.v !== 1 ||
    typeof b.meshId !== 'string' ||
    typeof b.meshName !== 'string' ||
    typeof b.rootPk !== 'string' ||
    typeof b.coordPk !== 'string' ||
    typeof b.tok !== 'string' ||
    typeof b.exp !== 'number' ||
    (b.role !== 'host' && b.role !== 'client' && b.role !== 'both')
  ) {
    throw new Error('incomplete mesh invite URI fields');
  }
  const hasAddr = typeof b.addr === 'string' && b.addr.trim().length > 0;
  const hasRelay = typeof b.relay === 'string' && b.relay.trim().length > 0;
  if (!hasAddr && !hasRelay) {
    throw new Error('mesh invite URI must specify at least addr or relay');
  }
  if (decodeB64Url(b.rootPk).byteLength !== 32) {
    throw new Error('invalid CA root public key in mesh invite URI');
  }
  if (decodeB64Url(b.coordPk).byteLength !== 32) {
    throw new Error('invalid coordinator public key in mesh invite URI');
  }
  if (hasAddr) parseHostPort(b.addr!);
  return {
    v: 1,
    meshId: b.meshId,
    meshName: b.meshName,
    rootPk: b.rootPk,
    coordPk: b.coordPk,
    ...(hasAddr ? { addr: b.addr!.trim() } : {}),
    ...(hasRelay ? { relay: b.relay!.trim() } : {}),
    tok: b.tok,
    role: b.role,
    ...(typeof b.name === 'string' && b.name ? { name: b.name } : {}),
    exp: b.exp,
  };
}

export function loadMeshConfig(store: RaxStore): MeshTrustConfig {
  const cfg = readJson<MeshTrustConfig>(meshConfigPath(store), {
    version: 1,
    trustedRoots: [],
    revokedDeviceIds: [],
    meshes: [],
  });
  if (!Array.isArray(cfg.trustedRoots)) cfg.trustedRoots = [];
  if (!Array.isArray(cfg.revokedDeviceIds)) cfg.revokedDeviceIds = [];
  if (!Array.isArray(cfg.meshes)) cfg.meshes = [];
  return cfg;
}

export function saveMeshConfig(store: RaxStore, cfg: MeshTrustConfig): void {
  atomicWrite(meshConfigPath(store), cfg);
}

export function loadCaRoots(store: RaxStore): CaRootFile[] {
  const list = readJson<CaRootFile[]>(caRootsPath(store), []);
  const legacy = readJson<CaRootFile | null>(caRootPath(store), null);
  const byPk = new Map<string, CaRootFile>();
  if (legacy) {
    const meshId = legacy.meshId ?? meshIdFromRootPk(legacy.rootPublicKey);
    byPk.set(legacy.rootPublicKey, { ...legacy, meshId });
  }
  for (const r of list) {
    const meshId = r.meshId ?? meshIdFromRootPk(r.rootPublicKey);
    byPk.set(r.rootPublicKey, { ...r, meshId });
  }
  return [...byPk.values()];
}

function saveCaRootRecord(store: RaxStore, root: CaRootFile): void {
  const withId: CaRootFile = { ...root, meshId: root.meshId ?? meshIdFromRootPk(root.rootPublicKey) };
  const all = loadCaRoots(store).filter((r) => r.rootPublicKey !== withId.rootPublicKey);
  all.push(withId);
  atomicWrite(caRootsPath(store), all);
  if (!readJson<CaRootFile | null>(caRootPath(store), null)) {
    atomicWrite(caRootPath(store), withId);
  }
}

export function findCaRoot(store: RaxStore, query?: string): CaRootFile | null {
  const all = loadCaRoots(store);
  if (all.length === 0) return null;
  if (!query) return all.length === 1 ? all[0]! : loadCaRoot(store);
  return all.find((r) => r.meshId === query || r.name === query || r.rootPublicKey === query) ?? null;
}

function createFreshCaRoot(store: RaxStore, name: string): CaRootFile {
  const { privateKey } = generateKeyPairSync('ed25519');
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pubDer = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const pubRaw = new Uint8Array(pubDer.subarray(pubDer.length - 32));
  const rootPublicKey = encodeB64Url(pubRaw);
  const root: CaRootFile = {
    version: 1,
    meshId: deviceIdFromPublicKey(pubRaw),
    name,
    rootPrivateKeyPkcs8: encodeB64Url(privDer),
    rootPublicKey,
    createdAt: new Date().toISOString(),
  };
  saveCaRootRecord(store, root);
  trustCaRoot(store, root.rootPublicKey, name);
  return root;
}

export function initCaRoot(store: RaxStore, name = 'rax-mesh'): CaRootFile {
  const existing = readJson<CaRootFile | null>(caRootPath(store), null);
  if (existing) {
    return { ...existing, meshId: existing.meshId ?? meshIdFromRootPk(existing.rootPublicKey) };
  }
  return createFreshCaRoot(store, name);
}

export function loadCaRoot(store: RaxStore): CaRootFile | null {
  const legacy = readJson<CaRootFile | null>(caRootPath(store), null);
  if (legacy) return { ...legacy, meshId: legacy.meshId ?? meshIdFromRootPk(legacy.rootPublicKey) };
  const all = loadCaRoots(store);
  return all[0] ?? null;
}

export function trustCaRoot(store: RaxStore, rootPk: string, name?: string): MeshTrustConfig {
  if (decodeB64Url(rootPk).byteLength !== 32) {
    throw new Error('invalid CA root public key (expected 32-byte base64url Ed25519 key)');
  }
  const cfg = loadMeshConfig(store);
  if (!cfg.trustedRoots.some((r) => r.rootPk === rootPk)) {
    cfg.trustedRoots.push({ rootPk, ...(name ? { name } : {}), addedAt: new Date().toISOString() });
    saveMeshConfig(store, cfg);
  }
  return cfg;
}

function signWithCaRoot(root: CaRootFile, payload: Buffer): string {
  const privKey = createPrivateKey({
    key: Buffer.from(root.rootPrivateKeyPkcs8, 'base64url'),
    format: 'der',
    type: 'pkcs8',
  });
  return encodeB64Url(sign(null, payload, privKey));
}

export function signMeshDirectory(
  root: CaRootFile,
  unsigned: Omit<SignedMeshDirectory, 'sig'>,
): SignedMeshDirectory {
  const sig = signWithCaRoot(root, directorySigningPayload(unsigned));
  return { ...unsigned, sig };
}

export function verifySignedMeshDirectory(
  dir: SignedMeshDirectory,
  expectedRootPk: string,
): { ok: boolean; reason?: string } {
  if (dir.v !== 1) return { ok: false, reason: 'unsupported directory version' };
  if (dir.rootPk !== expectedRootPk) return { ok: false, reason: 'directory rootPk mismatch' };
  if (dir.meshId !== meshIdFromRootPk(dir.rootPk)) return { ok: false, reason: 'directory meshId mismatch' };
  try {
    const rootRaw = decodeB64Url(dir.rootPk);
    const sigBytes = decodeB64Url(dir.sig);
    if (rootRaw.byteLength !== 32 || sigBytes.byteLength !== 64) {
      return { ok: false, reason: 'malformed directory key or signature' };
    }
    const rootKeyObj = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rootRaw)]),
      format: 'der',
      type: 'spki',
    });
    const { sig: _sig, ...unsigned } = dir;
    const valid = verify(null, directorySigningPayload(unsigned), rootKeyObj, Buffer.from(sigBytes));
    return valid ? { ok: true } : { ok: false, reason: 'invalid directory CA signature' };
  } catch {
    return { ok: false, reason: 'directory signature verification error' };
  }
}

function signDeviceCertWithRoot(
  root: CaRootFile,
  options: { publicKeyB64: string; name: string; role?: CertRole; days?: number },
): DeviceCertificate {
  const pkBytes = decodeB64Url(options.publicKeyB64);
  if (pkBytes.byteLength !== 32) throw new Error('invalid device X25519 public key');

  const now = Date.now();
  const days = options.days ?? 90;
  const unsigned: Omit<DeviceCertificate, 'sig'> = {
    v: 1,
    id: deviceIdFromPublicKey(pkBytes),
    name: options.name.trim() || deviceIdFromPublicKey(pkBytes),
    pk: options.publicKeyB64,
    role: options.role ?? 'both',
    iat: now,
    exp: now + days * 24 * 60 * 60 * 1000,
    rootPk: root.rootPublicKey,
  };
  const sig = signWithCaRoot(root, certSigningPayload(unsigned));
  return { ...unsigned, sig };
}

export function issueDeviceCertificate(
  store: RaxStore,
  options: { publicKeyB64: string; name: string; role?: CertRole; days?: number; meshQuery?: string },
): { cert: DeviceCertificate; uri: string } {
  const root = findCaRoot(store, options.meshQuery);
  if (!root) throw new Error('CA root not initialized on this machine; run `rax mesh init` (or `rax ca init`) first');
  const cert = signDeviceCertWithRoot(root, options);
  return { cert, uri: encodeCertUri(cert) };
}

export function installDeviceCertificate(store: RaxStore, uriOrCert: string | DeviceCertificate): DeviceCertificate {
  const cert = typeof uriOrCert === 'string' ? decodeCertUri(uriOrCert) : uriOrCert;
  const id = store.loadOrCreateIdentity();
  if (cert.pk !== id.x25519PublicKeyB64) {
    throw new Error(`certificate public key (${cert.id}) does not match local device identity (${id.deviceId})`);
  }
  const cfg = loadMeshConfig(store);
  cfg.certificate = cert;
  if (!cfg.trustedRoots.some((r) => r.rootPk === cert.rootPk)) {
    cfg.trustedRoots.push({ rootPk: cert.rootPk, addedAt: new Date().toISOString() });
  }
  saveMeshConfig(store, cfg);
  return cert;
}

export function revokeMeshDevice(store: RaxStore, deviceId: string): MeshTrustConfig {
  const cfg = loadMeshConfig(store);
  if (!cfg.revokedDeviceIds.includes(deviceId)) {
    cfg.revokedDeviceIds.push(deviceId);
    saveMeshConfig(store, cfg);
  }
  return cfg;
}

export function isDeviceRevokedForRoot(cfg: MeshTrustConfig, rootPk: string, deviceId: string): boolean {
  if (cfg.revokedDeviceIds.includes(deviceId)) return true;
  const membership = (cfg.meshes ?? []).find((m) => m.rootPk === rootPk);
  if (membership?.directory?.revokedDeviceIds.includes(deviceId)) return true;
  return false;
}

export function verifyDeviceCertificate(
  cert: DeviceCertificate,
  peerPublicKeyBytes: Uint8Array,
  meshConfig: MeshTrustConfig,
  requiredRole: 'host' | 'client',
  now = Date.now(),
): { ok: boolean; reason?: string } {
  if (cert.v !== 1) return { ok: false, reason: 'unsupported cert version' };
  const peerPkB64 = encodeB64Url(peerPublicKeyBytes);
  const peerDeviceId = deviceIdFromPublicKey(peerPublicKeyBytes);

  if (cert.pk !== peerPkB64 || cert.id !== peerDeviceId) {
    return { ok: false, reason: 'cert public key mismatch' };
  }
  if (cert.role !== 'both' && cert.role !== requiredRole) {
    return { ok: false, reason: `cert role "${cert.role}" does not allow "${requiredRole}"` };
  }
  if (now < cert.iat - 60_000 || now > cert.exp) {
    return { ok: false, reason: 'cert expired or not yet valid' };
  }
  if (isDeviceRevokedForRoot(meshConfig, cert.rootPk, cert.id)) {
    return { ok: false, reason: 'cert device is revoked' };
  }
  if (!meshConfig.trustedRoots.some((r) => r.rootPk === cert.rootPk)) {
    return { ok: false, reason: 'untrusted CA root' };
  }

  try {
    const rootRaw = decodeB64Url(cert.rootPk);
    const sigBytes = decodeB64Url(cert.sig);
    if (rootRaw.byteLength !== 32 || sigBytes.byteLength !== 64) {
      return { ok: false, reason: 'malformed root key or signature' };
    }
    const rootKeyObj = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(rootRaw)]),
      format: 'der',
      type: 'spki',
    });
    const { sig: _sig, ...unsigned } = cert;
    const valid = verify(null, certSigningPayload(unsigned), rootKeyObj, Buffer.from(sigBytes));
    return valid ? { ok: true } : { ok: false, reason: 'invalid CA signature' };
  } catch {
    return { ok: false, reason: 'CA verification error' };
  }
}

// ---- Option A: Online Multi-Mesh Management ----

export function listMeshMemberships(store: RaxStore): MeshMembership[] {
  return loadMeshConfig(store).meshes ?? [];
}

export function findMeshMembership(store: RaxStore, query?: string): MeshMembership | null {
  const meshes = listMeshMemberships(store);
  if (meshes.length === 0) return null;
  if (!query) return meshes.length === 1 ? meshes[0]! : null;
  return meshes.find((m) => m.meshId === query || m.meshName === query || m.rootPk === query) ?? null;
}

export function upsertMeshMembership(store: RaxStore, membership: MeshMembership): void {
  const cfg = loadMeshConfig(store);
  const next = (cfg.meshes ?? []).filter((m) => m.meshId !== membership.meshId);
  next.push(membership);
  cfg.meshes = next;
  if (!cfg.trustedRoots.some((r) => r.rootPk === membership.rootPk)) {
    cfg.trustedRoots.push({
      rootPk: membership.rootPk,
      name: membership.meshName,
      addedAt: new Date().toISOString(),
    });
  }
  saveMeshConfig(store, cfg);
}

export function removeMeshMembership(
  store: RaxStore,
  query: string,
): { removed: MeshMembership | null; removedHosts: number } {
  const cfg = loadMeshConfig(store);
  const target = (cfg.meshes ?? []).find(
    (m) => m.meshId === query || m.meshName === query || m.rootPk === query,
  );
  if (!target) return { removed: null, removedHosts: 0 };

  cfg.meshes = (cfg.meshes ?? []).filter((m) => m.meshId !== target.meshId);
  cfg.trustedRoots = cfg.trustedRoots.filter((r) => r.rootPk !== target.rootPk);
  if (cfg.certificate?.rootPk === target.rootPk) {
    delete cfg.certificate;
  }
  saveMeshConfig(store, cfg);

  // Also remove local CA root private key if we were coordinator for this mesh
  const roots = loadCaRoots(store).filter((r) => r.rootPublicKey !== target.rootPk);
  if (roots.length > 0) {
    atomicWrite(caRootsPath(store), roots);
  } else {
    try {
      if (fs.existsSync(caRootsPath(store))) fs.unlinkSync(caRootsPath(store));
    } catch {
      /* ignore */
    }
  }
  const legacyRoot = readJson<CaRootFile | null>(caRootPath(store), null);
  if (legacyRoot?.rootPublicKey === target.rootPk) {
    try {
      fs.unlinkSync(caRootPath(store));
    } catch {
      /* ignore */
    }
  }

  const removedHosts = store.removeHostsByMesh(target.meshId);
  return { removed: target, removedHosts };
}

export function initMesh(
  store: RaxStore,
  options: {
    name?: string;
    coordinatorName?: string;
    address?: string;
    port?: number;
    relayUrl?: string;
  } = {},
): MeshMembership {
  const meshName = (options.name ?? 'default').trim() || 'default';
  const existing = listMeshMemberships(store).find((m) => m.meshName === meshName && m.isCoordinator);
  if (existing) {
    // Update coordinator endpoint if freshly supplied
    let changed = false;
    if (options.address && options.port !== undefined) {
      if (existing.coordinator.address !== options.address || existing.coordinator.port !== options.port) {
        existing.coordinator.address = options.address;
        existing.coordinator.port = options.port;
        changed = true;
      }
    }
    if (options.relayUrl && existing.coordinator.relayUrl !== options.relayUrl) {
      existing.coordinator.relayUrl = options.relayUrl;
      changed = true;
    }
    if (changed) {
      const root = findCaRoot(store, existing.meshId);
      if (root && existing.directory) {
        const selfHost = existing.directory.hosts.find((h) => h.deviceId === existing.coordinator.deviceId);
        if (selfHost) {
          if (existing.coordinator.address) selfHost.address = existing.coordinator.address;
          if (existing.coordinator.port !== undefined) selfHost.port = existing.coordinator.port;
          if (existing.coordinator.relayUrl) selfHost.relayUrl = existing.coordinator.relayUrl;
        }
        existing.directory = signMeshDirectory(root, {
          ...existing.directory,
          version: existing.directory.version + 1,
          updatedAt: Date.now(),
        });
        upsertMeshMembership(store, existing);
      }
    }
    return existing;
  }

  const identity = store.loadOrCreateIdentity(options.coordinatorName);
  const state = store.loadHostState();
  const coordName = options.coordinatorName ?? state?.name ?? identity.name;
  let address = options.address;
  let port = options.port;
  let relayUrl = options.relayUrl ?? state?.relayUrl;

  if (!address && state?.publicAddress) {
    const parsed = parseHostPort(state.publicAddress, state.listenPort || 19765);
    address = parsed.address;
    port = parsed.port;
  } else if (!address && state && state.listenPort > 0) {
    address = state.listenAddress === '0.0.0.0' ? '127.0.0.1' : state.listenAddress;
    port = state.listenPort;
  }

  const root = createFreshCaRoot(store, meshName);
  const meshId = root.meshId!;
  const nowIso = new Date().toISOString();

  const selfCert = signDeviceCertWithRoot(root, {
    publicKeyB64: identity.x25519PublicKeyB64,
    name: coordName,
    role: 'both',
    days: 365,
  });

  const hosts: MeshHostEntry[] = [
    {
      deviceId: identity.deviceId,
      publicKey: identity.x25519PublicKeyB64,
      name: coordName,
      ...(address && port !== undefined ? { address, port } : {}),
      ...(relayUrl ? { relayUrl } : {}),
      addedAt: nowIso,
    },
  ];

  const directory = signMeshDirectory(root, {
    v: 1,
    meshId,
    meshName,
    rootPk: root.rootPublicKey,
    version: 1,
    updatedAt: Date.now(),
    hosts,
    revokedDeviceIds: [],
  });

  const membership: MeshMembership = {
    meshId,
    meshName,
    rootPk: root.rootPublicKey,
    role: 'both',
    isCoordinator: true,
    coordinator: {
      deviceId: identity.deviceId,
      publicKey: identity.x25519PublicKeyB64,
      name: coordName,
      ...(address && port !== undefined ? { address, port } : {}),
      ...(relayUrl ? { relayUrl } : {}),
    },
    certificate: selfCert,
    directory,
    members: [
      {
        deviceId: identity.deviceId,
        publicKey: identity.x25519PublicKeyB64,
        name: coordName,
        role: 'both',
        joinedAt: nowIso,
      },
    ],
    joinedAt: nowIso,
  };

  upsertMeshMembership(store, membership);
  return membership;
}

export function listMeshInviteTickets(store: RaxStore, now = Date.now()): MeshInviteTicket[] {
  return readJson<MeshInviteTicket[]>(meshInvitesPath(store), []).filter((t) => t.expiresAt > now);
}

export function createMeshInvite(
  store: RaxStore,
  options: {
    meshQuery?: string;
    role?: CertRole;
    name?: string;
    ttlSeconds?: number;
    certDays?: number;
    publicAddrOverride?: string;
    relayUrlOverride?: string;
  } = {},
): { uri: string; expiresAt: number; mesh: MeshMembership } {
  const coordinators = listMeshMemberships(store).filter((m) => m.isCoordinator);
  const mesh = options.meshQuery
    ? coordinators.find((m) => m.meshId === options.meshQuery || m.meshName === options.meshQuery)
    : coordinators.length === 1
      ? coordinators[0]
      : undefined;

  if (!mesh) {
    if (coordinators.length === 0) {
      throw new Error('no Mesh coordinator initialized on this machine; run `rax mesh init` first');
    }
    throw new Error(
      `multiple Meshes found (${coordinators.map((m) => m.meshName).join(', ')}); specify --mesh <name>`,
    );
  }

  const state = store.loadHostState();
  let addr = options.publicAddrOverride;
  if (!addr && mesh.coordinator.address && mesh.coordinator.port !== undefined) {
    addr = mesh.coordinator.address.includes(':')
      ? `[${mesh.coordinator.address}]:${mesh.coordinator.port}`
      : `${mesh.coordinator.address}:${mesh.coordinator.port}`;
  }
  if (!addr && state?.publicAddress) {
    addr = state.publicAddress;
  }
  if (!addr && state && state.listenPort > 0) {
    const h = state.listenAddress === '0.0.0.0' ? '127.0.0.1' : state.listenAddress;
    addr = `${h}:${state.listenPort}`;
  }
  const relay = options.relayUrlOverride ?? mesh.coordinator.relayUrl ?? state?.relayUrl;
  if (!addr && !relay) {
    throw new Error('cannot determine coordinator address or relay; pass --public-addr <host:port> or --relay <ws://...>');
  }
  if (addr) parseHostPort(addr);

  const now = Date.now();
  const ttlSeconds = options.ttlSeconds ?? 600;
  const role: CertRole = options.role ?? 'client';
  const rawToken = encodeB64Url(randomBytes(24));
  const ticket: MeshInviteTicket = {
    id: randomBytes(6).toString('hex'),
    meshId: mesh.meshId,
    tokenHash: sha256Hex(rawToken),
    role,
    ...(options.name ? { name: options.name } : {}),
    certDays: options.certDays ?? 90,
    expiresAt: now + ttlSeconds * 1000,
    createdAt: new Date(now).toISOString(),
  };

  const active = listMeshInviteTickets(store, now);
  active.push(ticket);
  atomicWrite(meshInvitesPath(store), active);

  const uri = encodeMeshInviteUri({
    v: 1,
    meshId: mesh.meshId,
    meshName: mesh.meshName,
    rootPk: mesh.rootPk,
    coordPk: mesh.coordinator.publicKey,
    ...(addr ? { addr } : {}),
    ...(relay ? { relay } : {}),
    tok: rawToken,
    role,
    ...(options.name ? { name: options.name } : {}),
    exp: ticket.expiresAt,
  });

  return { uri, expiresAt: ticket.expiresAt, mesh };
}

export function consumeMeshInvite(
  store: RaxStore,
  meshId: string,
  rawToken: string,
  now = Date.now(),
): MeshInviteTicket | null {
  const hash = sha256Hex(rawToken);
  const active = listMeshInviteTickets(store, now);
  const idx = active.findIndex((t) => t.meshId === meshId && t.tokenHash === hash && t.expiresAt > now);
  if (idx < 0) return null;
  const [ticket] = active.splice(idx, 1);
  atomicWrite(meshInvitesPath(store), active);
  return ticket ?? null;
}

export function enrollMeshMember(
  store: RaxStore,
  options: {
    meshId: string;
    publicKeyB64: string;
    name: string;
    role: CertRole;
    certDays?: number;
    hostEndpoint?: { address?: string; port?: number; relayUrl?: string; name?: string };
  },
): { certificate: DeviceCertificate; directory: SignedMeshDirectory; meshName: string } {
  const cfg = loadMeshConfig(store);
  const mesh = (cfg.meshes ?? []).find((m) => m.meshId === options.meshId && m.isCoordinator);
  if (!mesh || !mesh.directory) {
    throw new Error(`mesh coordinator not found for meshId=${options.meshId}`);
  }
  const root = findCaRoot(store, mesh.meshId);
  if (!root) {
    throw new Error(`CA root private key missing for mesh "${mesh.meshName}"`);
  }

  const pkBytes = decodeB64Url(options.publicKeyB64);
  const deviceId = deviceIdFromPublicKey(pkBytes);
  const memberName = options.name.trim() || deviceId;
  const nowIso = new Date().toISOString();

  const certificate = signDeviceCertWithRoot(root, {
    publicKeyB64: options.publicKeyB64,
    name: memberName,
    role: options.role,
    days: options.certDays ?? 90,
  });

  const members = (mesh.members ?? []).filter((m) => m.deviceId !== deviceId);
  members.push({
    deviceId,
    publicKey: options.publicKeyB64,
    name: memberName,
    role: options.role,
    joinedAt: nowIso,
  });
  mesh.members = members;

  // Un-revoke if previously revoked and explicitly re-invited
  const revokedDeviceIds = mesh.directory.revokedDeviceIds.filter((id) => id !== deviceId);
  cfg.revokedDeviceIds = cfg.revokedDeviceIds.filter((id) => id !== deviceId);

  let hosts = [...mesh.directory.hosts];
  if (
    (options.role === 'host' || options.role === 'both') &&
    options.hostEndpoint &&
    ((options.hostEndpoint.address && options.hostEndpoint.port !== undefined) || options.hostEndpoint.relayUrl)
  ) {
    hosts = hosts.filter((h) => h.deviceId !== deviceId);
    hosts.push({
      deviceId,
      publicKey: options.publicKeyB64,
      name: options.hostEndpoint.name?.trim() || memberName,
      ...(options.hostEndpoint.address && options.hostEndpoint.port !== undefined
        ? { address: options.hostEndpoint.address, port: options.hostEndpoint.port }
        : {}),
      ...(options.hostEndpoint.relayUrl ? { relayUrl: options.hostEndpoint.relayUrl } : {}),
      addedAt: nowIso,
    });
  }

  const directory = signMeshDirectory(root, {
    v: 1,
    meshId: mesh.meshId,
    meshName: mesh.meshName,
    rootPk: mesh.rootPk,
    version: mesh.directory.version + 1,
    updatedAt: Date.now(),
    hosts,
    revokedDeviceIds,
  });
  mesh.directory = directory;
  saveMeshConfig(store, cfg);

  return { certificate, directory, meshName: mesh.meshName };
}

export function revokeMeshMemberOnCoordinator(
  store: RaxStore,
  query: string,
  meshQuery?: string,
): { mesh: MeshMembership; revokedDeviceId: string; revokedName?: string; directory: SignedMeshDirectory } {
  const cfg = loadMeshConfig(store);
  const coordinators = (cfg.meshes ?? []).filter((m) => m.isCoordinator);
  const mesh = meshQuery
    ? coordinators.find((m) => m.meshId === meshQuery || m.meshName === meshQuery)
    : coordinators.length === 1
      ? coordinators[0]
      : undefined;

  if (!mesh || !mesh.directory) {
    if (coordinators.length === 0) {
      throw new Error('no Mesh coordinator initialized on this machine');
    }
    throw new Error(
      `multiple Meshes found (${coordinators.map((m) => m.meshName).join(', ')}); specify --mesh <name>`,
    );
  }
  const root = findCaRoot(store, mesh.meshId);
  if (!root) throw new Error(`CA root private key missing for mesh "${mesh.meshName}"`);

  const member = (mesh.members ?? []).find(
    (m) => m.deviceId === query || m.name === query || m.publicKey === query,
  );
  const hostEntry = mesh.directory.hosts.find(
    (h) => h.deviceId === query || h.name === query || h.publicKey === query,
  );
  const targetDeviceId = member?.deviceId ?? hostEntry?.deviceId ?? query;
  const targetName = member?.name ?? hostEntry?.name;

  if (member) {
    member.revokedAt = new Date().toISOString();
  }

  const revokedDeviceIds = mesh.directory.revokedDeviceIds.includes(targetDeviceId)
    ? [...mesh.directory.revokedDeviceIds]
    : [...mesh.directory.revokedDeviceIds, targetDeviceId];
  const hosts = mesh.directory.hosts.filter((h) => h.deviceId !== targetDeviceId);

  const directory = signMeshDirectory(root, {
    v: 1,
    meshId: mesh.meshId,
    meshName: mesh.meshName,
    rootPk: mesh.rootPk,
    version: mesh.directory.version + 1,
    updatedAt: Date.now(),
    hosts,
    revokedDeviceIds,
  });
  mesh.directory = directory;
  saveMeshConfig(store, cfg);

  return { mesh, revokedDeviceId: targetDeviceId, revokedName: targetName, directory };
}

export function applyMeshDirectory(
  store: RaxStore,
  dir: SignedMeshDirectory,
  localDeviceId: string,
): { applied: boolean; syncedHosts: number; removedHosts: number; reason?: string } {
  const cfg = loadMeshConfig(store);
  const mesh = (cfg.meshes ?? []).find((m) => m.meshId === dir.meshId);
  if (!mesh) return { applied: false, syncedHosts: 0, removedHosts: 0, reason: 'unknown mesh' };

  const check = verifySignedMeshDirectory(dir, mesh.rootPk);
  if (!check.ok) {
    return { applied: false, syncedHosts: 0, removedHosts: 0, reason: check.reason };
  }
  if (mesh.directory && dir.version < mesh.directory.version) {
    return { applied: false, syncedHosts: 0, removedHosts: 0, reason: 'stale directory version' };
  }

  mesh.meshName = dir.meshName;
  mesh.directory = dir;
  // Refresh coordinator address if coordinator appears in hosts
  const coordEntry = dir.hosts.find((h) => h.deviceId === mesh.coordinator.deviceId);
  if (coordEntry) {
    mesh.coordinator.name = coordEntry.name;
    mesh.coordinator.address = coordEntry.address;
    mesh.coordinator.port = coordEntry.port;
    mesh.coordinator.relayUrl = coordEntry.relayUrl;
  }
  saveMeshConfig(store, cfg);

  // Sync hosts.json for this mesh only, preserving standalone hosts and other meshes
  const existingHosts = store.listHosts();
  const otherHosts = existingHosts.filter((h) => h.meshId !== dir.meshId);
  const prevMeshHosts = existingHosts.filter((h) => h.meshId === dir.meshId);
  const usedAliases = new Set(otherHosts.map((h) => h.alias));

  const nextMeshHosts: PairedHost[] = [];
  for (const entry of dir.hosts) {
    if (entry.deviceId === localDeviceId) continue;
    const prev = prevMeshHosts.find((h) => h.deviceId === entry.deviceId);
    let alias = prev?.alias && !usedAliases.has(prev.alias) ? prev.alias : entry.name;
    if (usedAliases.has(alias)) {
      alias = `${dir.meshName}/${entry.name}`;
    }
    let suffix = 2;
    while (usedAliases.has(alias)) {
      alias = `${dir.meshName}/${entry.name}-${suffix++}`;
    }
    usedAliases.add(alias);

    nextMeshHosts.push({
      alias,
      publicKey: entry.publicKey,
      deviceId: entry.deviceId,
      ...(entry.address && entry.port !== undefined ? { address: entry.address, port: entry.port } : {}),
      ...(entry.relayUrl ? { relayUrl: entry.relayUrl } : {}),
      hostName: entry.name,
      meshId: dir.meshId,
      meshName: dir.meshName,
      pairedAt: prev?.pairedAt ?? entry.addedAt,
    });
  }

  // Rewrite hosts.json atomically via store helpers
  const finalHosts = [...otherHosts, ...nextMeshHosts];
  store.removeHostsByMesh(dir.meshId);
  for (const h of nextMeshHosts) {
    store.upsertHost(h);
  }

  const nextDeviceIds = new Set(nextMeshHosts.map((h) => h.deviceId));
  const removedHosts = prevMeshHosts.filter((h) => !nextDeviceIds.has(h.deviceId)).length;
  return { applied: true, syncedHosts: finalHosts.filter((h) => h.meshId === dir.meshId).length, removedHosts };
}

export function selectCertificateForHost(
  store: RaxStore,
  identity: LoadedIdentity,
  targetHost?: Pick<PairedHost, 'meshId'>,
  now = Date.now(),
): DeviceCertificate | null {
  const cfg = loadMeshConfig(store);
  const isValid = (c: DeviceCertificate | undefined): c is DeviceCertificate =>
    Boolean(c && c.pk === identity.x25519PublicKeyB64 && c.exp > now);

  if (targetHost) {
    if (!targetHost.meshId) return null; // standalone paired host -> regular auth
    const membership = (cfg.meshes ?? []).find((m) => m.meshId === targetHost.meshId);
    return isValid(membership?.certificate) ? membership!.certificate! : null;
  }

  // Legacy / un-scoped caller fallback
  if (isValid(cfg.certificate)) return cfg.certificate;
  for (const m of cfg.meshes ?? []) {
    if (isValid(m.certificate)) return m.certificate;
  }
  return null;
}
