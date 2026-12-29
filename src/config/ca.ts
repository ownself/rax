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

import { decodeB64Url, deviceIdFromPublicKey, encodeB64Url, type RaxStore } from './store.ts';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
export const CERT_URI_PREFIX = 'rax://cert/';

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

export interface CaRootFile {
  version: 1;
  name: string;
  rootPrivateKeyPkcs8: string;
  rootPublicKey: string;
  createdAt: string;
}

export interface MeshTrustConfig {
  version: 1;
  trustedRoots: Array<{ rootPk: string; name?: string; addedAt: string }>;
  certificate?: DeviceCertificate;
  revokedDeviceIds: string[];
}

function caRootPath(store: RaxStore): string {
  return path.join(store.paths.home, 'ca_root.json');
}

function meshConfigPath(store: RaxStore): string {
  return path.join(store.paths.home, 'mesh.json');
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

export function certSigningPayload(cert: Omit<DeviceCertificate, 'sig'>): Buffer {
  return Buffer.from(
    `rax-cert-v1:${cert.v}:${cert.id}:${cert.name}:${cert.pk}:${cert.role}:${cert.iat}:${cert.exp}:${cert.rootPk}`,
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
  const parsed = JSON.parse(Buffer.from(decodeB64Url(trimmed.slice(CERT_URI_PREFIX.length))).toString('utf8')) as Partial<DeviceCertificate>;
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

export function loadMeshConfig(store: RaxStore): MeshTrustConfig {
  return readJson<MeshTrustConfig>(meshConfigPath(store), {
    version: 1,
    trustedRoots: [],
    revokedDeviceIds: [],
  });
}

export function saveMeshConfig(store: RaxStore, cfg: MeshTrustConfig): void {
  atomicWrite(meshConfigPath(store), cfg);
}

export function initCaRoot(store: RaxStore, name = 'rax-mesh'): CaRootFile {
  const existing = readJson<CaRootFile | null>(caRootPath(store), null);
  if (existing) return existing;

  const { privateKey } = generateKeyPairSync('ed25519');
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pubDer = createPublicKey(privateKey).export({ format: 'der', type: 'spki' });
  const pubRaw = new Uint8Array(pubDer.subarray(pubDer.length - 32));

  const root: CaRootFile = {
    version: 1,
    name,
    rootPrivateKeyPkcs8: encodeB64Url(privDer),
    rootPublicKey: encodeB64Url(pubRaw),
    createdAt: new Date().toISOString(),
  };
  atomicWrite(caRootPath(store), root);
  trustCaRoot(store, root.rootPublicKey, name);
  return root;
}

export function loadCaRoot(store: RaxStore): CaRootFile | null {
  return readJson<CaRootFile | null>(caRootPath(store), null);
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

export function issueDeviceCertificate(
  store: RaxStore,
  options: { publicKeyB64: string; name: string; role?: CertRole; days?: number },
): { cert: DeviceCertificate; uri: string } {
  const root = loadCaRoot(store);
  if (!root) throw new Error('CA root not initialized on this machine; run `rax ca init` first');

  const pkBytes = decodeB64Url(options.publicKeyB64);
  if (pkBytes.byteLength !== 32) throw new Error('invalid device X25519 public key');

  const now = Date.now();
  const days = options.days ?? 30;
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

  const privKey = createPrivateKey({
    key: Buffer.from(root.rootPrivateKeyPkcs8, 'base64url'),
    format: 'der',
    type: 'pkcs8',
  });
  const sig = sign(null, certSigningPayload(unsigned), privKey);
  const cert: DeviceCertificate = { ...unsigned, sig: encodeB64Url(sig) };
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
  if (meshConfig.revokedDeviceIds.includes(cert.id)) {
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
