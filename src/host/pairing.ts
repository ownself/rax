import { decodeB64Url, encodeB64Url } from '../config/store.ts';

export const PAIR_URI_PREFIX = 'rax://pair/';

export interface PairingBundle {
  v: 1;
  pk: string; // base64url 32-byte X25519 host public key
  addr?: string; // host:port (optional when relay-only)
  relay?: string; // ws:// or wss:// relay URL
  tok: string; // one-time pairing token
  exp: number; // unix ms expiry
  name?: string; // host display name
}

export interface ParsedEndpoint {
  address: string;
  port: number;
}

export function parseHostPort(input: string, defaultPort = 19765): ParsedEndpoint {
  const trimmed = input.trim();
  if (!trimmed) throw new Error('empty host:port');

  // IPv6 bracket notation: [::1]:19765
  if (trimmed.startsWith('[')) {
    const end = trimmed.indexOf(']');
    if (end < 0) throw new Error(`invalid IPv6 address: ${input}`);
    const address = trimmed.slice(1, end);
    const rest = trimmed.slice(end + 1);
    if (!rest) return { address, port: defaultPort };
    if (!rest.startsWith(':')) throw new Error(`invalid host:port: ${input}`);
    const port = Number(rest.slice(1));
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error(`invalid port: ${input}`);
    return { address, port };
  }

  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon < 0) {
    return { address: trimmed, port: defaultPort };
  }
  const address = trimmed.slice(0, lastColon);
  const port = Number(trimmed.slice(lastColon + 1));
  if (!address || !Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`invalid host:port: ${input}`);
  }
  return { address, port };
}

export function formatHostPort(address: string, port: number): string {
  return address.includes(':') ? `[${address}]:${port}` : `${address}:${port}`;
}

export function encodePairingUri(bundle: PairingBundle): string {
  const bytes = Buffer.from(JSON.stringify(bundle), 'utf8');
  return `${PAIR_URI_PREFIX}${encodeB64Url(bytes)}`;
}

export function decodePairingUri(uri: string): PairingBundle {
  const trimmed = uri.trim();
  if (!trimmed.startsWith(PAIR_URI_PREFIX)) {
    throw new Error(`pairing URI must start with "${PAIR_URI_PREFIX}"`);
  }
  const encoded = trimmed.slice(PAIR_URI_PREFIX.length);
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(decodeB64Url(encoded)).toString('utf8'));
  } catch {
    throw new Error('malformed pairing URI payload');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('invalid pairing URI object');
  }
  const b = parsed as Partial<PairingBundle>;
  if (b.v !== 1 || typeof b.pk !== 'string' || typeof b.tok !== 'string' || typeof b.exp !== 'number') {
    throw new Error('incomplete pairing URI fields');
  }
  const hasAddr = typeof b.addr === 'string' && b.addr.trim().length > 0;
  const hasRelay = typeof b.relay === 'string' && b.relay.trim().length > 0;
  if (!hasAddr && !hasRelay) {
    throw new Error('pairing URI must specify at least addr or relay');
  }
  const pkBytes = decodeB64Url(b.pk);
  if (pkBytes.byteLength !== 32) {
    throw new Error('invalid host public key length in pairing URI');
  }
  if (hasAddr) parseHostPort(b.addr!);
  return {
    v: 1,
    pk: b.pk,
    ...(hasAddr ? { addr: b.addr!.trim() } : {}),
    ...(hasRelay ? { relay: b.relay!.trim() } : {}),
    tok: b.tok,
    exp: b.exp,
    ...(typeof b.name === 'string' && b.name ? { name: b.name } : {}),
  };
}
