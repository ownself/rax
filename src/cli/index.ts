#!/usr/bin/env bun
import os from 'node:os';
import readline from 'node:readline';

import {
  createMeshInvite,
  initCaRoot,
  initMesh,
  installDeviceCertificate,
  issueDeviceCertificate,
  listMeshMemberships,
  loadCaRoot,
  loadMeshConfig,
  revokeMeshDevice,
  revokeMeshMemberOnCoordinator,
  trustCaRoot,
  type CertRole,
} from '../config/ca.ts';
import { decodeB64Url, deviceIdFromPublicKey, RaxStore } from '../config/store.ts';
import { RaxHostDaemon } from '../host/daemon.ts';
import { decodePairingUri, encodePairingUri, formatHostPort, parseHostPort } from '../host/pairing.ts';
import type { AgentKind, CodexMode } from '../protocol/messages.ts';
import { RaxRelayServer } from '../relay/server.ts';
import { connectToHost, defaultAuthHandshakePayload } from '../transport/agentNet.ts';
import { joinMesh, leaveMesh, resetAllLocalState, syncMeshes, unpairHost } from './mesh.ts';
import { runRemoteAgent } from './run.ts';

const VERSION = '0.1.0';

interface ParsedArgs {
  positionals: string[];
  flags: Record<string, string | boolean>;
  passthrough: string[];
}

function parseArgs(argv: string[]): ParsedArgs {
  const dashDash = argv.indexOf('--');
  const mainArgv = dashDash >= 0 ? argv.slice(0, dashDash) : argv;
  const passthrough = dashDash >= 0 ? argv.slice(dashDash + 1) : [];

  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < mainArgv.length; i++) {
    const arg = mainArgv[i]!;
    if (arg.startsWith('--')) {
      const eq = arg.indexOf('=');
      if (eq >= 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = mainArgv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (arg === '-h') {
      flags.help = true;
    } else if (arg === '-v') {
      flags.version = true;
    } else if (arg === '-y') {
      flags.yes = true;
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags, passthrough };
}

function stringFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const v = flags[key];
  return typeof v === 'string' ? v : undefined;
}

function printHelp(): void {
  console.log(`rax v${VERSION} — Remote Agent eXec (remote brain, local hands)

Usage:
  rax id                                          Show or create local device identity
  rax host [options]                              Start remote host daemon
    --listen <addr:port>                          UDP bind address (default: 0.0.0.0:19765)
    --public-addr <host:port>                     Public address embedded in pairing URIs
    --relay <ws://...>                            Connect to a relay for NAT-to-NAT reachability
    --with-relay                                  Also run an embedded E2EE relay server on this host
    --relay-listen <addr:port>                    Embedded relay bind address (default: 0.0.0.0:19766)
    --no-udp                                      Disable UDP socket (relay-only mode)
    --name <hostName>                             Display name for this host
    --pair                                        Print a one-time pairing URI on startup
    --ttl <seconds>                               Pairing URI TTL (default: 300)
  rax host pair [--public-addr <h:p>] [--relay <url>] [--ttl 300]
  rax host peers                                  List authorized client peers
  rax host revoke <name|deviceId>                 Revoke an authorized client peer
  rax relay [--listen 0.0.0.0:19766]              Run standalone stateless E2EE ciphertext relay
  rax pair <rax://pair/...> [--name <alias>]      Pair with a remote host over E2EE Noise_IK
  rax unpair <alias> [--local]                    Unpair a remote host (notifies host unless --local)
  rax hosts                                       List paired and mesh-synced remote hosts
  rax status [--timeout 3000]                     Sync meshes & probe hosts (online/RTT/path/remote agents)
  rax ping <alias> [--count 4]                    Test E2EE connectivity and RTT
  rax mesh init [--name <mesh>] [--public-addr <h:p>] [--relay <url>]
                                                  Initialize a multi-device Mesh on this coordinator host
  rax mesh invite [--role client|host|both] [--name <dev>] [--mesh <mesh>] [--ttl 600]
                                                  Issue a one-time invite URI (rax://join/...)
  rax join <rax://join/...> [--name <dev>] [--public-addr <h:p>] [--relay <url>]
                                                  Join a Mesh (fetches cert + syncs all Mesh hosts)
  rax mesh list                                   List joined Meshes and coordinator members
  rax mesh sync [<mesh>]                          Sync latest signed Host directory & revocation list
  rax mesh revoke <name|deviceId> [--mesh <mesh>] Revoke a Mesh client or host (propagates on sync)
  rax mesh leave <mesh> [--local]                 Leave a Mesh and remove its local cert & hosts
  rax reset [--yes] [--local] [--keep-id]         Leave all meshes, unpair all hosts, stop daemon, wipe local state
  rax run <claude|pi|codex|agy> [options] [-- args]   Start a remote agent session on local workspace
    --host <alias>                                Remote host alias (auto-selected if only 1 host)
    --cwd <dir>                                   Local workspace directory (default: current dir)
    --allow-outside                               Allow reads/writes outside workspace (credentials still blocked)
    --codex-mode <auto|mcp|exec-server>           Codex execution transport mode (default: auto)
    --no-pty                                      Run in non-PTY pipe mode (useful for -p / CI)

Environment:
  RAX_HOME                                        Config directory (default: ~/.rax)
`);
}

async function cmdId(store: RaxStore): Promise<void> {
  const id = store.loadOrCreateIdentity();
  console.log(`Device ID : ${id.deviceId}`);
  console.log(`Name      : ${id.name}`);
  console.log(`X25519 PK : ${id.x25519PublicKeyB64}`);
  console.log(`Ed25519 PK: ${id.ed25519PublicKeyB64}`);
  console.log(`Config Dir: ${store.paths.home}`);
}

async function cmdHost(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const sub = rest[0];

  if (sub === 'pair') {
    const identity = store.loadOrCreateIdentity(stringFlag(flags, 'name'));
    const state = store.loadHostState();
    const ttl = Number(stringFlag(flags, 'ttl') ?? '300');
    if (!Number.isFinite(ttl) || ttl <= 0) throw new Error('invalid --ttl');

    const publicAddr =
      stringFlag(flags, 'public-addr') ??
      state?.publicAddress ??
      (state && state.listenPort > 0
        ? formatHostPort(state.listenAddress === '0.0.0.0' ? '127.0.0.1' : state.listenAddress, state.listenPort)
        : undefined);
    const relayUrl = stringFlag(flags, 'relay') ?? state?.relayUrl;

    if (!publicAddr && !relayUrl) {
      throw new Error('cannot determine host address or relay; pass --public-addr <host:port> or --relay <ws://...>');
    }
    if (publicAddr) parseHostPort(publicAddr);
    const { rawToken, record } = store.createPairingTicket(ttl);
    const uri = encodePairingUri({
      v: 1,
      pk: identity.x25519PublicKeyB64,
      ...(publicAddr ? { addr: publicAddr } : {}),
      ...(relayUrl ? { relay: relayUrl } : {}),
      tok: rawToken,
      exp: record.expiresAt,
      name: stringFlag(flags, 'name') ?? state?.name ?? identity.name,
    });
    console.log(`Pairing URI (expires ${new Date(record.expiresAt).toISOString()}, one-time):`);
    console.log(uri);
    return;
  }

  if (sub === 'peers') {
    const peers = store.listAuthorizedPeers();
    if (peers.length === 0) {
      console.log('No authorized peers yet. Run `rax host pair` to issue a pairing URI.');
      return;
    }
    for (const p of peers) {
      console.log(`${p.deviceId}  ${p.name}  added=${p.addedAt}${p.lastSeenAt ? `  lastSeen=${p.lastSeenAt}` : ''}`);
    }
    return;
  }

  if (sub === 'revoke') {
    const target = rest[1];
    if (!target) throw new Error('usage: rax host revoke <name|deviceId>');
    const removed = store.revokeAuthorizedPeer(target);
    if (removed.length === 0) {
      console.error(`No authorized peer matched "${target}".`);
      process.exitCode = 1;
      return;
    }
    for (const r of removed) {
      console.log(`Revoked peer ${r.name} (${r.deviceId}). Active sessions will be disconnected.`);
    }
    return;
  }

  if (sub !== undefined) {
    throw new Error(`unknown host subcommand: ${sub}`);
  }

  const listenRaw = stringFlag(flags, 'listen') ?? '0.0.0.0:19765';
  const { address: listenAddress, port: listenPort } = parseHostPort(listenRaw, 19765);
  const publicAddr = stringFlag(flags, 'public-addr');
  if (publicAddr) parseHostPort(publicAddr, listenPort);
  const relayUrl = stringFlag(flags, 'relay');
  const withRelay = flags['with-relay'] === true;
  const relayListenRaw = stringFlag(flags, 'relay-listen') ?? '0.0.0.0:19766';
  const { address: relayListenAddress, port: relayListenPort } = parseHostPort(relayListenRaw, 19766);
  const udp = flags['no-udp'] !== true;
  const hostName = stringFlag(flags, 'name');

  const daemon = new RaxHostDaemon({
    store,
    listenAddress,
    listenPort,
    publicAddress: publicAddr,
    relayUrl,
    withRelay,
    relayListenAddress,
    relayListenPort,
    udp,
    name: hostName,
  });

  daemon.on('peer_paired', (info: { deviceId: string; name: string }) => {
    console.log(`[rax host] paired new peer: ${info.name} (${info.deviceId})`);
  });
  daemon.on('peer_ca_admitted', (info: { deviceId: string; name: string }) => {
    console.log(`[rax host] admitted via CA cert: ${info.name} (${info.deviceId})`);
  });
  daemon.on('peer_connected', (info: { deviceId: string; name: string; platform: string }) => {
    console.log(`[rax host] connected: ${info.name} (${info.deviceId}, ${info.platform})`);
  });
  daemon.on('peer_disconnected', (info: { deviceId: string; reason: string }) => {
    console.log(`[rax host] disconnected: ${info.deviceId} (${info.reason})`);
  });
  daemon.on('auth_rejected', (info: { deviceId: string; reason: string }) => {
    console.warn(`[rax host] rejected handshake from ${info.deviceId}: ${info.reason}`);
  });
  daemon.on('error', (err: Error) => {
    console.error(`[rax host] endpoint error:`, err);
  });

  const bound = await daemon.start();
  if (udp) {
    console.log(`[rax host] listening on udp://${formatHostPort(bound.address, bound.port)}`);
  } else {
    console.log(`[rax host] running in relay-only mode (UDP disabled)`);
  }
  if (relayUrl) {
    console.log(`[rax host] registered on relay: ${relayUrl}`);
  }
  if (withRelay) {
    console.log(`[rax host] embedded E2EE relay listening on ${daemon.embeddedRelayUrl()}`);
  }
  console.log(`[rax host] deviceId=${daemon.identity.deviceId} name=${daemon.hostName}`);

  if (flags.pair) {
    const ttl = Number(stringFlag(flags, 'ttl') ?? '300');
    const { uri, expiresAt } = daemon.createPairingUri(ttl, publicAddr, relayUrl);
    console.log(`\nPairing URI (expires ${new Date(expiresAt).toISOString()}, one-time):`);
    console.log(uri);
    console.log('');
  }

  await new Promise<void>((resolve) => {
    const shutdown = async () => {
      console.log('\n[rax host] shutting down...');
      await daemon.stop();
      resolve();
    };
    process.once('SIGINT', () => void shutdown());
    process.once('SIGTERM', () => void shutdown());
  });
}

async function cmdPair(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const uri = rest[0];
  if (!uri) throw new Error('usage: rax pair <rax://pair/...> [--name <alias>]');

  const bundle = decodePairingUri(uri);
  if (Date.now() > bundle.exp) {
    throw new Error('pairing URI has expired; generate a fresh one on the host with `rax host pair`');
  }

  const identity = store.loadOrCreateIdentity();
  const hostPubKey = decodeB64Url(bundle.pk);
  const parsedAddr = bundle.addr ? parseHostPort(bundle.addr) : null;

  const session = await connectToHost({
    identity,
    hostPublicKey: hostPubKey,
    hostAddress: parsedAddr?.address,
    hostPort: parsedAddr?.port,
    relayUrl: bundle.relay,
    handshakePayload: {
      k: 'pair',
      t: bundle.tok,
      n: identity.name || os.hostname(),
    },
  });

  try {
    const alias = stringFlag(flags, 'name') ?? bundle.name ?? session.helloAck.name ?? deviceIdFromPublicKey(hostPubKey);
    store.upsertHost({
      alias,
      publicKey: bundle.pk,
      deviceId: session.helloAck.deviceId,
      ...(parsedAddr ? { address: parsedAddr.address, port: parsedAddr.port } : {}),
      ...(bundle.relay ? { relayUrl: bundle.relay } : {}),
      hostName: session.helloAck.name,
      pairedAt: new Date().toISOString(),
    });
    const endpointLabel = parsedAddr ? formatHostPort(parsedAddr.address, parsedAddr.port) : bundle.relay ?? 'relay';
    console.log(
      `Paired with host "${alias}" (${session.helloAck.deviceId}) via ${session.connection.transportKind()} (${endpointLabel}).`,
    );
    if (session.helloAck.availableAgents?.length) {
      console.log(`Remote agents detected: ${session.helloAck.availableAgents.join(', ')}`);
    }
  } finally {
    await session.close();
  }
}

async function cmdHosts(store: RaxStore): Promise<void> {
  const hosts = store.listHosts();
  if (hosts.length === 0) {
    console.log('No paired hosts yet. Run `rax pair <rax://pair/...>` or `rax join <rax://join/...>` first.');
    return;
  }
  for (const h of hosts) {
    const ep = h.address && h.port ? formatHostPort(h.address, h.port) : '(relay-only)';
    const relayTag = h.relayUrl ? `  relay=${h.relayUrl}` : '';
    const meshTag = h.meshId ? `  mesh=${h.meshName ?? h.meshId}` : '';
    console.log(`${h.alias}  ${ep}${relayTag}${meshTag}  id=${h.deviceId}  paired=${h.pairedAt}`);
  }
}

async function cmdUnpair(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const alias = rest[0];
  if (!alias) throw new Error('usage: rax unpair <alias> [--local]');
  const localOnly = flags.local === true;
  const res = await unpairHost(store, alias, { localOnly });
  if (localOnly) {
    console.log(`Removed local host "${res.alias}" (${res.deviceId}) without contacting remote host.`);
  } else if (res.remoteNotified) {
    console.log(`Unpaired host "${res.alias}" (${res.deviceId}) locally and revoked access on remote host.`);
  } else {
    console.log(
      `Removed local host "${res.alias}" (${res.deviceId}); remote host was unreachable (${res.remoteError ?? 'offline'}).`,
    );
  }
}

async function cmdPing(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const alias = rest[0];
  if (!alias) throw new Error('usage: rax ping <alias> [--count 4]');
  const host = store.getHost(alias);
  if (!host) throw new Error(`unknown host "${alias}"; run \`rax hosts\` to list paired hosts`);

  const count = Number(stringFlag(flags, 'count') ?? '4');
  if (!Number.isInteger(count) || count <= 0) throw new Error('invalid --count');

  const identity = store.loadOrCreateIdentity();
  const session = await connectToHost({
    identity,
    hostPublicKey: decodeB64Url(host.publicKey),
    hostAddress: host.address,
    hostPort: host.port,
    relayUrl: host.relayUrl,
    handshakePayload: defaultAuthHandshakePayload(store, identity, host),
  });

  try {
    console.log(
      `Connected to ${host.alias} (${session.helloAck.deviceId}, ${session.helloAck.platform}/${session.helloAck.arch}, path=${session.connection.transportKind()})`,
    );
    const rtts: number[] = [];
    for (let seq = 1; seq <= count; seq++) {
      const { rttMs } = await session.connection.ping(seq);
      rtts.push(rttMs);
      console.log(`seq=${seq} rtt=${rttMs.toFixed(2)}ms path=${session.connection.transportKind()}`);
    }
    const avg = rtts.reduce((a, b) => a + b, 0) / rtts.length;
    console.log(`--- ${host.alias}: ${rtts.length}/${count} ok, avg=${avg.toFixed(2)}ms ---`);
  } finally {
    await session.close();
  }
}

export interface HostStatusEntry {
  alias: string;
  endpoint: string;
  deviceId: string;
  online: boolean;
  path?: 'direct' | 'relay' | 'unknown';
  rttMs?: number;
  platform?: string;
  arch?: string;
  availableAgents?: string[];
  error?: string;
}

export async function probeHostsStatus(store: RaxStore, timeoutMs = 3_000): Promise<HostStatusEntry[]> {
  const hosts = store.listHosts();
  if (hosts.length === 0) return [];
  const identity = store.loadOrCreateIdentity();

  return Promise.all(
    hosts.map(async (h): Promise<HostStatusEntry> => {
      const endpoint = h.address && h.port ? formatHostPort(h.address, h.port) : (h.relayUrl ?? 'relay');
      try {
        const session = await connectToHost({
          identity,
          hostPublicKey: decodeB64Url(h.publicKey),
          hostAddress: h.address,
          hostPort: h.port,
          relayUrl: h.relayUrl,
          handshakePayload: defaultAuthHandshakePayload(store, identity, h),
          timeoutMs,
        });
        try {
          const { rttMs } = await session.connection.ping(1, timeoutMs);
          return {
            alias: h.alias,
            endpoint,
            deviceId: session.helloAck.deviceId,
            online: true,
            path: session.connection.transportKind(),
            rttMs,
            platform: session.helloAck.platform,
            arch: session.helloAck.arch,
            availableAgents: session.helloAck.availableAgents ?? [],
          };
        } finally {
          await session.close();
        }
      } catch (err) {
        return {
          alias: h.alias,
          endpoint,
          deviceId: h.deviceId,
          online: false,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }),
  );
}

async function cmdStatus(store: RaxStore, flags: Record<string, string | boolean>): Promise<void> {
  const timeoutMs = Number(stringFlag(flags, 'timeout') ?? '3000');
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new Error('invalid --timeout');
  if (listMeshMemberships(store).some((m) => !m.isCoordinator)) {
    await syncMeshes(store, undefined, Math.min(timeoutMs, 2_500)).catch(() => {});
  }
  const results = await probeHostsStatus(store, timeoutMs);
  if (results.length === 0) {
    console.log('No paired hosts yet. Run `rax pair <rax://pair/...>` or `rax join <rax://join/...>` first.');
    return;
  }
  for (const r of results) {
    if (r.online) {
      const agents = r.availableAgents?.length ? r.availableAgents.join(',') : 'none';
      console.log(
        `${r.alias}  ONLINE  ${r.rttMs?.toFixed(1)}ms  path=${r.path ?? 'unknown'}  ${r.endpoint}  ${r.platform}/${r.arch}  agents=[${agents}]`,
      );
    } else {
      console.log(`${r.alias}  OFFLINE  ${r.endpoint}  (${r.error ?? 'unreachable'})`);
    }
  }
}

async function cmdJoin(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const uri = rest[0];
  if (!uri) throw new Error('usage: rax join <rax://join/...> [--name <dev>] [--public-addr <h:p>] [--relay <url>]');
  const res = await joinMesh(store, uri, {
    name: stringFlag(flags, 'name'),
    publicAddress: stringFlag(flags, 'public-addr'),
    relayUrl: stringFlag(flags, 'relay'),
  });
  console.log(
    `Joined mesh "${res.meshName}" (${res.meshId}) as ${res.role} "${res.deviceName}" via ${res.transportPath}.`,
  );
  console.log(`Synced ${res.syncedHosts} remote host(s) (directory v${res.directoryVersion}).`);
}

async function cmdMesh(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const sub = rest[0] ?? 'list';
  switch (sub) {
    case 'init': {
      const name = stringFlag(flags, 'name') ?? 'default';
      const publicAddr = stringFlag(flags, 'public-addr');
      const parsed = publicAddr ? parseHostPort(publicAddr, 19765) : null;
      const relayUrl = stringFlag(flags, 'relay');
      const mesh = initMesh(store, {
        name,
        coordinatorName: stringFlag(flags, 'host-name'),
        ...(parsed ? { address: parsed.address, port: parsed.port } : {}),
        ...(relayUrl ? { relayUrl } : {}),
      });
      console.log(`Mesh "${mesh.meshName}" initialized (id=${mesh.meshId}, coordinator=${mesh.coordinator.name}).`);
      console.log(`Run \`rax mesh invite\` to generate a one-time join URI for new clients or hosts.`);
      return;
    }
    case 'invite': {
      const roleRaw = stringFlag(flags, 'role') ?? 'client';
      if (roleRaw !== 'client' && roleRaw !== 'host' && roleRaw !== 'both') {
        throw new Error('invalid --role (must be client, host, or both)');
      }
      const ttl = Number(stringFlag(flags, 'ttl') ?? '600');
      const days = Number(stringFlag(flags, 'days') ?? '90');
      if (!Number.isFinite(ttl) || ttl <= 0) throw new Error('invalid --ttl');
      if (!Number.isFinite(days) || days <= 0) throw new Error('invalid --days');
      const { uri, expiresAt, mesh } = createMeshInvite(store, {
        meshQuery: stringFlag(flags, 'mesh'),
        role: roleRaw as CertRole,
        name: stringFlag(flags, 'name'),
        ttlSeconds: ttl,
        certDays: days,
        publicAddrOverride: stringFlag(flags, 'public-addr'),
        relayUrlOverride: stringFlag(flags, 'relay'),
      });
      console.log(
        `Mesh "${mesh.meshName}" invite URI (role=${roleRaw}, expires ${new Date(expiresAt).toISOString()}, one-time):`,
      );
      console.log(uri);
      return;
    }
    case 'list': {
      const meshes = listMeshMemberships(store);
      if (meshes.length === 0) {
        console.log('Not a member of any Mesh yet. Run `rax mesh init` (on host) or `rax join <rax://join/...>`.');
        return;
      }
      for (const m of meshes) {
        const dirVer = m.directory?.version ?? 0;
        const hostCount = m.directory?.hosts.length ?? 0;
        const revokedCount = m.directory?.revokedDeviceIds.length ?? 0;
        const tag = m.isCoordinator ? 'coordinator' : 'member';
        console.log(
          `${m.meshName}  id=${m.meshId}  role=${m.role} (${tag})  hosts=${hostCount}  revoked=${revokedCount}  dir=v${dirVer}`,
        );
        if (m.isCoordinator && m.members?.length) {
          for (const mem of m.members) {
            const status = mem.revokedAt ? `REVOKED(${mem.revokedAt})` : 'active';
            console.log(`  - ${mem.name}  id=${mem.deviceId}  role=${mem.role}  ${status}`);
          }
        }
      }
      return;
    }
    case 'sync': {
      const query = rest[1] ?? stringFlag(flags, 'mesh');
      const entries = await syncMeshes(store, query);
      if (entries.length === 0) {
        console.log(query ? `No mesh matched "${query}".` : 'No joined Meshes to sync.');
        return;
      }
      for (const e of entries) {
        if (e.ok) {
          console.log(
            `${e.meshName}  SYNCED  dir=v${e.version ?? 0}  hosts=${e.syncedHosts ?? 0}${e.removedHosts ? `  removed=${e.removedHosts}` : ''}`,
          );
        } else {
          console.log(`${e.meshName}  FAILED  (${e.error ?? 'unreachable'})`);
        }
      }
      return;
    }
    case 'revoke': {
      const target = rest[1];
      if (!target) throw new Error('usage: rax mesh revoke <name|deviceId> [--mesh <mesh>]');
      const res = revokeMeshMemberOnCoordinator(store, target, stringFlag(flags, 'mesh'));
      console.log(
        `Revoked ${res.revokedName ? `${res.revokedName} (${res.revokedDeviceId})` : res.revokedDeviceId} from mesh "${res.mesh.meshName}" (dir=v${res.directory.version}).`,
      );
      console.log('Active sessions on this host will be disconnected; other hosts will enforce on next sync.');
      return;
    }
    case 'leave': {
      const target = rest[1] ?? stringFlag(flags, 'mesh');
      if (!target) throw new Error('usage: rax mesh leave <mesh> [--local]');
      const localOnly = flags.local === true;
      const res = await leaveMesh(store, target, { localOnly });
      const remoteNote = res.wasCoordinator
        ? 'coordinator root removed locally'
        : localOnly
          ? 'local only'
          : res.remoteNotified
            ? 'coordinator notified and membership revoked'
            : `coordinator unreachable (${res.remoteError ?? 'offline'}), cleaned locally`;
      console.log(`Left mesh "${res.meshName}" (${res.meshId}) [${remoteNote}]; removed ${res.removedHosts} host(s).`);
      return;
    }
    default:
      throw new Error(`unknown mesh subcommand: ${sub}`);
  }
}

async function promptConfirm(question: string): Promise<boolean> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await new Promise<string>((resolve) => rl.question(question, resolve));
    const norm = answer.trim().toLowerCase();
    return norm === 'y' || norm === 'yes';
  } finally {
    rl.close();
  }
}

async function cmdReset(store: RaxStore, flags: Record<string, string | boolean>): Promise<void> {
  const yes = flags.yes === true;
  const localOnly = flags.local === true;
  const keepIdentity = flags['keep-id'] === true;

  if (!yes) {
    if (!process.stdin.isTTY) {
      console.error('Refusing to reset without confirmation in non-interactive mode. Pass `--yes` to proceed.');
      process.exitCode = 1;
      return;
    }
    const ok = await promptConfirm(
      `This will leave all meshes, unpair all hosts, stop any local rax host daemon, and delete local state in ${store.paths.home}${keepIdentity ? ' (keeping device identity)' : ''}. Continue? [y/N] `,
    );
    if (!ok) {
      console.log('Reset cancelled.');
      return;
    }
  }

  const res = await resetAllLocalState(store, { localOnly, keepIdentity });
  console.log(`Reset complete (${store.paths.home}):`);
  console.log(`  Meshes left       : ${res.meshesLeft.length}`);
  console.log(`  Hosts unpaired    : ${res.hostsUnpaired.length}`);
  console.log(`  Local daemon stop : ${res.daemonStoppedPid ? `SIGTERM sent to PID ${res.daemonStoppedPid}` : 'none'}`);
  console.log(`  Files removed     : ${res.removedFiles.length ? res.removedFiles.join(', ') : 'none'}`);
  console.log(`  Device identity   : ${res.identityKept ? 'kept (--keep-id)' : 'cleared'}`);
}

async function cmdRelay(flags: Record<string, string | boolean>): Promise<void> {
  const listenRaw = stringFlag(flags, 'listen') ?? '0.0.0.0:19766';
  const { address, port } = parseHostPort(listenRaw, 19766);
  const relay = new RaxRelayServer({ listenAddress: address, listenPort: port });
  relay.on('peer_registered', (info: { pkHex: string; observedIp: string }) => {
    console.log(`[rax relay] peer registered: ${info.pkHex.slice(0, 12)}... (${info.observedIp})`);
  });
  relay.on('peer_left', (info: { pkHex: string }) => {
    console.log(`[rax relay] peer disconnected: ${info.pkHex.slice(0, 12)}...`);
  });

  const info = await relay.start();
  console.log(`[rax relay] stateless E2EE relay listening on ${info.url} (health: http://${formatHostPort(info.address, info.port)}/health)`);

  await new Promise<void>((resolve) => {
    const shutdown = async () => {
      console.log('\n[rax relay] shutting down...');
      await relay.stop();
      resolve();
    };
    process.once('SIGINT', () => void shutdown());
    process.once('SIGTERM', () => void shutdown());
  });
}

async function cmdCa(store: RaxStore, rest: string[], flags: Record<string, string | boolean>): Promise<void> {
  const sub = rest[0] ?? 'info';
  switch (sub) {
    case 'init': {
      const name = stringFlag(flags, 'name') ?? 'rax-mesh';
      const root = initCaRoot(store, name);
      console.log(`CA Root initialized (${root.name})`);
      console.log(`Root Public Key: ${root.rootPublicKey}`);
      return;
    }
    case 'issue': {
      const pk = stringFlag(flags, 'pubkey') ?? rest[1];
      const name = stringFlag(flags, 'name') ?? 'device';
      const roleRaw = stringFlag(flags, 'role') ?? 'both';
      if (roleRaw !== 'host' && roleRaw !== 'client' && roleRaw !== 'both') {
        throw new Error('invalid --role (must be host, client, or both)');
      }
      const days = Number(stringFlag(flags, 'days') ?? '30');
      if (!pk) throw new Error('usage: rax ca issue --pubkey <X25519_PK> --name <device> [--role both] [--days 30]');
      const { cert, uri } = issueDeviceCertificate(store, {
        publicKeyB64: pk,
        name,
        role: roleRaw as CertRole,
        days,
      });
      console.log(`Issued certificate for ${cert.name} (${cert.id}), role=${cert.role}, expires=${new Date(cert.exp).toISOString()}:`);
      console.log(uri);
      return;
    }
    case 'trust': {
      const rootPk = rest[1];
      if (!rootPk) throw new Error('usage: rax ca trust <rootPublicKey> [--name <mesh>]');
      trustCaRoot(store, rootPk, stringFlag(flags, 'name'));
      console.log(`Trusted CA root ${rootPk}`);
      return;
    }
    case 'install': {
      const uri = rest[1];
      if (!uri) throw new Error('usage: rax ca install <rax://cert/...>');
      const cert = installDeviceCertificate(store, uri);
      console.log(`Installed DeviceCertificate for ${cert.name} (${cert.id}), role=${cert.role}, expires=${new Date(cert.exp).toISOString()}`);
      return;
    }
    case 'revoke': {
      const deviceId = rest[1];
      if (!deviceId) throw new Error('usage: rax ca revoke <deviceId>');
      revokeMeshDevice(store, deviceId);
      console.log(`Revoked mesh device ${deviceId}`);
      return;
    }
    case 'info': {
      const root = loadCaRoot(store);
      const mesh = loadMeshConfig(store);
      console.log(`CA Root Owner : ${root ? `${root.name} (${root.rootPublicKey})` : 'none'}`);
      console.log(`Trusted Roots : ${mesh.trustedRoots.length}`);
      for (const r of mesh.trustedRoots) {
        console.log(`  - ${r.rootPk}${r.name ? ` (${r.name})` : ''}`);
      }
      console.log(
        `Device Cert   : ${mesh.certificate ? `${mesh.certificate.name} (${mesh.certificate.id}) exp=${new Date(mesh.certificate.exp).toISOString()}` : 'none'}`,
      );
      console.log(`Revoked IDs   : ${mesh.revokedDeviceIds.length ? mesh.revokedDeviceIds.join(', ') : 'none'}`);
      return;
    }
    default:
      throw new Error(`unknown ca subcommand: ${sub}`);
  }
}

async function cmdRun(
  store: RaxStore,
  rest: string[],
  flags: Record<string, string | boolean>,
  passthrough: string[],
): Promise<void> {
  const agentRaw = rest[0] === 'antigravity' ? 'agy' : rest[0];
  if (agentRaw !== 'claude' && agentRaw !== 'pi' && agentRaw !== 'codex' && agentRaw !== 'agy') {
    throw new Error('usage: rax run <claude|pi|codex|agy> [--host <alias>] [-- <agent-args...>]');
  }
  const agent: AgentKind = agentRaw;

  const codexModeRaw = stringFlag(flags, 'codex-mode');
  if (codexModeRaw && codexModeRaw !== 'auto' && codexModeRaw !== 'mcp' && codexModeRaw !== 'exec-server') {
    throw new Error('invalid --codex-mode: must be auto, mcp, or exec-server');
  }
  const codexMode = codexModeRaw as CodexMode | undefined;

  const hostAlias = stringFlag(flags, 'host');
  let host = hostAlias ? store.getHost(hostAlias) : undefined;
  if (!host) {
    if (hostAlias) {
      throw new Error(`unknown host "${hostAlias}"; run \`rax hosts\` to list paired hosts`);
    }
    const allHosts = store.listHosts();
    if (allHosts.length === 1) {
      host = allHosts[0]!;
    } else if (allHosts.length === 0) {
      throw new Error('no paired hosts configured; run `rax pair <rax://pair/...>` first');
    } else {
      throw new Error(
        `multiple paired hosts found (${allHosts.map((h) => h.alias).join(', ')}); specify --host <alias>`,
      );
    }
  }

  const workspaceRoot = stringFlag(flags, 'cwd') ?? process.cwd();
  const allowOutside = flags['allow-outside'] === true;
  const noPty = flags['no-pty'] === true;
  const extraPositionals = rest.slice(1);
  const agentArgs = [...extraPositionals, ...passthrough];

  const result = await runRemoteAgent({
    store,
    host,
    agent,
    agentArgs,
    workspaceRoot,
    allowOutside,
    ...(codexMode ? { codexMode } : {}),
    ...(noPty ? { tty: false } : {}),
  });

  if (result.exitCode !== null && result.exitCode !== 0) {
    process.exitCode = result.exitCode;
  }
}

async function main(): Promise<void> {
  const { positionals, flags, passthrough } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(`rax ${VERSION}`);
    return;
  }
  const cmd = positionals[0];
  if (!cmd || flags.help) {
    printHelp();
    return;
  }

  const store = new RaxStore();
  switch (cmd) {
    case 'id':
      await cmdId(store);
      return;
    case 'host':
      await cmdHost(store, positionals.slice(1), flags);
      return;
    case 'relay':
      await cmdRelay(flags);
      return;
    case 'ca':
      await cmdCa(store, positionals.slice(1), flags);
      return;
    case 'mesh':
      await cmdMesh(store, positionals.slice(1), flags);
      return;
    case 'join':
      await cmdJoin(store, positionals.slice(1), flags);
      return;
    case 'pair':
      await cmdPair(store, positionals.slice(1), flags);
      return;
    case 'unpair':
      await cmdUnpair(store, positionals.slice(1), flags);
      return;
    case 'hosts':
      await cmdHosts(store);
      return;
    case 'reset':
      await cmdReset(store, flags);
      return;
    case 'status':
      await cmdStatus(store, flags);
      return;
    case 'ping':
      await cmdPing(store, positionals.slice(1), flags);
      return;
    case 'run':
      await cmdRun(store, positionals.slice(1), flags, passthrough);
      return;
    default:
      console.error(`Unknown command: ${cmd}\n`);
      printHelp();
      process.exitCode = 1;
  }
}

if (import.meta.main) {
  main().catch((err: unknown) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  });
}
