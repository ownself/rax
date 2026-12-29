#!/usr/bin/env bun
import os from 'node:os';

import { decodeB64Url, deviceIdFromPublicKey, RaxStore } from '../config/store.ts';
import { RaxHostDaemon } from '../host/daemon.ts';
import { decodePairingUri, encodePairingUri, formatHostPort, parseHostPort } from '../host/pairing.ts';
import type { AgentKind, CodexMode } from '../protocol/messages.ts';
import { connectToHost } from '../transport/agentNet.ts';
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
    --name <hostName>                             Display name for this host
    --pair                                        Print a one-time pairing URI on startup
    --ttl <seconds>                               Pairing URI TTL (default: 300)
  rax host pair [--public-addr <h:p>] [--ttl 300] Issue a one-time pairing URI for a running host
  rax host peers                                  List authorized client peers
  rax host revoke <name|deviceId>                 Revoke an authorized client peer
  rax pair <rax://pair/...> [--name <alias>]      Pair with a remote host over E2EE Noise_IK
  rax hosts                                       List paired remote hosts
  rax status [--timeout 3000]                     Probe paired hosts (online/RTT/remote agents)
  rax ping <alias> [--count 4]                    Test E2EE connectivity and RTT
  rax run <claude|pi|codex> [options] [-- args]   Start a remote agent session on local workspace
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
      (state ? formatHostPort(state.listenAddress === '0.0.0.0' ? '127.0.0.1' : state.listenAddress, state.listenPort) : undefined);

    if (!publicAddr) {
      throw new Error('cannot determine host address; pass --public-addr <host:port> or start `rax host` first');
    }
    parseHostPort(publicAddr);
    const { rawToken, record } = store.createPairingTicket(ttl);
    const uri = encodePairingUri({
      v: 1,
      pk: identity.x25519PublicKeyB64,
      addr: publicAddr,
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
  const hostName = stringFlag(flags, 'name');

  const daemon = new RaxHostDaemon({
    store,
    listenAddress,
    listenPort,
    publicAddress: publicAddr,
    name: hostName,
  });

  daemon.on('peer_paired', (info: { deviceId: string; name: string }) => {
    console.log(`[rax host] paired new peer: ${info.name} (${info.deviceId})`);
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
  console.log(`[rax host] listening on udp://${formatHostPort(bound.address, bound.port)}`);
  console.log(`[rax host] deviceId=${daemon.identity.deviceId} name=${daemon.hostName}`);

  if (flags.pair) {
    const ttl = Number(stringFlag(flags, 'ttl') ?? '300');
    const { uri, expiresAt } = daemon.createPairingUri(ttl, publicAddr);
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
  const { address, port } = parseHostPort(bundle.addr);

  const session = await connectToHost({
    identity,
    hostPublicKey: hostPubKey,
    hostAddress: address,
    hostPort: port,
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
      address,
      port,
      hostName: session.helloAck.name,
      pairedAt: new Date().toISOString(),
    });
    console.log(`Paired with host "${alias}" (${session.helloAck.deviceId}) at ${formatHostPort(address, port)}.`);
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
    console.log('No paired hosts yet. Run `rax pair <rax://pair/...>` first.');
    return;
  }
  for (const h of hosts) {
    console.log(`${h.alias}  ${formatHostPort(h.address, h.port)}  id=${h.deviceId}  paired=${h.pairedAt}`);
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
    handshakePayload: { k: 'auth', n: identity.name },
  });

  try {
    console.log(`Connected to ${host.alias} (${session.helloAck.deviceId}, ${session.helloAck.platform}/${session.helloAck.arch})`);
    const rtts: number[] = [];
    for (let seq = 1; seq <= count; seq++) {
      const { rttMs } = await session.connection.ping(seq);
      rtts.push(rttMs);
      console.log(`seq=${seq} rtt=${rttMs.toFixed(2)}ms`);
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
      const endpoint = formatHostPort(h.address, h.port);
      try {
        const session = await connectToHost({
          identity,
          hostPublicKey: decodeB64Url(h.publicKey),
          hostAddress: h.address,
          hostPort: h.port,
          handshakePayload: { k: 'auth', n: identity.name },
          timeoutMs,
        });
        try {
          const { rttMs } = await session.connection.ping(1, timeoutMs);
          return {
            alias: h.alias,
            endpoint,
            deviceId: session.helloAck.deviceId,
            online: true,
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
  const results = await probeHostsStatus(store, timeoutMs);
  if (results.length === 0) {
    console.log('No paired hosts yet. Run `rax pair <rax://pair/...>` first.');
    return;
  }
  for (const r of results) {
    if (r.online) {
      const agents = r.availableAgents?.length ? r.availableAgents.join(',') : 'none';
      console.log(
        `${r.alias}  ONLINE  ${r.rttMs?.toFixed(1)}ms  ${r.endpoint}  ${r.platform}/${r.arch}  agents=[${agents}]`,
      );
    } else {
      console.log(`${r.alias}  OFFLINE  ${r.endpoint}  (${r.error ?? 'unreachable'})`);
    }
  }
}

async function cmdRun(
  store: RaxStore,
  rest: string[],
  flags: Record<string, string | boolean>,
  passthrough: string[],
): Promise<void> {
  const agentRaw = rest[0];
  if (agentRaw !== 'claude' && agentRaw !== 'pi' && agentRaw !== 'codex') {
    throw new Error('usage: rax run <claude|pi|codex> [--host <alias>] [-- <agent-args...>]');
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
    case 'pair':
      await cmdPair(store, positionals.slice(1), flags);
      return;
    case 'hosts':
      await cmdHosts(store);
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
