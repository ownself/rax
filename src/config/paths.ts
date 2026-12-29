import os from 'node:os';
import path from 'node:path';

export interface RaxPaths {
  home: string;
  identityFile: string;
  hostsFile: string;
  authorizedPeersFile: string;
  pairingTicketsFile: string;
  hostStateFile: string;
}

export function resolveRaxPaths(homeOverride?: string): RaxPaths {
  const home = path.resolve(homeOverride ?? process.env.RAX_HOME ?? path.join(os.homedir(), '.rax'));
  return {
    home,
    identityFile: path.join(home, 'identity.json'),
    hostsFile: path.join(home, 'hosts.json'),
    authorizedPeersFile: path.join(home, 'authorized_peers.json'),
    pairingTicketsFile: path.join(home, 'pairing_tickets.json'),
    hostStateFile: path.join(home, 'host_state.json'),
  };
}
