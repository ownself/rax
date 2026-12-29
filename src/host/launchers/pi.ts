import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import type { WorkspaceMeta } from '../../protocol/messages.ts';
import type { RunTunnel } from '../tunnel.ts';
import type { AgentLaunchSpec } from './claude.ts';

const BRIDGE_SOURCE_URL = new URL('../../../extensions/pi-rax-bridge/index.ts', import.meta.url);

function resolvePiCommand(): string[] {
  const piBin = (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('pi') : null) ?? 'pi';
  // On Windows, npm/scoop installs `pi.cmd` / `pi.CMD` which Bun.spawn executes cleanly via cmd.exe or direct node cli.js
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(piBin)) {
    const cliCandidate = path.join(path.dirname(piBin), 'node_modules', '@earendil-works', 'pi-coding-agent', 'dist', 'bundle', 'cli.js');
    const altCandidate = path.join(path.dirname(piBin), 'node_modules', '@mariozechner', 'pi-coding-agent', 'dist', 'cli.js');
    const nodeBin = (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('node') : null) ?? 'node';
    if (fs.existsSync(cliCandidate)) {
      return [nodeBin, cliCandidate];
    }
    if (fs.existsSync(altCandidate)) {
      return [nodeBin, altCandidate];
    }
    return ['cmd.exe', '/c', piBin];
  }
  return [piBin];
}

function buildPiSystemPrompt(workspace: WorkspaceMeta): string {
  return [
    'You are running remotely via rax (Remote Agent eXec).',
    'The user project lives on another computer, NOT on the computer where this Pi process is running.',
    `Target machine OS: ${workspace.platform} (${workspace.arch}), shell: ${workspace.shell}.`,
    `Target workspace root: ${workspace.root}`,
    'All provided tools (`read`, `write`, `edit`, `ls`, `find`, `grep`, `bash`) execute on the target local computer.',
    'Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.',
  ].join('\n');
}

export function preparePiLaunch(options: {
  sessionId: string;
  tunnel: RunTunnel;
  workspace: WorkspaceMeta;
  userArgs: string[];
}): AgentLaunchSpec {
  const sessionDir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-pi-${options.sessionId.slice(0, 8)}-`));
  const bridgeDest = path.join(sessionDir, 'pi-rax-bridge.ts');
  fs.writeFileSync(bridgeDest, fs.readFileSync(BRIDGE_SOURCE_URL, 'utf8'), { mode: 0o600 });

  const baseCmd = resolvePiCommand();
  const args: string[] = [
    '--no-builtin-tools',
    '--no-extensions',
    '--no-mcp',
    '--no-context-files',
    '-e',
    bridgeDest,
    '--append-system-prompt',
    buildPiSystemPrompt(options.workspace),
    ...options.userArgs,
  ];

  const env: Record<string, string | undefined> = {
    ...process.env,
    RAX_EXEC_URL: options.tunnel.url,
    RAX_EXEC_TOKEN: options.tunnel.token,
    RAX_WORKSPACE_ROOT: options.workspace.root,
    RAX_WORKSPACE_PLATFORM: options.workspace.platform,
    RAX_WORKSPACE_ARCH: options.workspace.arch,
    RAX_WORKSPACE_SHELL: options.workspace.shell,
  };

  return {
    command: [...baseCmd, ...args],
    cwd: sessionDir,
    env,
    cleanup: () => {
      try {
        fs.rmSync(sessionDir, { recursive: true, force: true });
      } catch {
        /* ignore cleanup errors */
      }
    },
  };
}
