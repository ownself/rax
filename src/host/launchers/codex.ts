import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import type { CodexMode, WorkspaceMeta } from '../../protocol/messages.ts';
import type { RunTunnel } from '../tunnel.ts';
import type { AgentLaunchSpec } from './claude.ts';

function resolveCodexCommand(): string[] {
  const codexBin =
    (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('codex') : null) ?? 'codex';
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(codexBin)) {
    return ['cmd.exe', '/c', codexBin];
  }
  return [codexBin];
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

function buildCodexDeveloperInstructions(workspace: WorkspaceMeta, mode: 'mcp' | 'exec-server'): string {
  const base = [
    'You are running remotely via rax (Remote Agent eXec).',
    'The user project lives on another computer, NOT on the host where this Codex process runs.',
    `Target machine OS: ${workspace.platform} (${workspace.arch}), shell: ${workspace.shell}.`,
    `Target workspace root: ${workspace.root}`,
  ];
  if (mode === 'mcp') {
    base.push(
      'Use ONLY the `rax_exec` MCP server tools (`Read`, `Write`, `Edit`, `ReadDir`, `Glob`, `Grep`, `Bash`) for all file, search, and shell operations on the target workspace.',
      'Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.',
    );
  } else {
    base.push(
      'All execution requests are routed via the local `codex exec-server` relay to the target workspace.',
    );
  }
  return base.join('\n');
}

export function resolveEffectiveCodexMode(requested: CodexMode | undefined, localHasCodex: boolean): 'mcp' | 'exec-server' {
  if (requested === 'mcp') return 'mcp';
  if (requested === 'exec-server') return 'exec-server';
  return localHasCodex ? 'exec-server' : 'mcp';
}

export function prepareCodexLaunch(options: {
  sessionId: string;
  tunnel: RunTunnel;
  workspace: WorkspaceMeta;
  userArgs: string[];
  codexMode?: CodexMode;
  localHasCodex?: boolean;
}): AgentLaunchSpec {
  const effectiveMode = resolveEffectiveCodexMode(options.codexMode, Boolean(options.localHasCodex));
  const sessionDir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-codex-${options.sessionId.slice(0, 8)}-`));
  const baseCmd = resolveCodexCommand();

  const mcpUrl = `${options.tunnel.url}/t/${encodeURIComponent(options.tunnel.token)}/mcp/rax_exec`;
  const execServerWsUrl = `${options.tunnel.wsUrl}/t/${encodeURIComponent(options.tunnel.token)}/ws/exec-server`;

  const configFlags: string[] = [
    '-c',
    `mcp_servers.rax_exec.url=${tomlString(mcpUrl)}`,
    '-c',
    'mcp_servers.rax_exec.enabled=true',
    '-c',
    'mcp_servers.rax_exec.startup_timeout_sec=120',
    '-c',
    'mcp_servers.rax_exec.tool_timeout_sec=600',
    '-c',
    `developer_instructions=${tomlString(buildCodexDeveloperInstructions(options.workspace, effectiveMode))}`,
  ];

  const args: string[] = [...configFlags, ...options.userArgs];

  const env: Record<string, string | undefined> = {
    ...process.env,
    RAX_CODEX_MODE: effectiveMode,
    RAX_EXEC_URL: options.tunnel.url,
    RAX_EXEC_TOKEN: options.tunnel.token,
    RAX_WORKSPACE_ROOT: options.workspace.root,
    ...(effectiveMode === 'exec-server'
      ? {
          RAX_EXEC_SERVER_URL: execServerWsUrl,
          RAX_EXEC_SERVER_TOKEN: options.tunnel.token,
        }
      : {}),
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
