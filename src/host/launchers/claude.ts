import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import type { WorkspaceMeta } from '../../protocol/messages.ts';
import type { RunTunnel } from '../tunnel.ts';

export interface AgentLaunchSpec {
  command: string[];
  cwd: string;
  env: Record<string, string | undefined>;
  cleanup(): void;
}

const CLAUDE_DISALLOWED_BUILTIN_TOOLS = [
  'Bash',
  'Read',
  'Write',
  'Edit',
  'Glob',
  'Grep',
  'NotebookEdit',
];

function buildClaudeSystemPrompt(workspace: WorkspaceMeta): string {
  return [
    'You are running remotely via rax (Remote Agent eXec).',
    'The user project lives on another computer, NOT on the computer where this Claude process is running.',
    `Target machine OS: ${workspace.platform} (${workspace.arch}), shell: ${workspace.shell}.`,
    `Target workspace root: ${workspace.root}`,
    'Your built-in local file, search, and shell tools are disabled because they would inspect the wrong machine.',
    'Use ONLY the `rax_exec` MCP tools (`mcp__rax_exec__Read`, `mcp__rax_exec__Write`, `mcp__rax_exec__Edit`, `mcp__rax_exec__ReadDir`, `mcp__rax_exec__Glob`, `mcp__rax_exec__Grep`, `mcp__rax_exec__Bash`) for all file, search, and shell operations.',
    'Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.',
  ].join('\n');
}

export function prepareClaudeLaunch(options: {
  sessionId: string;
  tunnel: RunTunnel;
  workspace: WorkspaceMeta;
  userArgs: string[];
}): AgentLaunchSpec {
  const claudeBin = (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('claude') : null) ?? 'claude';
  const sessionDir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-claude-${options.sessionId.slice(0, 8)}-`));
  const mcpConfigPath = path.join(sessionDir, 'mcp-config.json');

  const mcpConfig = {
    mcpServers: {
      rax_exec: {
        type: 'http',
        url: `${options.tunnel.url}/mcp/rax_exec`,
        headers: {
          Authorization: `Bearer ${options.tunnel.token}`,
        },
      },
    },
  };
  fs.writeFileSync(mcpConfigPath, JSON.stringify(mcpConfig, null, 2), { mode: 0o600 });

  const args: string[] = [
    '--mcp-config',
    mcpConfigPath,
    '--strict-mcp-config',
    '--disallowedTools',
    ...CLAUDE_DISALLOWED_BUILTIN_TOOLS,
    '--append-system-prompt',
    buildClaudeSystemPrompt(options.workspace),
    ...options.userArgs,
  ];

  // Filter out CLAUDECODE nesting guard env vars if host was started inside a Claude session
  const env: Record<string, string | undefined> = { ...process.env };
  delete env.CLAUDECODE;
  delete env.CLAUDE_CODE_ENTRYPOINT;

  return {
    command: [claudeBin, ...args],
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
