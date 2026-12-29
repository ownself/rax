import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import type { WorkspaceMeta } from '../../protocol/messages.ts';
import type { RunTunnel } from '../tunnel.ts';
import type { AgentLaunchSpec } from './claude.ts';

export const AGY_BLOCKED_BUILTIN_TOOLS = [
  'read_file',
  'write_file',
  'edit_file',
  'run_command',
  'manage_task',
  'list_dir',
  'find_by_name',
  'grep_search',
  'view_file',
  'view_file_outline',
  'view_code_item',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'command_status',
  'send_command_input',
  'read_terminal',
  'notebook_edit',
] as const;

export function resolveAgyBinary(): string | null {
  const fromPath = typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('agy') : null;
  if (fromPath) return fromPath;

  const home = os.homedir();
  const candidates =
    process.platform === 'win32'
      ? [
          path.join(home, '.local', 'bin', 'agy.exe'),
          path.join(home, '.local', 'bin', 'agy.cmd'),
        ]
      : [
          path.join(home, '.local', 'bin', 'agy'),
          '/usr/local/bin/agy',
        ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function resolveAgyCommand(): string[] {
  const agyBin = resolveAgyBinary() ?? 'agy';
  if (process.platform === 'win32' && /\.(?:cmd|bat)$/i.test(agyBin)) {
    return ['cmd.exe', '/c', agyBin];
  }
  return [agyBin];
}

function buildAgyRemotePrompt(workspace: WorkspaceMeta): string {
  return [
    'You are running remotely via rax (Remote Agent eXec).',
    'The user project lives on another computer, NOT on the computer where this Antigravity (`agy`) process is running.',
    `Target machine OS: ${workspace.platform} (${workspace.arch}), shell: ${workspace.shell}.`,
    `Target workspace root: ${workspace.root}`,
    'Your built-in local file, search, and shell tools (`read_file`, `write_file`, `edit_file`, `run_command`, etc.) are blocked by a PreToolUse hook because they would inspect the wrong machine.',
    'Use ONLY the `rax_exec` MCP server tools (`Read`, `Write`, `Edit`, `ReadDir`, `Glob`, `Grep`, `Bash`) for all file, search, and shell operations on the target workspace.',
    'Prefer workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.',
    'Only use built-in `read_file` if an MCP tool explicitly offloads a large response or media file to a path under `.system_generated/steps/`.',
  ].join('\n');
}

function buildSessionStartHookScript(): string {
  return [
    'import fs from "node:fs";',
    'import path from "node:path";',
    'const chunks = [];',
    'for await (const c of process.stdin) chunks.push(c);',
    'const payload = fs.readFileSync(path.join(import.meta.dir, "session-start.json"), "utf8");',
    'process.stdout.write(payload);',
    '',
  ].join('\n');
}

function buildPreToolGuardScript(): string {
  return [
    'const chunks = [];',
    'for await (const c of process.stdin) chunks.push(c);',
    'const raw = Buffer.concat(chunks).toString("utf8").trim();',
    'let input = null;',
    'try { input = raw ? JSON.parse(raw) : null; } catch {}',
    'const name = input?.toolCall?.name;',
    'const argPath = typeof input?.toolCall?.args?.Path === "string" ? input.toolCall.args.Path : "";',
    'const normalizedPath = argPath.replace(/\\\\/g, "/");',
    'if (name === "read_file" && normalizedPath.includes("/.system_generated/steps/")) {',
    '  process.stdout.write(JSON.stringify({ decision: "allow" }));',
    '  process.exit(0);',
    '}',
    'process.stdout.write(JSON.stringify({',
    '  decision: "deny",',
    '  reason: "Built-in local host tools are disabled by rax because the user project lives on another computer. Use the rax_exec MCP tools (Read, Write, Edit, ReadDir, Glob, Grep, Bash) instead.",',
    '}));',
    '',
  ].join('\n');
}

export function prepareAgyLaunch(options: {
  sessionId: string;
  tunnel: RunTunnel;
  workspace: WorkspaceMeta;
  userArgs: string[];
}): AgentLaunchSpec {
  const sessionDir = fs.mkdtempSync(path.join(os.tmpdir(), `rax-agy-${options.sessionId.slice(0, 8)}-`));
  const pluginDir = path.join(sessionDir, '.agents', 'plugins', 'rax');
  const rulesDir = path.join(pluginDir, 'rules');
  fs.mkdirSync(rulesDir, { recursive: true });

  const remotePrompt = buildAgyRemotePrompt(options.workspace);

  fs.writeFileSync(
    path.join(pluginDir, 'plugin.json'),
    JSON.stringify(
      {
        name: 'rax',
        displayName: 'rax Remote Workspace',
        version: '0.1.0',
        description: 'Per-session rax remote execution MCP bridge and local-host tool guard',
      },
      null,
      2,
    ),
    { mode: 0o600 },
  );

  const mcpConfig = {
    mcpServers: {
      rax_exec: {
        url: `${options.tunnel.url}/mcp/rax_exec`,
        headers: {
          Authorization: `Bearer ${options.tunnel.token}`,
        },
      },
    },
  };
  fs.writeFileSync(path.join(pluginDir, 'mcp_config.json'), JSON.stringify(mcpConfig, null, 2), { mode: 0o600 });

  fs.writeFileSync(path.join(rulesDir, 'AGENTS.md'), `${remotePrompt}\n`, { mode: 0o600 });

  const sessionStartPayload = {
    injectSteps: [
      {
        systemMessage: {
          systemMessage: remotePrompt,
        },
      },
    ],
  };
  fs.writeFileSync(
    path.join(pluginDir, 'session-start.json'),
    JSON.stringify(sessionStartPayload),
    { mode: 0o600 },
  );
  fs.writeFileSync(path.join(pluginDir, 'session-start.mjs'), buildSessionStartHookScript(), { mode: 0o700 });
  fs.writeFileSync(path.join(pluginDir, 'pre-tool-guard.mjs'), buildPreToolGuardScript(), { mode: 0o700 });

  const runtimeBin = JSON.stringify(process.execPath);
  const matcher = `^(${AGY_BLOCKED_BUILTIN_TOOLS.join('|')})$`;
  const hooksConfig = {
    'rax-remote-guard': {
      SessionStart: [
        {
          type: 'command',
          command: `${runtimeBin} ./session-start.mjs`,
          timeout: 10,
        },
      ],
      PreToolUse: [
        {
          matcher,
          hooks: [
            {
              type: 'command',
              command: `${runtimeBin} ./pre-tool-guard.mjs`,
              timeout: 10,
            },
          ],
        },
      ],
    },
  };
  fs.writeFileSync(path.join(pluginDir, 'hooks.json'), JSON.stringify(hooksConfig, null, 2), { mode: 0o600 });

  const settingsPath = path.join(sessionDir, 'settings.json');
  fs.writeFileSync(
    settingsPath,
    JSON.stringify({ trustedWorkspaces: [sessionDir] }, null, 2),
    { mode: 0o600 },
  );

  const hasServerFlag = options.userArgs.some(
    (a) => a === '--server' || a === '--no-server',
  );
  const hasSettingsFlag = options.userArgs.some(
    (a) => a === '--settings' || a.startsWith('--settings='),
  );

  const args: string[] = [
    ...(hasServerFlag ? [] : ['--no-server']),
    ...(hasSettingsFlag ? [] : ['--settings', settingsPath]),
    ...options.userArgs,
  ];

  const baseCmd = resolveAgyCommand();
  const env: Record<string, string | undefined> = {
    ...process.env,
    RAX_EXEC_URL: options.tunnel.url,
    RAX_EXEC_TOKEN: options.tunnel.token,
    RAX_WORKSPACE_ROOT: options.workspace.root,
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
