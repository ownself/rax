import { describe, expect, test } from 'bun:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  computeRawWin32StdoutMode,
  enableRawStdoutMode,
  WIN32_DISABLE_NEWLINE_AUTO_RETURN,
  WIN32_ENABLE_PROCESSED_OUTPUT,
  WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING,
} from '../src/cli/terminal.ts';
import { LocalExecutor } from '../src/exec/executor.ts';
import { handleExecMcpRequest } from '../src/exec/mcpServer.ts';
import { AGY_BLOCKED_BUILTIN_TOOLS, prepareAgyLaunch } from '../src/host/launchers/agy.ts';
import { createRunTunnel } from '../src/host/tunnel.ts';

async function runHook(scriptPath: string, stdinJson: unknown): Promise<{ exitCode: number; stdout: string }> {
  const proc = Bun.spawn([process.execPath, scriptPath], {
    cwd: path.dirname(scriptPath),
    stdin: new TextEncoder().encode(JSON.stringify(stdinJson)),
    stdout: 'pipe',
    stderr: 'pipe',
  });
  const [stdout, exitCode] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  return { exitCode, stdout };
}

describe('Antigravity (agy) Launcher & Hooks', () => {
  test('prepares workspace plugin, MCP config, settings, and working hooks', async () => {
    const tunnel = await createRunTunnel(async () => ({ status: 200, headers: [] }));
    let spec: ReturnType<typeof prepareAgyLaunch> | null = null;
    try {
      spec = prepareAgyLaunch({
        sessionId: 'agy-sess-01234567',
        tunnel,
        workspace: { root: 'C:/Users/dev/project', platform: 'win32', arch: 'x64', shell: 'bash' },
        userArgs: ['--model', 'Gemini Helium'],
      });

      expect(spec.command).toContain('--no-server');
      expect(spec.command).toContain('--settings');
      expect(spec.command).toContain('--model');
      expect(spec.command).toContain('Gemini Helium');

      const pluginDir = path.join(spec.cwd, '.agents', 'plugins', 'rax');
      const pluginJson = JSON.parse(fs.readFileSync(path.join(pluginDir, 'plugin.json'), 'utf8')) as { name: string };
      expect(pluginJson.name).toBe('rax');

      const mcpJson = JSON.parse(fs.readFileSync(path.join(pluginDir, 'mcp_config.json'), 'utf8')) as {
        mcpServers: { rax_exec: { url: string; headers: { Authorization: string } } };
      };
      expect(mcpJson.mcpServers.rax_exec.url).toBe(`${tunnel.url}/mcp/rax_exec`);
      expect(mcpJson.mcpServers.rax_exec.headers.Authorization).toBe(`Bearer ${tunnel.token}`);

      const rules = fs.readFileSync(path.join(pluginDir, 'rules', 'AGENTS.md'), 'utf8');
      expect(rules).toContain('C:/Users/dev/project');
      expect(rules).toContain('rax_exec');

      const settings = JSON.parse(fs.readFileSync(path.join(spec.cwd, 'settings.json'), 'utf8')) as {
        trustedWorkspaces: string[];
      };
      expect(settings.trustedWorkspaces).toEqual([spec.cwd]);

      const hooksJson = JSON.parse(fs.readFileSync(path.join(pluginDir, 'hooks.json'), 'utf8')) as {
        'rax-remote-guard': {
          SessionStart: Array<{ command: string }>;
          PreToolUse: Array<{ matcher: string; hooks: Array<{ command: string }> }>;
        };
      };
      expect(hooksJson['rax-remote-guard'].SessionStart.length).toBe(1);
      const matcher = new RegExp(hooksJson['rax-remote-guard'].PreToolUse[0]!.matcher);
      for (const tool of AGY_BLOCKED_BUILTIN_TOOLS) {
        expect(matcher.test(tool)).toBe(true);
      }
      expect(matcher.test('mcp_rax_exec_Read')).toBe(false);

      // Verify SessionStart hook output schema
      const startRes = await runHook(path.join(pluginDir, 'session-start.mjs'), {
        conversationId: 'conv-1',
        hookEventName: 'SessionStart',
      });
      expect(startRes.exitCode).toBe(0);
      const startParsed = JSON.parse(startRes.stdout) as {
        injectSteps: Array<{ systemMessage: { systemMessage: string } }>;
      };
      expect(startParsed.injectSteps[0]?.systemMessage?.systemMessage).toContain('C:/Users/dev/project');

      // Verify PreToolUse guard denies local read_file & run_command
      const denyRead = await runHook(path.join(pluginDir, 'pre-tool-guard.mjs'), {
        hookEventName: 'PreToolUse',
        toolCall: { id: 't1', name: 'read_file', args: { Path: '/etc/hostname' } },
      });
      expect(denyRead.exitCode).toBe(0);
      expect(JSON.parse(denyRead.stdout).decision).toBe('deny');

      const denyCmd = await runHook(path.join(pluginDir, 'pre-tool-guard.mjs'), {
        hookEventName: 'PreToolUse',
        toolCall: { id: 't2', name: 'run_command', args: { CommandLine: 'uname -a' } },
      });
      expect(denyCmd.exitCode).toBe(0);
      expect(JSON.parse(denyCmd.stdout).decision).toBe('deny');

      // Verify PreToolUse allows read_file on offloaded .system_generated/steps/ paths
      const allowOffload = await runHook(path.join(pluginDir, 'pre-tool-guard.mjs'), {
        hookEventName: 'PreToolUse',
        toolCall: {
          id: 't3',
          name: 'read_file',
          args: { Path: '/tmp/brain/conv/.system_generated/steps/4/output.txt' },
        },
      });
      expect(allowOffload.exitCode).toBe(0);
      expect(JSON.parse(allowOffload.stdout).decision).toBe('allow');

      const sessionDir = spec.cwd;
      spec.cleanup();
      spec = null;
      expect(fs.existsSync(sessionDir)).toBe(false);
    } finally {
      spec?.cleanup();
      await tunnel.close();
    }
  });

  test('respects user-provided --server and --settings flags without duplicating them', async () => {
    const tunnel = await createRunTunnel(async () => ({ status: 200, headers: [] }));
    const spec = prepareAgyLaunch({
      sessionId: 'agy-flags-01',
      tunnel,
      workspace: { root: '/work', platform: 'linux', arch: 'x64', shell: 'bash' },
      userArgs: ['--server', '--settings=/custom/settings.json'],
    });
    try {
      expect(spec.command).not.toContain('--no-server');
      expect(spec.command.filter((a) => a === '--settings' || a.startsWith('--settings=')).length).toBe(1);
    } finally {
      spec.cleanup();
      await tunnel.close();
    }
  });

  test('MCP server negotiates 2025-11-25 protocol version used by agy', async () => {
    const ws = fs.mkdtempSync(path.join(os.tmpdir(), 'rax-agy-mcp-'));
    try {
      const exec = new LocalExecutor({ workspaceRoot: ws });
      const res = await handleExecMcpRequest(
        exec,
        'POST',
        Buffer.from(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            method: 'initialize',
            params: { protocolVersion: '2025-11-25' },
          }),
          'utf8',
        ),
      );
      expect(res.status).toBe(200);
      const parsed = JSON.parse(res.body!.toString('utf8')) as {
        result: { protocolVersion: string; serverInfo: { name: string } };
      };
      expect(parsed.result.protocolVersion).toBe('2025-11-25');
      expect(parsed.result.serverInfo.name).toBe('rax_exec');
    } finally {
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  test('computes Win32 raw stdout console mode with DISABLE_NEWLINE_AUTO_RETURN and safely no-ops when non-TTY', () => {
    const mode = computeRawWin32StdoutMode(0x0003);
    expect(mode & WIN32_ENABLE_PROCESSED_OUTPUT).toBe(WIN32_ENABLE_PROCESSED_OUTPUT);
    expect(mode & WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING).toBe(WIN32_ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    expect(mode & WIN32_DISABLE_NEWLINE_AUTO_RETURN).toBe(WIN32_DISABLE_NEWLINE_AUTO_RETURN);
    // Preserves existing bits (e.g. ENABLE_WRAP_AT_EOL_OUTPUT = 0x0002)
    expect(mode & 0x0002).toBe(0x0002);

    const restore = enableRawStdoutMode();
    expect(typeof restore).toBe('function');
    restore();
  });
});
