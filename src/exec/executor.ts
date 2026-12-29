import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import { ExecutorGate } from './gate.ts';
import {
  DEFAULT_MAX_READ_BYTES,
  DEFAULT_MAX_READ_LINES,
  DEFAULT_MAX_SHELL_BYTES,
  realPathOrAncestor,
  resolveWorkspacePath,
  toDisplayPath,
  truncateOutput,
} from './pathNorm.ts';

export interface McpContentItem {
  type: 'text' | 'image';
  text?: string;
  data?: string;
  mimeType?: string;
}

export interface ToolCallResult {
  content: McpContentItem[];
  isError?: boolean;
}

export interface ExecutorToolDefinition {
  name: string;
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, Record<string, unknown>>;
    required?: string[];
  };
}

export interface LocalExecutorOptions {
  workspaceRoot: string;
  allowOutside?: boolean;
  homeDir?: string;
  rgPath?: string;
  shell?: string;
  onAudit?: (event: { tool: string; allowed: boolean; detail: string }) => void;
}

const MAX_IMAGE_BYTES = 10 * 1024 * 1024;
const DEFAULT_BASH_TIMEOUT_MS = 120_000;
const MAX_BASH_TIMEOUT_MS = 600_000;

function textOk(text: string): ToolCallResult {
  return { content: [{ type: 'text', text }] };
}

function textErr(message: string): ToolCallResult {
  return { content: [{ type: 'text', text: message }], isError: true };
}

function detectImageMime(filePath: string, head: Buffer): string | null {
  if (head.length >= 8 && head[0] === 0x89 && head[1] === 0x50 && head[2] === 0x4e && head[3] === 0x47) {
    return 'image/png';
  }
  if (head.length >= 3 && head[0] === 0xff && head[1] === 0xd8 && head[2] === 0xff) {
    return 'image/jpeg';
  }
  if (head.length >= 6 && head.subarray(0, 6).toString('ascii').startsWith('GIF8')) {
    return 'image/gif';
  }
  if (
    head.length >= 12 &&
    head.subarray(0, 4).toString('ascii') === 'RIFF' &&
    head.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'image/webp';
  }
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.png') return 'image/png';
  if (ext === '.jpg' || ext === '.jpeg') return 'image/jpeg';
  if (ext === '.webp') return 'image/webp';
  if (ext === '.gif') return 'image/gif';
  return null;
}

function isProbablyBinary(buf: Buffer): boolean {
  const sample = buf.subarray(0, Math.min(buf.length, 4096));
  for (let i = 0; i < sample.length; i++) {
    if (sample[i] === 0) return true;
  }
  return false;
}

export function detectLocalShell(): { cmd: string; args: (command: string) => string[]; label: string } {
  if (process.platform === 'win32') {
    const bash = typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('bash') : null;
    if (bash) {
      return { cmd: bash, args: (command) => ['-c', command], label: 'bash' };
    }
    const pwsh =
      (typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('pwsh') ?? Bun.which('powershell') : null) ??
      'powershell.exe';
    return { cmd: pwsh, args: (command) => ['-NoProfile', '-Command', command], label: 'powershell' };
  }
  const bash = typeof Bun !== 'undefined' && typeof Bun.which === 'function' ? Bun.which('bash') : null;
  if (bash) {
    return { cmd: bash, args: (command) => ['-lc', command], label: 'bash' };
  }
  return { cmd: '/bin/sh', args: (command) => ['-c', command], label: 'sh' };
}

function detectRgPath(override?: string): string | null {
  if (override) return override;
  if (typeof Bun !== 'undefined' && typeof Bun.which === 'function') {
    return Bun.which('rg');
  }
  return 'rg';
}

export function killProcessTree(child: ChildProcess): void {
  const pid = child.pid;
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true });
    } else {
      try {
        process.kill(-pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }
  } catch {
    /* process may have already exited */
  }
}

export class LocalExecutor {
  readonly workspaceRoot: string;
  readonly gate: ExecutorGate;
  readonly shellInfo: { cmd: string; args: (command: string) => string[]; label: string };
  private readonly rgPath: string | null;
  private readonly onAudit?: LocalExecutorOptions['onAudit'];

  constructor(options: LocalExecutorOptions) {
    this.workspaceRoot = realPathOrAncestor(options.workspaceRoot);
    this.gate = new ExecutorGate({
      workspaceRoot: this.workspaceRoot,
      allowOutside: options.allowOutside,
      homeDir: options.homeDir,
    });
    this.shellInfo = options.shell
      ? { cmd: options.shell, args: (c) => ['-c', c], label: path.basename(options.shell) }
      : detectLocalShell();
    this.rgPath = detectRgPath(options.rgPath);
    this.onAudit = options.onAudit;
  }

  toolDefinitions(): ExecutorToolDefinition[] {
    return [
      {
        name: 'Read',
        description:
          'Read a file from the local workspace (supports line offset/limit and image files). Paths may be relative to the workspace root or absolute.',
        inputSchema: {
          type: 'object',
          properties: {
            file_path: { type: 'string', description: 'Path to the file to read.' },
            offset: { type: 'integer', description: '1-based starting line number (optional).' },
            limit: { type: 'integer', description: 'Maximum number of lines to read (optional).' },
          },
          required: ['file_path'],
        },
      },
      {
        name: 'Write',
        description: 'Create or overwrite a file in the local workspace with the provided full content.',
        inputSchema: {
          type: 'object',
          properties: {
            file_path: { type: 'string', description: 'Path to the file to write.' },
            content: { type: 'string', description: 'Full UTF-8 text content to write.' },
          },
          required: ['file_path', 'content'],
        },
      },
      {
        name: 'Edit',
        description:
          'Replace exact text in an existing local file. Fails if old_string is not found or matches multiple times unless replace_all is true.',
        inputSchema: {
          type: 'object',
          properties: {
            file_path: { type: 'string', description: 'Path to the file to edit.' },
            old_string: { type: 'string', description: 'Exact text to replace.' },
            new_string: { type: 'string', description: 'Replacement text.' },
            replace_all: { type: 'boolean', description: 'Replace all occurrences (default false).' },
          },
          required: ['file_path', 'old_string', 'new_string'],
        },
      },
      {
        name: 'ReadDir',
        description: 'List files and subdirectories in a local workspace directory.',
        inputSchema: {
          type: 'object',
          properties: {
            path: { type: 'string', description: 'Directory path (defaults to workspace root).' },
          },
        },
      },
      {
        name: 'Glob',
        description: 'Find files in the local workspace matching a glob pattern (uses ripgrep --files).',
        inputSchema: {
          type: 'object',
          properties: {
            pattern: { type: 'string', description: 'Glob pattern (e.g. "**/*.ts"). Optional.' },
            path: { type: 'string', description: 'Subdirectory to search (defaults to workspace root).' },
            limit: { type: 'integer', description: 'Maximum files to return (default 200).' },
          },
        },
      },
      {
        name: 'Grep',
        description: 'Search file contents in the local workspace using ripgrep regex.',
        inputSchema: {
          type: 'object',
          properties: {
            pattern: { type: 'string', description: 'Regex pattern to search for.' },
            path: { type: 'string', description: 'Subdirectory or file to search (defaults to workspace root).' },
            glob: { type: 'string', description: 'Optional glob filter (e.g. "*.ts").' },
            case_insensitive: { type: 'boolean', description: 'Case-insensitive search.' },
            limit: { type: 'integer', description: 'Maximum matching lines (default 200).' },
          },
          required: ['pattern'],
        },
      },
      {
        name: 'Bash',
        description: `Execute a shell command in the local workspace (${process.platform}, shell: ${this.shellInfo.label}).`,
        inputSchema: {
          type: 'object',
          properties: {
            command: { type: 'string', description: 'Shell command to execute.' },
            cwd: { type: 'string', description: 'Working directory (defaults to workspace root).' },
            timeout_ms: { type: 'integer', description: 'Timeout in milliseconds (default 120000, max 600000).' },
          },
          required: ['command'],
        },
      },
    ];
  }

  async callTool(name: string, rawArgs: unknown, signal?: AbortSignal): Promise<ToolCallResult> {
    const args = (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs) ? rawArgs : {}) as Record<
      string,
      unknown
    >;

    try {
      switch (name) {
        case 'Read':
          return await this.toolRead(args);
        case 'Write':
          return await this.toolWrite(args);
        case 'Edit':
          return await this.toolEdit(args);
        case 'ReadDir':
          return await this.toolReadDir(args);
        case 'Glob':
          return await this.toolGlob(args, signal);
        case 'Grep':
          return await this.toolGrep(args, signal);
        case 'Bash':
          return await this.toolBash(args, signal);
        default:
          return textErr(`Unknown tool: ${name}`);
      }
    } catch (err) {
      return textErr(err instanceof Error ? err.message : String(err));
    }
  }

  private async toolRead(args: Record<string, unknown>): Promise<ToolCallResult> {
    const filePath = typeof args.file_path === 'string' ? args.file_path : '';
    if (!filePath) return textErr('file_path is required');

    const { real } = resolveWorkspacePath(this.workspaceRoot, filePath);
    const decision = this.gate.checkPath('read', real);
    this.onAudit?.({ tool: 'Read', allowed: decision.allowed, detail: real });
    if (!decision.allowed) return textErr(decision.reason ?? 'read denied');

    const stat = fs.statSync(real);
    if (stat.isDirectory()) return textErr(`"${filePath}" is a directory; use ReadDir instead.`);

    const buf = fs.readFileSync(real);
    const mime = detectImageMime(real, buf);
    if (mime) {
      if (buf.byteLength > MAX_IMAGE_BYTES) {
        return textErr(`Image "${filePath}" exceeds max size (${buf.byteLength} bytes).`);
      }
      return {
        content: [{ type: 'image', data: buf.toString('base64'), mimeType: mime }],
      };
    }

    if (isProbablyBinary(buf)) {
      return textErr(`"${filePath}" appears to be a binary file (${buf.byteLength} bytes).`);
    }

    const text = buf.toString('utf8');
    const lines = text.split(/\r?\n/);
    const offset = typeof args.offset === 'number' && args.offset >= 1 ? Math.floor(args.offset) : 1;
    const limit =
      typeof args.limit === 'number' && args.limit >= 1
        ? Math.min(Math.floor(args.limit), 2000)
        : DEFAULT_MAX_READ_LINES;

    const slice = lines.slice(offset - 1, offset - 1 + limit);
    const formatted: string[] = [];
    let bytes = 0;
    let truncatedByBytes = false;
    for (let i = 0; i < slice.length; i++) {
      const lineStr = `${offset + i}\t${slice[i]}`;
      bytes += Buffer.byteLength(lineStr, 'utf8') + 1;
      if (bytes > DEFAULT_MAX_READ_BYTES && formatted.length > 0) {
        truncatedByBytes = true;
        break;
      }
      formatted.push(lineStr);
    }

    const total = lines.length;
    const shownEnd = offset - 1 + formatted.length;
    let output = formatted.join('\n');
    if (shownEnd < total || truncatedByBytes) {
      output += `\n\n[Showing lines ${offset}-${shownEnd} of ${total}. Pass offset=${shownEnd + 1} to continue.]`;
    }
    return textOk(output);
  }

  private async toolWrite(args: Record<string, unknown>): Promise<ToolCallResult> {
    const filePath = typeof args.file_path === 'string' ? args.file_path : '';
    const content = typeof args.content === 'string' ? args.content : undefined;
    if (!filePath || content === undefined) return textErr('file_path and content are required');

    const { real } = resolveWorkspacePath(this.workspaceRoot, filePath);
    const decision = this.gate.checkPath('write', real);
    this.onAudit?.({ tool: 'Write', allowed: decision.allowed, detail: real });
    if (!decision.allowed) return textErr(decision.reason ?? 'write denied');

    fs.mkdirSync(path.dirname(real), { recursive: true });
    fs.writeFileSync(real, content, 'utf8');
    return textOk(`Wrote ${Buffer.byteLength(content, 'utf8')} bytes to ${toDisplayPath(this.workspaceRoot, real)}`);
  }

  private async toolEdit(args: Record<string, unknown>): Promise<ToolCallResult> {
    const filePath = typeof args.file_path === 'string' ? args.file_path : '';
    const oldStr = typeof args.old_string === 'string' ? args.old_string : undefined;
    const newStr = typeof args.new_string === 'string' ? args.new_string : undefined;
    const replaceAll = args.replace_all === true;
    if (!filePath || oldStr === undefined || newStr === undefined) {
      return textErr('file_path, old_string, and new_string are required');
    }
    if (oldStr.length === 0) return textErr('old_string must be non-empty');

    const { real } = resolveWorkspacePath(this.workspaceRoot, filePath);
    const decision = this.gate.checkPath('write', real);
    this.onAudit?.({ tool: 'Edit', allowed: decision.allowed, detail: real });
    if (!decision.allowed) return textErr(decision.reason ?? 'edit denied');

    const original = fs.readFileSync(real, 'utf8');
    const occurrences = original.split(oldStr).length - 1;
    if (occurrences === 0) return textErr(`old_string not found in ${toDisplayPath(this.workspaceRoot, real)}`);
    if (occurrences > 1 && !replaceAll) {
      return textErr(
        `old_string matched ${occurrences} times in ${toDisplayPath(this.workspaceRoot, real)}; provide more context or set replace_all=true`,
      );
    }

    const updated = replaceAll ? original.split(oldStr).join(newStr) : original.replace(oldStr, newStr);
    fs.writeFileSync(real, updated, 'utf8');
    return textOk(
      `Edited ${toDisplayPath(this.workspaceRoot, real)} (${replaceAll ? occurrences : 1} replacement${occurrences > 1 && replaceAll ? 's' : ''})`,
    );
  }

  private async toolReadDir(args: Record<string, unknown>): Promise<ToolCallResult> {
    const dirArg = typeof args.path === 'string' ? args.path : '';
    const { real } = resolveWorkspacePath(this.workspaceRoot, dirArg);
    const decision = this.gate.checkPath('read', real);
    this.onAudit?.({ tool: 'ReadDir', allowed: decision.allowed, detail: real });
    if (!decision.allowed) return textErr(decision.reason ?? 'readdir denied');

    const entries = fs.readdirSync(real, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    const lines = entries.map((e) => (e.isDirectory() ? `${e.name}/` : e.name));
    return textOk(lines.join('\n') || '(empty directory)');
  }

  private async toolGlob(args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolCallResult> {
    const dirArg = typeof args.path === 'string' ? args.path : '';
    const pattern = typeof args.pattern === 'string' ? args.pattern : undefined;
    const limit = typeof args.limit === 'number' && args.limit > 0 ? Math.min(Math.floor(args.limit), 1000) : 200;

    const { real } = resolveWorkspacePath(this.workspaceRoot, dirArg);
    const decision = this.gate.checkPath('read', real);
    this.onAudit?.({ tool: 'Glob', allowed: decision.allowed, detail: `${real} ${pattern ?? '*'}` });
    if (!decision.allowed) return textErr(decision.reason ?? 'glob denied');

    if (!this.rgPath) return textErr('ripgrep (rg) is not installed on the local machine');

    const rgArgs = ['--files', '--hidden', '--glob', '!.git'];
    if (pattern) rgArgs.push('--glob', pattern);
    const res = await this.runSubprocess(this.rgPath, rgArgs, real, 30_000, signal);
    if (res.exitCode !== 0 && res.exitCode !== 1) {
      return textErr(`rg --files failed (exit ${res.exitCode}): ${res.stderr || res.stdout}`);
    }
    const files = res.stdout
      .split(/\r?\n/)
      .map((l) => l.trim().replace(/\\/g, '/'))
      .filter(Boolean);
    const sliced = files.slice(0, limit);
    let out = sliced.join('\n') || '(no matching files)';
    if (files.length > limit) {
      out += `\n\n[Showing ${limit} of ${files.length} files]`;
    }
    return textOk(out);
  }

  private async toolGrep(args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolCallResult> {
    const pattern = typeof args.pattern === 'string' ? args.pattern : '';
    if (!pattern) return textErr('pattern is required');
    const targetArg = typeof args.path === 'string' ? args.path : '';
    const globFilter = typeof args.glob === 'string' ? args.glob : undefined;
    const caseInsensitive = args.case_insensitive === true;
    const limit = typeof args.limit === 'number' && args.limit > 0 ? Math.min(Math.floor(args.limit), 500) : 200;

    const { real } = resolveWorkspacePath(this.workspaceRoot, targetArg);
    const decision = this.gate.checkPath('read', real);
    this.onAudit?.({ tool: 'Grep', allowed: decision.allowed, detail: `${real} /${pattern}/` });
    if (!decision.allowed) return textErr(decision.reason ?? 'grep denied');

    if (!this.rgPath) return textErr('ripgrep (rg) is not installed on the local machine');

    const rgArgs = ['--line-number', '--no-heading', '--color', 'never', '--max-count', String(limit)];
    if (caseInsensitive) rgArgs.push('-i');
    if (globFilter) rgArgs.push('--glob', globFilter);
    rgArgs.push('--', pattern, '.');

    const stat = fs.statSync(real);
    const cwd = stat.isDirectory() ? real : path.dirname(real);
    if (!stat.isDirectory()) {
      rgArgs[rgArgs.length - 1] = path.basename(real);
    }

    const res = await this.runSubprocess(this.rgPath, rgArgs, cwd, 30_000, signal);
    if (res.exitCode === 1) return textOk('(no matches)');
    if (res.exitCode !== 0) {
      return textErr(`rg failed (exit ${res.exitCode}): ${res.stderr || res.stdout}`);
    }
    const lines = res.stdout.split(/\r?\n/).filter(Boolean);
    const truncated = truncateOutput(lines.slice(0, limit).join('\n'), DEFAULT_MAX_SHELL_BYTES);
    let out = truncated.text;
    if (lines.length > limit) out += `\n\n[Showing first ${limit} of ${lines.length} matches]`;
    return textOk(out);
  }

  private async toolBash(args: Record<string, unknown>, signal?: AbortSignal): Promise<ToolCallResult> {
    const command = typeof args.command === 'string' ? args.command : '';
    if (!command.trim()) return textErr('command is required');
    const cwdArg = typeof args.cwd === 'string' ? args.cwd : '';
    const { real: realCwd } = resolveWorkspacePath(this.workspaceRoot, cwdArg);

    const decision = this.gate.checkExec(command, realCwd);
    this.onAudit?.({ tool: 'Bash', allowed: decision.allowed, detail: command });
    if (!decision.allowed) return textErr(decision.reason ?? 'command denied');

    const rawTimeout = typeof args.timeout_ms === 'number' ? args.timeout_ms : DEFAULT_BASH_TIMEOUT_MS;
    const timeoutMs = Math.max(1_000, Math.min(Math.floor(rawTimeout), MAX_BASH_TIMEOUT_MS));

    const res = await this.runSubprocess(
      this.shellInfo.cmd,
      this.shellInfo.args(command),
      realCwd,
      timeoutMs,
      signal,
    );

    const parts: string[] = [];
    if (res.stdout) parts.push(res.stdout);
    if (res.stderr) parts.push(res.stdout ? `[stderr]\n${res.stderr}` : res.stderr);
    const combined = truncateOutput(parts.join('\n'), DEFAULT_MAX_SHELL_BYTES).text;

    if (res.aborted) {
      return textErr(`${combined}\n\n[Command aborted]`.trim());
    }
    if (res.timedOut) {
      return textErr(`${combined}\n\n[Command timed out after ${timeoutMs}ms]`.trim());
    }
    if (res.exitCode !== 0) {
      return textErr(`${combined}\n\n[Exit code ${res.exitCode}]`.trim());
    }
    return textOk(combined || '(no output)');
  }

  private runSubprocess(
    cmd: string,
    args: string[],
    cwd: string,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<{ stdout: string; stderr: string; exitCode: number | null; timedOut: boolean; aborted: boolean }> {
    return new Promise((resolve) => {
      if (signal?.aborted) {
        resolve({ stdout: '', stderr: '', exitCode: null, timedOut: false, aborted: true });
        return;
      }

      const child = spawn(cmd, args, {
        cwd,
        stdio: ['ignore', 'pipe', 'pipe'],
        detached: process.platform !== 'win32',
        windowsHide: true,
      });

      const outChunks: Buffer[] = [];
      const errChunks: Buffer[] = [];
      let outBytes = 0;
      let errBytes = 0;
      const MAX_CAPTURE = 2 * 1024 * 1024;
      let timedOut = false;
      let aborted = false;
      let settled = false;

      child.stdout?.on('data', (chunk: Buffer) => {
        if (outBytes < MAX_CAPTURE) {
          outChunks.push(chunk);
          outBytes += chunk.byteLength;
        }
      });
      child.stderr?.on('data', (chunk: Buffer) => {
        if (errBytes < MAX_CAPTURE) {
          errChunks.push(chunk);
          errBytes += chunk.byteLength;
        }
      });

      const finish = (exitCode: number | null) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
        resolve({
          stdout: Buffer.concat(outChunks).toString('utf8'),
          stderr: Buffer.concat(errChunks).toString('utf8'),
          exitCode,
          timedOut,
          aborted,
        });
      };

      const onAbort = () => {
        aborted = true;
        killProcessTree(child);
      };

      const timer = setTimeout(() => {
        timedOut = true;
        killProcessTree(child);
      }, timeoutMs);

      signal?.addEventListener('abort', onAbort, { once: true });

      child.on('error', (err) => {
        errChunks.push(Buffer.from(err.message, 'utf8'));
        finish(1);
      });
      child.on('close', (code) => finish(code));
    });
  }
}
