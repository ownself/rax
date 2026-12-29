/**
 * Pi extension bridging tool execution back to the local machine via rax RunTunnel (/exec/*).
 * Zero external package dependencies so it loads cleanly across Pi distributions.
 */

interface RaxExecResponse {
  ok?: boolean;
  isError?: boolean;
  content?: Array<{ type: string; text?: string; data?: string; mimeType?: string }>;
  error?: { code?: string; message?: string };
}

interface PiExtensionApi {
  registerTool(tool: {
    name: string;
    label: string;
    description: string;
    promptSnippet?: string;
    parameters: Record<string, unknown>;
    execute: (
      toolCallId: string,
      params: Record<string, unknown>,
      signal?: AbortSignal,
    ) => Promise<{ content: Array<{ type: string; text?: string; data?: string; mimeType?: string }>; details?: unknown }>;
  }): void;
  on?(event: string, handler: (event: Record<string, unknown>) => unknown): void;
}

async function callRaxExec(
  baseUrl: string,
  token: string,
  op: string,
  params: Record<string, unknown>,
  signal?: AbortSignal,
): Promise<{ content: Array<{ type: string; text?: string; data?: string; mimeType?: string }>; details: { remote: true; op: string } }> {
  const response = await fetch(`${baseUrl}/exec/${op}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(params ?? {}),
    signal,
  });

  const rawText = await response.text();
  let parsed: RaxExecResponse;
  try {
    parsed = JSON.parse(rawText) as RaxExecResponse;
  } catch {
    throw new Error(`rax local executor returned non-JSON response (HTTP ${response.status}): ${rawText.slice(0, 200)}`);
  }

  if (!response.ok || parsed.isError || parsed.ok === false) {
    const msg =
      parsed.error?.message ??
      parsed.content?.map((c) => c.text ?? '').filter(Boolean).join('\n') ??
      `rax local executor error (HTTP ${response.status})`;
    throw new Error(msg);
  }

  return {
    content: parsed.content && parsed.content.length > 0 ? parsed.content : [{ type: 'text', text: '' }],
    details: { remote: true, op },
  };
}

export default function piRaxBridge(pi: PiExtensionApi): void {
  const baseUrl = process.env.RAX_EXEC_URL;
  const token = process.env.RAX_EXEC_TOKEN;
  if (!baseUrl || !token) return;

  const workspaceRoot = process.env.RAX_WORKSPACE_ROOT ?? '';
  const platform = process.env.RAX_WORKSPACE_PLATFORM ?? 'unknown';
  const arch = process.env.RAX_WORKSPACE_ARCH ?? '';
  const shell = process.env.RAX_WORKSPACE_SHELL ?? 'sh';

  pi.registerTool({
    name: 'read',
    label: 'Read (local)',
    description:
      'Read the contents of a file on the user local machine. Supports line offset/limit and image files. Paths may be relative to the workspace root or absolute.',
    promptSnippet: 'Read file contents from the local workspace (supports offset/limit and images)',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path to the file to read (relative to workspace or absolute).' },
        offset: { type: 'number', description: '1-based starting line number (optional).' },
        limit: { type: 'number', description: 'Maximum number of lines to read (optional).' },
      },
      required: ['path'],
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'read', params, signal),
  });

  pi.registerTool({
    name: 'write',
    label: 'Write (local)',
    description: 'Create or overwrite a file in the local workspace with the provided UTF-8 text content.',
    promptSnippet: 'Create or overwrite files in the local workspace',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path to the file to write.' },
        content: { type: 'string', description: 'Full UTF-8 content to write.' },
      },
      required: ['path', 'content'],
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'write', params, signal),
  });

  pi.registerTool({
    name: 'edit',
    label: 'Edit (local)',
    description: 'Replace exact text in an existing file in the local workspace.',
    promptSnippet: 'Make exact text edits to files in the local workspace',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Path to the file to edit.' },
        oldText: { type: 'string', description: 'Exact text to find and replace.' },
        newText: { type: 'string', description: 'Replacement text.' },
        replaceAll: { type: 'boolean', description: 'Replace all occurrences (default false).' },
      },
      required: ['path', 'oldText', 'newText'],
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'edit', params, signal),
  });

  pi.registerTool({
    name: 'ls',
    label: 'List Dir (local)',
    description: 'List files and directories inside the local workspace.',
    promptSnippet: 'List directory contents in the local workspace',
    parameters: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Directory path (defaults to workspace root).' },
      },
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'ls', params, signal),
  });

  pi.registerTool({
    name: 'find',
    label: 'Find Files (local)',
    description: 'Find files matching a glob pattern in the local workspace using ripgrep.',
    promptSnippet: 'Find files by glob pattern in the local workspace',
    parameters: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Glob pattern (e.g. "**/*.ts").' },
        path: { type: 'string', description: 'Subdirectory to search (defaults to workspace root).' },
        limit: { type: 'number', description: 'Maximum number of results.' },
      },
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'find', params, signal),
  });

  pi.registerTool({
    name: 'grep',
    label: 'Grep (local)',
    description: 'Search file contents in the local workspace using ripgrep regex.',
    promptSnippet: 'Search file contents with regex in the local workspace',
    parameters: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Regex pattern to search for.' },
        path: { type: 'string', description: 'File or directory to search (defaults to workspace root).' },
        glob: { type: 'string', description: 'Optional glob filter (e.g. "*.ts").' },
        ignoreCase: { type: 'boolean', description: 'Case-insensitive search.' },
        limit: { type: 'number', description: 'Maximum matching lines.' },
      },
      required: ['pattern'],
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'grep', params, signal),
  });

  pi.registerTool({
    name: 'bash',
    label: 'Bash (local)',
    description: `Execute a shell command on the user local machine (${platform}${arch ? `/${arch}` : ''}, shell: ${shell}).`,
    promptSnippet: `Execute shell commands in the local workspace (${platform}, ${shell})`,
    parameters: {
      type: 'object',
      properties: {
        command: { type: 'string', description: 'Shell command to execute.' },
        cwd: { type: 'string', description: 'Working directory (defaults to workspace root).' },
        timeout: { type: 'number', description: 'Timeout in seconds (optional).' },
      },
      required: ['command'],
    },
    execute: async (_id, params, signal) => callRaxExec(baseUrl, token, 'bash', params, signal),
  });

  if (typeof pi.on === 'function') {
    pi.on('before_agent_start', (event) => {
      const current = typeof event.systemPrompt === 'string' ? event.systemPrompt : '';
      const addendum = [
        '',
        '# Remote Workspace (rax)',
        'You are running remotely via rax (Remote Agent eXec). All file, search, and shell tools execute on the user local computer, not on the remote host.',
        `Target OS: ${platform}${arch ? ` (${arch})` : ''}, shell: ${shell}.`,
        `Target workspace root: ${workspaceRoot}`,
        'Use workspace-relative paths (e.g. `src/index.ts`) or paths under the target workspace root.',
      ].join('\n');
      return { systemPrompt: `${current}\n${addendum}` };
    });
  }
}
