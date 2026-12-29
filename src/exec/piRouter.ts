import type { LocalExecutor, ToolCallResult } from './executor.ts';

export interface PiHttpResponse {
  status: number;
  headers: Array<[string, string]>;
  body?: Buffer;
}

function jsonRes(status: number, payload: unknown): PiHttpResponse {
  return {
    status,
    headers: [['content-type', 'application/json']],
    body: Buffer.from(JSON.stringify(payload), 'utf8'),
  };
}

function mapToolResult(result: ToolCallResult): PiHttpResponse {
  if (result.isError) {
    const message = result.content.map((c) => c.text ?? '').filter(Boolean).join('\n') || 'tool execution failed';
    return jsonRes(200, {
      ok: false,
      isError: true,
      content: result.content,
      error: { code: 'TOOL_ERROR', message },
    });
  }
  return jsonRes(200, {
    ok: true,
    isError: false,
    content: result.content,
  });
}

export async function handlePiExecRequest(
  executor: LocalExecutor,
  method: string,
  requestPath: string,
  body: Buffer | undefined,
  signal?: AbortSignal,
): Promise<PiHttpResponse> {
  if (method !== 'POST') {
    return { status: 405, headers: [['allow', 'POST']], body: Buffer.from('Method Not Allowed', 'utf8') };
  }

  const pathname = requestPath.split('?')[0] ?? '';
  const match = /^\/exec\/([a-z0-9._-]+)$/i.exec(pathname);
  if (!match) {
    return jsonRes(404, { ok: false, error: { code: 'NOT_FOUND', message: `Unknown exec path: ${pathname}` } });
  }
  const op = match[1]!.toLowerCase();

  let params: Record<string, unknown> = {};
  if (body && body.byteLength > 0) {
    try {
      const parsed = JSON.parse(body.toString('utf8'));
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        params = parsed as Record<string, unknown>;
      } else {
        return jsonRes(400, { ok: false, error: { code: 'INVALID_BODY', message: 'Request body must be a JSON object' } });
      }
    } catch {
      return jsonRes(400, { ok: false, error: { code: 'PARSE_ERROR', message: 'Invalid JSON body' } });
    }
  }

  switch (op) {
    case 'read':
    case 'fs.read': {
      const res = await executor.callTool(
        'Read',
        {
          file_path: params.path ?? params.file_path,
          offset: params.offset,
          limit: params.limit,
        },
        signal,
      );
      return mapToolResult(res);
    }
    case 'write':
    case 'fs.write': {
      const res = await executor.callTool(
        'Write',
        {
          file_path: params.path ?? params.file_path,
          content: params.content,
        },
        signal,
      );
      return mapToolResult(res);
    }
    case 'edit':
    case 'fs.edit': {
      const res = await executor.callTool(
        'Edit',
        {
          file_path: params.path ?? params.file_path,
          old_string: params.oldText ?? params.old_string,
          new_string: params.newText ?? params.new_string,
          replace_all: params.replaceAll ?? params.replace_all,
        },
        signal,
      );
      return mapToolResult(res);
    }
    case 'ls':
    case 'readdir':
    case 'fs.readdir': {
      const res = await executor.callTool(
        'ReadDir',
        {
          path: params.path ?? '',
        },
        signal,
      );
      return mapToolResult(res);
    }
    case 'find':
    case 'glob':
    case 'fs.glob': {
      const res = await executor.callTool(
        'Glob',
        {
          pattern: params.pattern,
          path: params.path ?? params.cwd,
          limit: params.limit,
        },
        signal,
      );
      return mapToolResult(res);
    }
    case 'grep':
    case 'pi.grep': {
      const res = await executor.callTool(
        'Grep',
        {
          pattern: params.pattern,
          path: params.path,
          glob: params.glob,
          case_insensitive: params.ignoreCase ?? params.case_insensitive,
          limit: params.limit,
        },
        signal,
      );
      return mapToolResult(res);
    }
    case 'bash':
    case 'exec.run': {
      const timeoutMs =
        typeof params.timeout_ms === 'number'
          ? params.timeout_ms
          : typeof params.timeout === 'number'
            ? params.timeout * 1000
            : undefined;
      const res = await executor.callTool(
        'Bash',
        {
          command: params.command,
          cwd: params.cwd,
          timeout_ms: timeoutMs,
        },
        signal,
      );
      return mapToolResult(res);
    }
    default:
      return jsonRes(404, { ok: false, error: { code: 'UNKNOWN_OP', message: `Unknown exec op: ${op}` } });
  }
}
