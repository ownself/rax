import { randomBytes, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo, Socket } from 'node:net';

export const TUNNEL_MAX_BODY_BYTES = 32 * 1024 * 1024;

export interface TunnelHttpRequest {
  method: string;
  path: string;
  headers: Array<[string, string]>;
  body?: Buffer;
}

export interface TunnelHttpResponse {
  status: number;
  headers: Array<[string, string]>;
  body?: Buffer;
}

export interface RunTunnel {
  url: string;
  token: string;
  close(): Promise<void>;
}

const FORWARDED_HEADERS = new Set([
  'content-type',
  'accept',
  'mcp-session-id',
  'mcp-protocol-version',
  'last-event-id',
]);

function sameToken(given: string, token: string): boolean {
  const a = Buffer.from(given, 'utf8');
  const b = Buffer.from(token, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function authorizedPath(url: string | undefined, authHeader: string | undefined, token: string): string | null {
  const target = url ?? '/';
  const prefix = /^\/t\/([^/?#]+)(\/.*)$/.exec(target);
  if (prefix) {
    try {
      const given = decodeURIComponent(prefix[1]!);
      return sameToken(given, token) ? prefix[2]! : null;
    } catch {
      return null;
    }
  }
  const match = /^Bearer (.+)$/.exec(authHeader ?? '');
  return match && sameToken(match[1]!, token) ? target : null;
}

function readBody(req: IncomingMessage): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.byteLength;
      if (size > TUNNEL_MAX_BODY_BYTES) {
        reject(new Error('request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(chunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function parseMcpCancelOrCall(
  method: string,
  requestPath: string,
  body: Buffer,
): { kind: 'call' | 'cancel'; id: string } | undefined {
  if (method !== 'POST' || requestPath.split('?')[0] !== '/mcp/rax_exec') return undefined;
  try {
    const parsed = JSON.parse(body.toString('utf8')) as {
      jsonrpc?: string;
      id?: string | number;
      method?: string;
      params?: { requestId?: string | number };
    };
    if (parsed?.jsonrpc !== '2.0') return undefined;
    if (parsed.method === 'tools/call' && (typeof parsed.id === 'string' || typeof parsed.id === 'number')) {
      return { kind: 'call', id: `${typeof parsed.id}:${String(parsed.id)}` };
    }
    const cancelledId = parsed.params?.requestId;
    if (
      parsed.id === undefined &&
      parsed.method === 'notifications/cancelled' &&
      (typeof cancelledId === 'string' || typeof cancelledId === 'number')
    ) {
      return { kind: 'cancel', id: `${typeof cancelledId}:${String(cancelledId)}` };
    }
  } catch {
    /* not valid JSON-RPC */
  }
  return undefined;
}

export async function createRunTunnel(
  onHttp: (request: TunnelHttpRequest, signal: AbortSignal) => Promise<TunnelHttpResponse>,
): Promise<RunTunnel> {
  const token = randomBytes(32).toString('base64url');
  const sockets = new Set<Socket>();
  const pendingMcpCalls = new Map<string, () => void>();
  const activeAborts = new Set<AbortController>();
  let closed = false;

  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const requestPath = authorizedPath(req.url, req.headers.authorization, token);
      if (requestPath === null) {
        res.writeHead(401, { 'content-type': 'text/plain' }).end('Unauthorized');
        req.resume();
        return;
      }

      const method = req.method ?? 'GET';
      let body: Buffer | undefined;
      try {
        const buf = await readBody(req);
        if (buf.byteLength > 0) body = buf;
      } catch (err) {
        res.writeHead(413, { 'content-type': 'text/plain' }).end(err instanceof Error ? err.message : 'Body too large');
        return;
      }

      const mcpEvent = body ? parseMcpCancelOrCall(method, requestPath, body) : undefined;
      if (mcpEvent?.kind === 'cancel') {
        pendingMcpCalls.get(mcpEvent.id)?.();
        pendingMcpCalls.delete(mcpEvent.id);
        res.writeHead(202).end();
        return;
      }

      const headers: Array<[string, string]> = [];
      for (const [key, value] of Object.entries(req.headers)) {
        const lower = key.toLowerCase();
        if (!FORWARDED_HEADERS.has(lower) || value === undefined) continue;
        headers.push([lower, Array.isArray(value) ? value.join(', ') : value]);
      }

      const ac = new AbortController();
      activeAborts.add(ac);
      const cancelCall = () => ac.abort();
      if (mcpEvent?.kind === 'call') {
        pendingMcpCalls.set(mcpEvent.id, cancelCall);
      }

      const onClose = () => {
        if (!res.writableEnded) {
          ac.abort();
        }
      };
      res.once('close', onClose);

      try {
        const response = await onHttp({ method, path: requestPath, headers, body }, ac.signal);
        if (res.writableEnded || res.destroyed) return;
        const outHeaders: Record<string, string> = {};
        for (const [k, v] of response.headers) {
          outHeaders[k] = v;
        }
        res.writeHead(response.status, outHeaders);
        res.end(response.body);
      } catch (err) {
        if (!res.writableEnded && !res.destroyed) {
          const status = ac.signal.aborted ? 499 : 502;
          res.writeHead(status, { 'content-type': 'text/plain' });
          res.end(err instanceof Error ? err.message : String(err));
        }
      } finally {
        res.off('close', onClose);
        activeAborts.delete(ac);
        if (mcpEvent?.kind === 'call' && pendingMcpCalls.get(mcpEvent.id) === cancelCall) {
          pendingMcpCalls.delete(mcpEvent.id);
        }
      }
    })();
  });

  server.on('connection', (socket: Socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  const url = `http://127.0.0.1:${addr.port}`;

  return {
    url,
    token,
    close: async () => {
      if (closed) return;
      closed = true;
      for (const ac of activeAborts) {
        ac.abort();
      }
      activeAborts.clear();
      pendingMcpCalls.clear();
      for (const socket of sockets) {
        socket.destroy();
      }
      sockets.clear();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
