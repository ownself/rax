import { randomBytes, timingSafeEqual } from 'node:crypto';

export const TUNNEL_MAX_BODY_BYTES = 32 * 1024 * 1024;
export const MCP_SSE_KEEPALIVE_MS = 15_000;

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

export interface TunnelHandlers {
  http(request: TunnelHttpRequest, signal: AbortSignal): Promise<TunnelHttpResponse>;
  wsOpen?(connId: string, path: string): void;
  wsMessage?(connId: string, data: string): void;
  wsClose?(connId: string): void;
  keepaliveMs?: number;
}

export interface RunTunnel {
  url: string;
  wsUrl: string;
  token: string;
  sendWs(connId: string, data: string): void;
  closeWs(connId: string): void;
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

function authorizedPath(urlPath: string, authHeader: string | null, token: string): string | null {
  const target = urlPath || '/';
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

function parseMcpCancelOrCall(
  method: string,
  requestPath: string,
  body: Buffer,
): { kind: 'call' | 'cancel'; id: string; rawId: string | number } | undefined {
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
      return { kind: 'call', id: `${typeof parsed.id}:${String(parsed.id)}`, rawId: parsed.id };
    }
    const cancelledId = parsed.params?.requestId;
    if (
      parsed.id === undefined &&
      parsed.method === 'notifications/cancelled' &&
      (typeof cancelledId === 'string' || typeof cancelledId === 'number')
    ) {
      return { kind: 'cancel', id: `${typeof cancelledId}:${String(cancelledId)}`, rawId: cancelledId };
    }
  } catch {
    /* not valid JSON-RPC */
  }
  return undefined;
}

function acceptsSse(acceptHeader: string | null): boolean {
  if (!acceptHeader) return false;
  return acceptHeader
    .split(',')
    .some((part) => part.trim().split(';')[0]?.trim().toLowerCase() === 'text/event-stream');
}

interface WsData {
  connId: string;
  path: string;
}

export async function createRunTunnel(
  handlersOrFn: TunnelHandlers | TunnelHandlers['http'],
): Promise<RunTunnel> {
  const handlers: TunnelHandlers = typeof handlersOrFn === 'function' ? { http: handlersOrFn } : handlersOrFn;
  const keepaliveMs = handlers.keepaliveMs ?? MCP_SSE_KEEPALIVE_MS;
  const token = randomBytes(32).toString('base64url');
  const pendingMcpCalls = new Map<string, () => void>();
  const activeAborts = new Set<AbortController>();
  const wsConnections = new Map<string, Bun.ServerWebSocket<WsData>>();
  let nextWsId = 1;
  let closed = false;

  const server = Bun.serve<WsData>({
    hostname: '127.0.0.1',
    port: 0,
    idleTimeout: 255,
    async fetch(req, srv) {
      const parsedUrl = new URL(req.url);
      const urlWithQuery = parsedUrl.pathname + parsedUrl.search;
      const requestPath = authorizedPath(urlWithQuery, req.headers.get('authorization'), token);
      if (requestPath === null) {
        return new Response('Unauthorized', { status: 401, headers: { 'content-type': 'text/plain' } });
      }

      // WebSocket upgrade path (e.g. /ws/exec-server)
      if (req.headers.get('upgrade')?.toLowerCase() === 'websocket') {
        if (!handlers.wsOpen) {
          return new Response('WebSocket not enabled', { status: 404 });
        }
        const connId = `ws_${nextWsId++}`;
        const upgraded = srv.upgrade(req, { data: { connId, path: requestPath } });
        if (upgraded) return undefined as unknown as Response;
        return new Response('WebSocket upgrade failed', { status: 400 });
      }

      const method = req.method || 'GET';
      let body: Buffer | undefined;
      if (method !== 'GET' && method !== 'HEAD') {
        const arr = await req.arrayBuffer();
        if (arr.byteLength > TUNNEL_MAX_BODY_BYTES) {
          return new Response('Request body too large', { status: 413 });
        }
        if (arr.byteLength > 0) {
          body = Buffer.from(arr);
        }
      }

      const mcpEvent = body ? parseMcpCancelOrCall(method, requestPath, body) : undefined;
      if (mcpEvent?.kind === 'cancel') {
        pendingMcpCalls.get(mcpEvent.id)?.();
        pendingMcpCalls.delete(mcpEvent.id);
        return new Response(null, { status: 202 });
      }

      const headers: Array<[string, string]> = [];
      req.headers.forEach((value, key) => {
        const lower = key.toLowerCase();
        if (FORWARDED_HEADERS.has(lower)) {
          headers.push([lower, value]);
        }
      });

      const ac = new AbortController();
      activeAborts.add(ac);
      const onClientAbort = () => ac.abort();
      req.signal.addEventListener('abort', onClientAbort, { once: true });

      const useSse = mcpEvent?.kind === 'call' && acceptsSse(req.headers.get('accept'));

      if (useSse) {
        const encoder = new TextEncoder();
        let keepaliveTimer: ReturnType<typeof setInterval> | null = null;
        let streamClosed = false;

        const stream = new ReadableStream<Uint8Array>({
          start(controller) {
            const finishSse = (payload?: unknown) => {
              if (streamClosed) return;
              streamClosed = true;
              if (keepaliveTimer) {
                clearInterval(keepaliveTimer);
                keepaliveTimer = null;
              }
              req.signal.removeEventListener('abort', onClientAbort);
              activeAborts.delete(ac);
              if (mcpEvent?.kind === 'call') pendingMcpCalls.delete(mcpEvent.id);
              try {
                if (payload !== undefined) {
                  controller.enqueue(encoder.encode(`event: message\ndata: ${JSON.stringify(payload)}\n\n`));
                }
                controller.close();
              } catch {
                /* stream already closed */
              }
            };

            const cancelCall = () => {
              ac.abort();
              finishSse({
                jsonrpc: '2.0',
                id: mcpEvent.rawId,
                error: { code: -32800, message: 'Request cancelled.' },
              });
            };
            pendingMcpCalls.set(mcpEvent.id, cancelCall);

            controller.enqueue(encoder.encode(': waiting\n\n'));
            if (keepaliveMs > 0) {
              keepaliveTimer = setInterval(() => {
                if (streamClosed) return;
                try {
                  controller.enqueue(encoder.encode(': waiting\n\n'));
                } catch {
                  /* stream closed */
                }
              }, keepaliveMs);
              keepaliveTimer.unref?.();
            }

            void handlers
              .http({ method, path: requestPath, headers, body }, ac.signal)
              .then((res) => {
                if (res.status === 200 && res.body) {
                  try {
                    finishSse(JSON.parse(res.body.toString('utf8')));
                    return;
                  } catch {
                    /* fall through to error */
                  }
                }
                finishSse({
                  jsonrpc: '2.0',
                  id: mcpEvent.rawId,
                  error: { code: -32603, message: 'Tool request could not be completed.' },
                });
              })
              .catch((err) => {
                finishSse({
                  jsonrpc: '2.0',
                  id: mcpEvent.rawId,
                  error: {
                    code: ac.signal.aborted ? -32800 : -32603,
                    message: err instanceof Error ? err.message : String(err),
                  },
                });
              });
          },
          cancel() {
            streamClosed = true;
            if (keepaliveTimer) {
              clearInterval(keepaliveTimer);
              keepaliveTimer = null;
            }
            ac.abort();
            req.signal.removeEventListener('abort', onClientAbort);
            activeAborts.delete(ac);
            if (mcpEvent?.kind === 'call') pendingMcpCalls.delete(mcpEvent.id);
          },
        });

        return new Response(stream, {
          status: 200,
          headers: {
            'content-type': 'text/event-stream',
            'cache-control': 'no-cache',
            connection: 'keep-alive',
          },
        });
      }

      const cancelCall = () => ac.abort();
      if (mcpEvent?.kind === 'call') {
        pendingMcpCalls.set(mcpEvent.id, cancelCall);
      }

      try {
        const res = await handlers.http({ method, path: requestPath, headers, body }, ac.signal);
        const outHeaders = new Headers();
        for (const [k, v] of res.headers) {
          outHeaders.set(k, v);
        }
        return new Response(res.body ? new Uint8Array(res.body) : null, { status: res.status, headers: outHeaders });
      } catch (err) {
        const status = ac.signal.aborted ? 499 : 502;
        return new Response(err instanceof Error ? err.message : String(err), {
          status,
          headers: { 'content-type': 'text/plain' },
        });
      } finally {
        req.signal.removeEventListener('abort', onClientAbort);
        activeAborts.delete(ac);
        if (mcpEvent?.kind === 'call' && pendingMcpCalls.get(mcpEvent.id) === cancelCall) {
          pendingMcpCalls.delete(mcpEvent.id);
        }
      }
    },
    websocket: {
      maxPayloadLength: TUNNEL_MAX_BODY_BYTES,
      open(ws) {
        wsConnections.set(ws.data.connId, ws);
        handlers.wsOpen?.(ws.data.connId, ws.data.path);
      },
      message(ws, message) {
        const text = typeof message === 'string' ? message : Buffer.from(message).toString('utf8');
        handlers.wsMessage?.(ws.data.connId, text);
      },
      close(ws) {
        wsConnections.delete(ws.data.connId);
        handlers.wsClose?.(ws.data.connId);
      },
    },
  });

  const url = `http://127.0.0.1:${server.port}`;
  const wsUrl = `ws://127.0.0.1:${server.port}`;

  return {
    url,
    wsUrl,
    token,
    sendWs(connId: string, data: string): void {
      const ws = wsConnections.get(connId);
      if (ws && ws.readyState === 1) {
        ws.send(data);
      }
    },
    closeWs(connId: string): void {
      const ws = wsConnections.get(connId);
      if (ws) {
        wsConnections.delete(connId);
        try {
          ws.close();
        } catch {
          /* ignore */
        }
      }
    },
    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      for (const ac of activeAborts) {
        ac.abort();
      }
      activeAborts.clear();
      pendingMcpCalls.clear();
      for (const ws of wsConnections.values()) {
        try {
          ws.close();
        } catch {
          /* ignore */
        }
      }
      wsConnections.clear();
      server.stop(true);
    },
  };
}
