import type { RecvStream, SendStream } from '../../vendor/agent-net-core/wasm/node.mts';
import { StreamKind } from './messages.ts';

export const MAX_HTTP_STREAM_BYTES = 32 * 1024 * 1024;
const MAX_META_BYTES = 256 * 1024;

export interface ReverseHttpReqMeta {
  sessionId: string;
  reqId: number;
  method: string;
  path: string;
  headers: Array<[string, string]>;
}

export interface ReverseHttpResMeta {
  sessionId: string;
  reqId: number;
  status: number;
  headers: Array<[string, string]>;
}

export function encodePtyStreamHeader(kind: typeof StreamKind.PtyIn | typeof StreamKind.PtyOut, sessionId: string): Uint8Array {
  const sidBuf = Buffer.from(sessionId, 'utf8');
  if (sidBuf.byteLength === 0 || sidBuf.byteLength > 255) {
    throw new Error('sessionId length must be 1..255 bytes');
  }
  const out = Buffer.allocUnsafe(2 + sidBuf.byteLength);
  out[0] = kind;
  out[1] = sidBuf.byteLength;
  sidBuf.copy(out, 2);
  return new Uint8Array(out.buffer, out.byteOffset, out.byteLength);
}

export function writeReverseHttpReqStream(stream: SendStream, meta: ReverseHttpReqMeta, body?: Buffer): void {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
  const header = Buffer.allocUnsafe(5 + metaBuf.byteLength);
  header[0] = StreamKind.ReverseHttpReq;
  header.writeUInt32BE(metaBuf.byteLength, 1);
  metaBuf.copy(header, 5);
  stream.write(new Uint8Array(header.buffer, header.byteOffset, header.byteLength));
  if (body && body.byteLength > 0) {
    stream.write(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  stream.finish();
}

export function writeReverseHttpResStream(stream: SendStream, meta: ReverseHttpResMeta, body?: Buffer): void {
  const metaBuf = Buffer.from(JSON.stringify(meta), 'utf8');
  const header = Buffer.allocUnsafe(5 + metaBuf.byteLength);
  header[0] = StreamKind.ReverseHttpRes;
  header.writeUInt32BE(metaBuf.byteLength, 1);
  metaBuf.copy(header, 5);
  stream.write(new Uint8Array(header.buffer, header.byteOffset, header.byteLength));
  if (body && body.byteLength > 0) {
    stream.write(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  stream.finish();
}

export interface IncomingStreamHandlers {
  onPtyIn?(sessionId: string, onData: (chunk: Uint8Array) => void, onEnd: () => void): {
    write: (chunk: Uint8Array) => void;
    end: () => void;
  } | null;
  onPtyOut?(sessionId: string): {
    write: (chunk: Uint8Array) => void;
    end: () => void;
  } | null;
  onReverseHttpReq?(meta: ReverseHttpReqMeta, body: Buffer): void;
  onReverseHttpRes?(meta: ReverseHttpResMeta, body: Buffer): void;
  onError?(err: Error): void;
}

/**
 * Demultiplexes an incoming unidirectional Agent-Net stream by its 1-byte StreamKind header.
 */
export function attachIncomingStream(stream: RecvStream, handlers: IncomingStreamHandlers): void {
  let kind: number | null = null;
  let headerBuf: Buffer = Buffer.alloc(0);

  // PTY streaming state
  let ptySink: { write: (chunk: Uint8Array) => void; end: () => void } | null = null;
  let ptyResolved = false;

  // HTTP buffered state
  let httpMetaLen: number | null = null;
  let httpMeta: ReverseHttpReqMeta | ReverseHttpResMeta | null = null;
  const httpBodyChunks: Buffer[] = [];
  let httpBodyBytes = 0;
  let failed = false;

  const fail = (err: Error) => {
    if (failed) return;
    failed = true;
    handlers.onError?.(err);
  };

  stream.on('data', (rawChunk: Uint8Array) => {
    if (failed || rawChunk.byteLength === 0) return;
    const chunk = Buffer.from(rawChunk.buffer, rawChunk.byteOffset, rawChunk.byteLength);

    if (ptyResolved) {
      ptySink?.write(chunk);
      return;
    }

    if (httpMeta !== null) {
      httpBodyBytes += chunk.byteLength;
      if (httpBodyBytes > MAX_HTTP_STREAM_BYTES) {
        fail(new Error('reverse HTTP stream body exceeds max limit'));
        return;
      }
      httpBodyChunks.push(chunk);
      return;
    }

    headerBuf = headerBuf.length === 0 ? chunk : Buffer.concat([headerBuf, chunk]);

    if (kind === null) {
      kind = headerBuf[0]!;
    }

    if (kind === StreamKind.PtyIn || kind === StreamKind.PtyOut) {
      if (headerBuf.length < 2) return;
      const sidLen = headerBuf[1]!;
      if (headerBuf.length < 2 + sidLen) return;
      const sessionId = headerBuf.subarray(2, 2 + sidLen).toString('utf8');
      const rest = headerBuf.subarray(2 + sidLen);
      headerBuf = Buffer.alloc(0);
      ptyResolved = true;

      if (kind === StreamKind.PtyIn) {
        ptySink = handlers.onPtyIn?.(sessionId, () => {}, () => {}) ?? null;
      } else {
        ptySink = handlers.onPtyOut?.(sessionId) ?? null;
      }
      if (rest.byteLength > 0) {
        ptySink?.write(rest);
      }
      return;
    }

    if (kind === StreamKind.ReverseHttpReq || kind === StreamKind.ReverseHttpRes) {
      if (httpMetaLen === null) {
        if (headerBuf.length < 5) return;
        const len = headerBuf.readUInt32BE(1);
        if (len === 0 || len > MAX_META_BYTES) {
          fail(new Error(`invalid reverse HTTP metadata length: ${len}`));
          return;
        }
        httpMetaLen = len;
      }
      if (headerBuf.length < 5 + httpMetaLen) return;
      try {
        const metaJson = headerBuf.subarray(5, 5 + httpMetaLen).toString('utf8');
        httpMeta = JSON.parse(metaJson) as ReverseHttpReqMeta | ReverseHttpResMeta;
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
        return;
      }
      const rest = headerBuf.subarray(5 + httpMetaLen);
      headerBuf = Buffer.alloc(0);
      if (rest.byteLength > 0) {
        httpBodyBytes += rest.byteLength;
        if (httpBodyBytes > MAX_HTTP_STREAM_BYTES) {
          fail(new Error('reverse HTTP stream body exceeds max limit'));
          return;
        }
        httpBodyChunks.push(rest);
      }
      return;
    }

    fail(new Error(`unknown stream kind: 0x${kind.toString(16)}`));
  });

  stream.on('end', () => {
    if (failed) return;
    if (ptyResolved) {
      ptySink?.end();
      return;
    }
    if (httpMeta !== null) {
      const body = httpBodyChunks.length === 0 ? Buffer.alloc(0) : Buffer.concat(httpBodyChunks);
      if (kind === StreamKind.ReverseHttpReq) {
        handlers.onReverseHttpReq?.(httpMeta as ReverseHttpReqMeta, body);
      } else if (kind === StreamKind.ReverseHttpRes) {
        handlers.onReverseHttpRes?.(httpMeta as ReverseHttpResMeta, body);
      }
    }
  });
}
