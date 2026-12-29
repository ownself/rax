export const MAX_CONTROL_FRAME_BYTES = 16 * 1024 * 1024;

export function encodeFrame(message: unknown): Uint8Array {
  const payload = Buffer.from(JSON.stringify(message), 'utf8');
  if (payload.byteLength > MAX_CONTROL_FRAME_BYTES) {
    throw new Error(`control frame exceeds max size (${payload.byteLength} bytes)`);
  }
  const frame = Buffer.allocUnsafe(4 + payload.byteLength);
  frame.writeUInt32BE(payload.byteLength, 0);
  payload.copy(frame, 4);
  return new Uint8Array(frame.buffer, frame.byteOffset, frame.byteLength);
}

/**
 * Incremental length-prefixed JSON frame decoder for byte streams (e.g. Agent-Net default stream).
 */
export class FrameDecoder<T = unknown> {
  private buffer: Buffer = Buffer.alloc(0);

  push(chunk: Uint8Array): T[] {
    if (chunk.byteLength === 0) return [];
    const incoming = Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    this.buffer = this.buffer.length === 0 ? incoming : Buffer.concat([this.buffer, incoming]);

    const messages: T[] = [];
    while (this.buffer.length >= 4) {
      const length = this.buffer.readUInt32BE(0);
      if (length > MAX_CONTROL_FRAME_BYTES) {
        this.buffer = Buffer.alloc(0);
        throw new Error(`incoming frame exceeds max size (${length} bytes)`);
      }
      if (this.buffer.length < 4 + length) break;
      const body = this.buffer.subarray(4, 4 + length).toString('utf8');
      this.buffer = this.buffer.subarray(4 + length);
      messages.push(JSON.parse(body) as T);
    }
    return messages;
  }
}
