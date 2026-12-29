export const RAX_PROTOCOL_PROLOGUE = 'rax/v1';
export const RAX_PROTOCOL_VERSION = 1;

/**
 * Stream kind tags for opened unidirectional Agent-Net streams (Phase 1+ ready).
 */
export const StreamKind = {
  PtyIn: 0x01,
  PtyOut: 0x02,
  ReverseHttpReq: 0x03,
  ReverseHttpRes: 0x04,
  ReverseWs: 0x05,
} as const;

export type HandshakePayload =
  | {
      k: 'pair';
      t: string; // one-time token
      n: string; // client device name
    }
  | {
      k: 'auth';
      n: string; // client device name
    };

export type ControlMessage =
  | {
      type: 'hello';
      version: number;
      deviceId: string;
      name: string;
      platform: string;
      arch: string;
    }
  | {
      type: 'hello_ack';
      version: number;
      deviceId: string;
      name: string;
      platform: string;
      arch: string;
      paired?: boolean;
      availableAgents?: string[];
    }
  | {
      type: 'ping';
      seq: number;
      sentAt: number;
    }
  | {
      type: 'pong';
      seq: number;
      sentAt: number;
      hostTime: number;
    }
  | {
      type: 'kicked';
      reason: string;
    }
  | {
      type: 'error';
      code: string;
      message: string;
    };

export function encodeHandshakePayload(payload: HandshakePayload): Uint8Array {
  return new Uint8Array(Buffer.from(JSON.stringify(payload), 'utf8'));
}

export function decodeHandshakePayload(bytes: Uint8Array): HandshakePayload | null {
  if (bytes.byteLength === 0) return null;
  try {
    const parsed = JSON.parse(Buffer.from(bytes).toString('utf8')) as Partial<HandshakePayload>;
    if (parsed.k === 'pair' && typeof parsed.t === 'string' && typeof parsed.n === 'string') {
      return { k: 'pair', t: parsed.t, n: parsed.n };
    }
    if (parsed.k === 'auth' && typeof parsed.n === 'string') {
      return { k: 'auth', n: parsed.n };
    }
    return null;
  } catch {
    return null;
  }
}
