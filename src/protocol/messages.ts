import type { DeviceCertificate, SignedMeshDirectory } from '../config/ca.ts';

export const RAX_PROTOCOL_PROLOGUE = 'rax/v1';
export const RAX_PROTOCOL_VERSION = 1;

export interface UdpCandidate {
  address: string;
  port: number;
}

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

export type AgentKind = 'claude' | 'pi' | 'codex' | 'agy';
export type CodexMode = 'auto' | 'mcp' | 'exec-server';

export interface WorkspaceMeta {
  root: string;
  platform: string;
  arch: string;
  shell: string;
}

export type HandshakePayload =
  | {
      k: 'pair';
      t: string; // one-time token
      n: string; // client device name
    }
  | {
      k: 'auth';
      n: string; // client device name
    }
  | {
      k: 'cert';
      c: DeviceCertificate; // CA-signed DeviceCertificate for mesh zero-pair auth
    }
  | {
      k: 'mesh_join';
      t: string; // one-time mesh invite token
      n: string; // joining device name
      m: string; // meshId
    };

export type ControlMessage =
  | {
      type: 'hello';
      version: number;
      deviceId: string;
      name: string;
      platform: string;
      arch: string;
      candidates?: UdpCandidate[];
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
      candidates?: UdpCandidate[];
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
      type: 'session_open';
      sessionId: string;
      agent: AgentKind;
      agentArgs: string[];
      workspace: WorkspaceMeta;
      tty: boolean;
      cols: number;
      rows: number;
      term?: string;
      colorterm?: string;
      codexMode?: CodexMode;
      localHasCodex?: boolean;
    }
  | {
      type: 'session_ready';
      sessionId: string;
      pid: number;
    }
  | {
      type: 'session_resize';
      sessionId: string;
      cols: number;
      rows: number;
    }
  | {
      type: 'session_exit';
      sessionId: string;
      exitCode: number | null;
      signal?: string | null;
    }
  | {
      type: 'session_close';
      sessionId: string;
      reason?: string;
    }
  | {
      type: 'http_cancel';
      sessionId: string;
      reqId: number;
    }
  | {
      type: 'ws_open';
      sessionId: string;
      connId: string;
      path: string;
    }
  | {
      type: 'ws_message';
      sessionId: string;
      connId: string;
      data: string;
    }
  | {
      type: 'ws_close';
      sessionId: string;
      connId: string;
    }
  | {
      type: 'unpair';
    }
  | {
      type: 'unpair_ack';
      removed: boolean;
    }
  | {
      type: 'mesh_join_req';
      meshId: string;
      deviceName: string;
      hostEndpoint?: {
        address?: string;
        port?: number;
        relayUrl?: string;
        name?: string;
      };
    }
  | {
      type: 'mesh_join_ack';
      meshId: string;
      meshName: string;
      certificate: DeviceCertificate;
      directory: SignedMeshDirectory;
    }
  | {
      type: 'mesh_sync_req';
      meshId: string;
      sinceVersion?: number;
    }
  | {
      type: 'mesh_sync_ack';
      meshId: string;
      directory: SignedMeshDirectory;
    }
  | {
      type: 'mesh_leave_req';
      meshId: string;
    }
  | {
      type: 'mesh_leave_ack';
      meshId: string;
      ok: boolean;
    }
  | {
      type: 'kicked';
      reason: string;
    }
  | {
      type: 'error';
      code: string;
      message: string;
      sessionId?: string;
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
    if (parsed.k === 'cert' && parsed.c && typeof parsed.c === 'object' && parsed.c.v === 1) {
      return { k: 'cert', c: parsed.c as DeviceCertificate };
    }
    if (
      parsed.k === 'mesh_join' &&
      typeof parsed.t === 'string' &&
      typeof parsed.n === 'string' &&
      typeof parsed.m === 'string'
    ) {
      return { k: 'mesh_join', t: parsed.t, n: parsed.n, m: parsed.m };
    }
    return null;
  } catch {
    return null;
  }
}
