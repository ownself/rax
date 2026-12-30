use serde::{Deserialize, Serialize};

use crate::config::ca::{DeviceCertificate, HostEndpointInfo, SignedMeshDirectory};

pub const RAX_PROTOCOL_PROLOGUE: &[u8] = b"rax/v1";
pub const RAX_PROTOCOL_VERSION: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpCandidate {
    pub address: String,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentKind {
    Claude,
    Pi,
    Codex,
    Agy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CodexMode {
    Auto,
    Mcp,
    ExecServer,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceMeta {
    pub root: String,
    pub platform: String,
    pub arch: String,
    pub shell: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "k")]
pub enum HandshakePayload {
    #[serde(rename = "pair")]
    Pair { t: String, n: String },
    #[serde(rename = "auth")]
    Auth { n: String },
    #[serde(rename = "cert")]
    Cert { c: DeviceCertificate },
    #[serde(rename = "mesh_join")]
    MeshJoin { t: String, n: String, m: String },
}

pub fn encode_handshake_payload(payload: &HandshakePayload) -> Vec<u8> {
    serde_json::to_vec(payload).expect("HandshakePayload serialization cannot fail")
}

pub fn decode_handshake_payload(bytes: &[u8]) -> Option<HandshakePayload> {
    if bytes.is_empty() {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    #[serde(rename_all = "camelCase")]
    Hello {
        version: u32,
        device_id: String,
        name: String,
        platform: String,
        arch: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        candidates: Option<Vec<UdpCandidate>>,
    },
    #[serde(rename_all = "camelCase")]
    HelloAck {
        version: u32,
        device_id: String,
        name: String,
        platform: String,
        arch: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        paired: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        available_agents: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        candidates: Option<Vec<UdpCandidate>>,
    },
    #[serde(rename_all = "camelCase")]
    Ping { seq: u32, sent_at: i64 },
    #[serde(rename_all = "camelCase")]
    Pong { seq: u32, sent_at: i64, host_time: i64 },
    #[serde(rename_all = "camelCase")]
    SessionOpen {
        session_id: String,
        agent: AgentKind,
        agent_args: Vec<String>,
        workspace: WorkspaceMeta,
        tty: bool,
        cols: u16,
        rows: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        term: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        colorterm: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        codex_mode: Option<CodexMode>,
        #[serde(skip_serializing_if = "Option::is_none")]
        local_has_codex: Option<bool>,
    },
    #[serde(rename_all = "camelCase")]
    SessionReady { session_id: String, pid: u32 },
    #[serde(rename_all = "camelCase")]
    SessionResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    #[serde(rename_all = "camelCase")]
    SessionExit {
        session_id: String,
        exit_code: Option<i32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        signal: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    SessionClose {
        session_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    #[serde(rename_all = "camelCase")]
    HttpCancel { session_id: String, req_id: u32 },
    #[serde(rename_all = "camelCase")]
    WsOpen {
        session_id: String,
        conn_id: String,
        path: String,
    },
    #[serde(rename_all = "camelCase")]
    WsMessage {
        session_id: String,
        conn_id: String,
        data: String,
    },
    #[serde(rename_all = "camelCase")]
    WsClose { session_id: String, conn_id: String },
    Unpair,
    #[serde(rename_all = "camelCase")]
    UnpairAck { removed: bool },
    #[serde(rename_all = "camelCase")]
    MeshJoinReq {
        mesh_id: String,
        device_name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_endpoint: Option<HostEndpointInfo>,
    },
    #[serde(rename_all = "camelCase")]
    MeshJoinAck {
        mesh_id: String,
        mesh_name: String,
        certificate: DeviceCertificate,
        directory: SignedMeshDirectory,
    },
    #[serde(rename_all = "camelCase")]
    MeshSyncReq {
        mesh_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        since_version: Option<u64>,
    },
    #[serde(rename_all = "camelCase")]
    MeshSyncAck {
        mesh_id: String,
        directory: SignedMeshDirectory,
    },
    #[serde(rename_all = "camelCase")]
    MeshLeaveReq { mesh_id: String },
    #[serde(rename_all = "camelCase")]
    MeshLeaveAck { mesh_id: String, ok: bool },
    #[serde(rename_all = "camelCase")]
    Kicked { reason: String },
    #[serde(rename_all = "camelCase")]
    Error {
        code: String,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
    },
}
