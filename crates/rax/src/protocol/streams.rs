use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

pub const STREAM_KIND_PTY_IN: u8 = 0x01;
pub const STREAM_KIND_PTY_OUT: u8 = 0x02;
pub const STREAM_KIND_REVERSE_HTTP_REQ: u8 = 0x03;
pub const STREAM_KIND_REVERSE_HTTP_RES: u8 = 0x04;
pub const STREAM_KIND_REVERSE_WS: u8 = 0x05;

pub const MAX_HTTP_STREAM_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_META_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReverseHttpReqMeta {
    pub session_id: String,
    pub req_id: u32,
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReverseHttpResMeta {
    pub session_id: String,
    pub req_id: u32,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

pub fn encode_pty_stream_header(kind: u8, session_id: &str) -> Result<Vec<u8>> {
    let sid = session_id.as_bytes();
    if sid.is_empty() || sid.len() > 255 {
        bail!("sessionId length must be 1..255 bytes");
    }
    let mut out = Vec::with_capacity(2 + sid.len());
    out.push(kind);
    out.push(sid.len() as u8);
    out.extend_from_slice(sid);
    Ok(out)
}

pub fn encode_reverse_http_req(meta: &ReverseHttpReqMeta, body: Option<&[u8]>) -> Result<Vec<u8>> {
    let meta_bytes = serde_json::to_vec(meta)?;
    let mut out = Vec::with_capacity(5 + meta_bytes.len() + body.map_or(0, |b| b.len()));
    out.push(STREAM_KIND_REVERSE_HTTP_REQ);
    out.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&meta_bytes);
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    Ok(out)
}

pub fn encode_reverse_http_res(meta: &ReverseHttpResMeta, body: Option<&[u8]>) -> Result<Vec<u8>> {
    let meta_bytes = serde_json::to_vec(meta)?;
    let mut out = Vec::with_capacity(5 + meta_bytes.len() + body.map_or(0, |b| b.len()));
    out.push(STREAM_KIND_REVERSE_HTTP_RES);
    out.extend_from_slice(&(meta_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&meta_bytes);
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    Ok(out)
}
