use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::transport::agent_net::RaxRecvStream;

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

pub enum DecodedStream {
    PtyIn {
        session_id: String,
        initial: Vec<u8>,
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
    },
    PtyOut {
        session_id: String,
        initial: Vec<u8>,
        rx: mpsc::UnboundedReceiver<Vec<u8>>,
    },
    ReverseHttpReq {
        meta: ReverseHttpReqMeta,
        body: Vec<u8>,
    },
    ReverseHttpRes {
        meta: ReverseHttpResMeta,
        body: Vec<u8>,
    },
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

/// Reads the framing header of an incoming `RaxRecvStream`.
/// - For PTY streams, returns immediately once the header is parsed so chunks stream live.
/// - For Reverse HTTP streams, buffers until EOF (bounded by `MAX_HTTP_STREAM_BYTES`).
pub async fn decode_incoming_stream(mut stream: RaxRecvStream) -> Result<DecodedStream> {
    let mut buf: Vec<u8> = Vec::new();
    while buf.is_empty() {
        match stream.rx.recv().await {
            Some(chunk) => buf.extend_from_slice(&chunk),
            None => bail!("incoming stream closed before kind byte"),
        }
    }
    let kind = buf[0];
    match kind {
        STREAM_KIND_PTY_IN | STREAM_KIND_PTY_OUT => {
            while buf.len() < 2 {
                match stream.rx.recv().await {
                    Some(chunk) => buf.extend_from_slice(&chunk),
                    None => bail!("incoming PTY stream closed before length byte"),
                }
            }
            let sid_len = buf[1] as usize;
            if sid_len == 0 {
                bail!("empty sessionId in PTY stream header");
            }
            let header_len = 2 + sid_len;
            while buf.len() < header_len {
                match stream.rx.recv().await {
                    Some(chunk) => buf.extend_from_slice(&chunk),
                    None => bail!("incoming PTY stream closed before full sessionId"),
                }
            }
            let session_id = String::from_utf8(buf[2..header_len].to_vec())?;
            let initial = buf[header_len..].to_vec();
            if kind == STREAM_KIND_PTY_IN {
                Ok(DecodedStream::PtyIn {
                    session_id,
                    initial,
                    rx: stream.rx,
                })
            } else {
                Ok(DecodedStream::PtyOut {
                    session_id,
                    initial,
                    rx: stream.rx,
                })
            }
        }
        STREAM_KIND_REVERSE_HTTP_REQ | STREAM_KIND_REVERSE_HTTP_RES => {
            while let Some(chunk) = stream.rx.recv().await {
                if buf.len() + chunk.len() > MAX_HTTP_STREAM_BYTES + MAX_META_BYTES + 5 {
                    bail!("reverse HTTP stream exceeded max size");
                }
                buf.extend_from_slice(&chunk);
            }
            if buf.len() < 5 {
                bail!("reverse HTTP stream truncated before meta length");
            }
            let meta_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
            if meta_len > MAX_META_BYTES || buf.len() < 5 + meta_len {
                bail!("invalid reverse HTTP meta length: {meta_len}");
            }
            let meta_slice = &buf[5..5 + meta_len];
            let body = buf[5 + meta_len..].to_vec();
            if kind == STREAM_KIND_REVERSE_HTTP_REQ {
                let meta: ReverseHttpReqMeta = serde_json::from_slice(meta_slice)?;
                Ok(DecodedStream::ReverseHttpReq { meta, body })
            } else {
                let meta: ReverseHttpResMeta = serde_json::from_slice(meta_slice)?;
                Ok(DecodedStream::ReverseHttpRes { meta, body })
            }
        }
        other => bail!("unknown incoming stream kind: 0x{other:02x}"),
    }
}
