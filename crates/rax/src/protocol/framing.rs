use anyhow::{Result, bail};
use serde::Serialize;
use serde::de::DeserializeOwned;

pub const MAX_CONTROL_FRAME_BYTES: usize = 16 * 1024 * 1024;

pub fn encode_frame<T: Serialize>(message: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_CONTROL_FRAME_BYTES {
        bail!("control frame exceeds max size ({} bytes)", payload.len());
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

#[derive(Default)]
pub struct FrameDecoder {
    buffer: Vec<u8>,
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self { buffer: Vec::new() }
    }

    pub fn push<T: DeserializeOwned>(&mut self, chunk: &[u8]) -> Result<Vec<T>> {
        if chunk.is_empty() {
            return Ok(Vec::new());
        }
        self.buffer.extend_from_slice(chunk);

        let mut messages = Vec::new();
        while self.buffer.len() >= 4 {
            let len = u32::from_be_bytes([
                self.buffer[0],
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
            ]) as usize;
            if len > MAX_CONTROL_FRAME_BYTES {
                self.buffer.clear();
                bail!("incoming frame exceeds max size ({len} bytes)");
            }
            if self.buffer.len() < 4 + len {
                break;
            }
            let body = &self.buffer[4..4 + len];
            let msg: T = serde_json::from_slice(body)?;
            self.buffer.drain(..4 + len);
            messages.push(msg);
        }
        Ok(messages)
    }
}
