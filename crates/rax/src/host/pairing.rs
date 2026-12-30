use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::store::{decode_b64url, encode_b64url};

pub const PAIR_URI_PREFIX: &str = "rax://pair/";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairingBundle {
    pub v: u8,
    pub pk: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    pub tok: String,
    pub exp: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedEndpoint {
    pub address: String,
    pub port: u16,
}

pub fn parse_host_port(input: &str, default_port: u16) -> Result<ParsedEndpoint> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        bail!("empty host:port");
    }

    if let Some(rest_after_open) = trimmed.strip_prefix('[') {
        let end = rest_after_open
            .find(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 address: {input}"))?;
        let address = rest_after_open[..end].to_string();
        let rest = &rest_after_open[end + 1..];
        if rest.is_empty() {
            return Ok(ParsedEndpoint {
                address,
                port: default_port,
            });
        }
        let port_str = rest
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("invalid host:port: {input}"))?;
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port: {input}"))?;
        return Ok(ParsedEndpoint { address, port });
    }

    if let Some(colon) = trimmed.rfind(':') {
        let address = &trimmed[..colon];
        let port_str = &trimmed[colon + 1..];
        if address.is_empty() {
            bail!("invalid host:port: {input}");
        }
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("invalid port: {input}"))?;
        return Ok(ParsedEndpoint {
            address: address.to_string(),
            port,
        });
    }

    Ok(ParsedEndpoint {
        address: trimmed.to_string(),
        port: default_port,
    })
}

pub fn format_host_port(address: &str, port: u16) -> String {
    if address.contains(':') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

pub fn encode_pairing_uri(bundle: &PairingBundle) -> Result<String> {
    let bytes = serde_json::to_vec(bundle)?;
    Ok(format!("{PAIR_URI_PREFIX}{}", encode_b64url(&bytes)))
}

pub fn decode_pairing_uri(uri: &str) -> Result<PairingBundle> {
    let trimmed = uri.trim();
    let encoded = trimmed
        .strip_prefix(PAIR_URI_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("pairing URI must start with \"{PAIR_URI_PREFIX}\""))?;
    let bytes = decode_b64url(encoded).context("malformed pairing URI payload")?;
    let mut bundle: PairingBundle =
        serde_json::from_slice(&bytes).context("malformed pairing URI payload")?;
    if bundle.v != 1 || bundle.pk.is_empty() || bundle.tok.is_empty() {
        bail!("incomplete pairing URI fields");
    }
    let has_addr = bundle
        .addr
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let has_relay = bundle
        .relay
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if !has_addr && !has_relay {
        bail!("pairing URI must specify at least addr or relay");
    }
    let pk_bytes = decode_b64url(&bundle.pk)?;
    if pk_bytes.len() != 32 {
        bail!("invalid host public key length in pairing URI");
    }
    if let Some(addr) = bundle.addr.as_deref() {
        let trimmed_addr = addr.trim().to_string();
        parse_host_port(&trimmed_addr, 19765)?;
        bundle.addr = Some(trimmed_addr);
    }
    if let Some(relay) = bundle.relay.as_deref() {
        bundle.relay = Some(relay.trim().to_string());
    }
    Ok(bundle)
}
