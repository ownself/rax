use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::config::paths::{RaxPaths, resolve_rax_paths};

/// RFC 8410 PKCS#8 v1 DER prefix for 32-byte X25519 private keys (Node/Bun compatible).
pub const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

/// RFC 8410 PKCS#8 v1 DER prefix for 32-byte Ed25519 private keys (Node/Bun compatible).
pub const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_b64url(text: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(text.trim())
        .context("invalid base64url encoding")
}

pub fn sha256_hex(input: &[u8]) -> String {
    hex::encode(Sha256::digest(input))
}

pub fn device_id_from_public_key(public_key: &[u8]) -> String {
    sha256_hex(public_key)[..16].to_string()
}

pub fn now_unix_ms() -> i64 {
    Utc::now().timestamp_millis()
}

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

pub fn encode_pkcs8_x25519(secret_bytes: &[u8; 32]) -> String {
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&X25519_PKCS8_PREFIX);
    der[16..].copy_from_slice(secret_bytes);
    encode_b64url(&der)
}

pub fn decode_pkcs8_x25519(b64: &str) -> Result<[u8; 32]> {
    let der = decode_b64url(b64)?;
    if der.len() < 32 {
        bail!("invalid X25519 PKCS#8 DER length");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&der[der.len() - 32..]);
    Ok(out)
}

pub fn encode_pkcs8_ed25519(seed: &[u8; 32]) -> String {
    let mut der = [0u8; 48];
    der[..16].copy_from_slice(&ED25519_PKCS8_PREFIX);
    der[16..].copy_from_slice(seed);
    encode_b64url(&der)
}

pub fn decode_pkcs8_ed25519(b64: &str) -> Result<[u8; 32]> {
    let der = decode_b64url(b64)?;
    if der.len() < 32 {
        bail!("invalid Ed25519 PKCS#8 DER length");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&der[der.len() - 32..]);
    Ok(out)
}

pub fn random_bytes_vec(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredIdentity {
    pub version: u8,
    pub device_id: String,
    pub name: String,
    pub x25519_private_key_pkcs8: String,
    pub x25519_public_key: String,
    pub ed25519_private_key_pkcs8: String,
    pub ed25519_public_key: String,
    pub created_at: String,
}

#[derive(Clone)]
pub struct LoadedIdentity {
    pub device_id: String,
    pub name: String,
    pub x25519_secret_bytes: [u8; 32],
    pub x25519_public_key: [u8; 32],
    pub x25519_public_key_b64: String,
    pub ed25519_signing_key: SigningKey,
    pub ed25519_public_key: [u8; 32],
    pub ed25519_public_key_b64: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizedPeer {
    pub public_key: String,
    pub device_id: String,
    pub name: String,
    pub added_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedHost {
    pub alias: String,
    pub public_key: String,
    pub device_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_name: Option<String>,
    pub paired_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairingTicketRecord {
    pub id: String,
    pub token_hash: String,
    pub expires_at: i64,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostRuntimeState {
    pub listen_address: String,
    pub listen_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub name: String,
    pub pid: u32,
    pub updated_at: String,
}

pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let rand_suffix = hex::encode(random_bytes_vec(6));
    let tmp = path.with_extension(format!("{}.{}.tmp", std::process::id(), rand_suffix));
    let mut json = serde_json::to_string_pretty(value)?;
    json.push('\n');
    fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    // On Windows, fs::rename may fail if destination exists in some cases; remove-then-rename fallback
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path)?;
    }
    Ok(())
}

pub fn read_json_or_default<T: DeserializeOwned>(path: &Path, default_fn: impl FnOnce() -> T) -> Result<T> {
    match fs::read_to_string(path) {
        Ok(raw) => Ok(serde_json::from_str(&raw)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(default_fn()),
        Err(e) => Err(e.into()),
    }
}

#[derive(Clone, Debug)]
pub struct RaxStore {
    pub paths: RaxPaths,
}

impl RaxStore {
    pub fn new(home_override: Option<PathBuf>) -> Self {
        Self {
            paths: resolve_rax_paths(home_override.as_deref()),
        }
    }

    pub fn load_or_create_identity(&self, default_name: Option<&str>) -> Result<LoadedIdentity> {
        let existing: Option<StoredIdentity> = read_json_or_default(&self.paths.identity_file, || None)?;
        if let Some(s) = existing {
            let x25519_secret_bytes = decode_pkcs8_x25519(&s.x25519_private_key_pkcs8)?;
            let x25519_pub_vec = decode_b64url(&s.x25519_public_key)?;
            let mut x25519_public_key = [0u8; 32];
            if x25519_pub_vec.len() != 32 {
                bail!("invalid stored x25519 public key length");
            }
            x25519_public_key.copy_from_slice(&x25519_pub_vec);

            let ed_seed = decode_pkcs8_ed25519(&s.ed25519_private_key_pkcs8)?;
            let ed25519_signing_key = SigningKey::from_bytes(&ed_seed);
            let ed_pub_vec = decode_b64url(&s.ed25519_public_key)?;
            let mut ed25519_public_key = [0u8; 32];
            if ed_pub_vec.len() != 32 {
                bail!("invalid stored ed25519 public key length");
            }
            ed25519_public_key.copy_from_slice(&ed_pub_vec);

            return Ok(LoadedIdentity {
                device_id: s.device_id,
                name: s.name,
                x25519_secret_bytes,
                x25519_public_key,
                x25519_public_key_b64: s.x25519_public_key,
                ed25519_signing_key,
                ed25519_public_key,
                ed25519_public_key_b64: s.ed25519_public_key,
                created_at: s.created_at,
            });
        }

        let x25519_secret = StaticSecret::random_from_rng(OsRng);
        let x25519_secret_bytes = x25519_secret.to_bytes();
        let x25519_public_key = X25519PublicKey::from(&x25519_secret).to_bytes();
        let x25519_public_key_b64 = encode_b64url(&x25519_public_key);

        let ed25519_signing_key = SigningKey::generate(&mut OsRng);
        let ed_verifying: VerifyingKey = ed25519_signing_key.verifying_key();
        let ed25519_public_key = ed_verifying.to_bytes();
        let ed25519_public_key_b64 = encode_b64url(&ed25519_public_key);

        let device_id = device_id_from_public_key(&x25519_public_key);
        let name = default_name
            .map(str::to_string)
            .unwrap_or_else(|| {
                hostname::get()
                    .ok()
                    .and_then(|s| s.into_string().ok())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| device_id.clone())
            });
        let created_at = now_iso();

        let stored = StoredIdentity {
            version: 1,
            device_id: device_id.clone(),
            name: name.clone(),
            x25519_private_key_pkcs8: encode_pkcs8_x25519(&x25519_secret_bytes),
            x25519_public_key: x25519_public_key_b64.clone(),
            ed25519_private_key_pkcs8: encode_pkcs8_ed25519(&ed25519_signing_key.to_bytes()),
            ed25519_public_key: ed25519_public_key_b64.clone(),
            created_at: created_at.clone(),
        };
        atomic_write_json(&self.paths.identity_file, &stored)?;

        Ok(LoadedIdentity {
            device_id,
            name,
            x25519_secret_bytes,
            x25519_public_key,
            x25519_public_key_b64,
            ed25519_signing_key,
            ed25519_public_key,
            ed25519_public_key_b64,
            created_at,
        })
    }

    // ---- Authorized Peers (Host side) ----

    pub fn list_authorized_peers(&self) -> Result<Vec<AuthorizedPeer>> {
        read_json_or_default(&self.paths.authorized_peers_file, Vec::new)
    }

    pub fn is_peer_authorized(&self, public_key_b64: &str) -> Result<Option<AuthorizedPeer>> {
        Ok(self
            .list_authorized_peers()?
            .into_iter()
            .find(|p| p.public_key == public_key_b64))
    }

    pub fn upsert_authorized_peer(&self, peer: AuthorizedPeer) -> Result<()> {
        let mut peers: Vec<AuthorizedPeer> = self
            .list_authorized_peers()?
            .into_iter()
            .filter(|p| p.public_key != peer.public_key)
            .collect();
        peers.push(peer);
        atomic_write_json(&self.paths.authorized_peers_file, &peers)
    }

    pub fn touch_authorized_peer(&self, public_key_b64: &str) -> Result<()> {
        let mut peers = self.list_authorized_peers()?;
        if let Some(target) = peers.iter_mut().find(|p| p.public_key == public_key_b64) {
            target.last_seen_at = Some(now_iso());
            atomic_write_json(&self.paths.authorized_peers_file, &peers)?;
        }
        Ok(())
    }

    pub fn revoke_authorized_peer(&self, query: &str) -> Result<Vec<AuthorizedPeer>> {
        let peers = self.list_authorized_peers()?;
        let mut removed = Vec::new();
        let mut remaining = Vec::new();
        for p in peers {
            if p.device_id == query || p.name == query || p.public_key == query {
                removed.push(p);
            } else {
                remaining.push(p);
            }
        }
        if !removed.is_empty() {
            atomic_write_json(&self.paths.authorized_peers_file, &remaining)?;
        }
        Ok(removed)
    }

    // ---- Pairing Tickets (Host side) ----

    pub fn list_pairing_tickets(&self, now_ms: i64) -> Result<Vec<PairingTicketRecord>> {
        Ok(read_json_or_default::<Vec<PairingTicketRecord>>(&self.paths.pairing_tickets_file, Vec::new)?
            .into_iter()
            .filter(|t| t.expires_at > now_ms)
            .collect())
    }

    pub fn create_pairing_ticket(&self, ttl_seconds: u64) -> Result<(String, PairingTicketRecord)> {
        let now_ms = now_unix_ms();
        let raw_token = encode_b64url(&random_bytes_vec(24));
        let record = PairingTicketRecord {
            id: hex::encode(random_bytes_vec(6)),
            token_hash: sha256_hex(raw_token.as_bytes()),
            expires_at: now_ms + (ttl_seconds as i64) * 1000,
            created_at: now_iso(),
        };
        let mut active = self.list_pairing_tickets(now_ms)?;
        active.push(record.clone());
        atomic_write_json(&self.paths.pairing_tickets_file, &active)?;
        Ok((raw_token, record))
    }

    pub fn consume_pairing_ticket(&self, raw_token: &str) -> Result<bool> {
        let now_ms = now_unix_ms();
        let hash = sha256_hex(raw_token.as_bytes());
        let mut active = self.list_pairing_tickets(now_ms)?;
        if let Some(idx) = active
            .iter()
            .position(|t| t.token_hash == hash && t.expires_at > now_ms)
        {
            active.remove(idx);
            atomic_write_json(&self.paths.pairing_tickets_file, &active)?;
            return Ok(true);
        }
        Ok(false)
    }

    // ---- Paired Hosts (Client side) ----

    pub fn list_hosts(&self) -> Result<Vec<PairedHost>> {
        read_json_or_default(&self.paths.hosts_file, Vec::new)
    }

    pub fn get_host(&self, alias_or_id: &str) -> Result<Option<PairedHost>> {
        Ok(self
            .list_hosts()?
            .into_iter()
            .find(|h| h.alias == alias_or_id || h.device_id == alias_or_id))
    }

    pub fn upsert_host(&self, host: PairedHost) -> Result<()> {
        let mut hosts: Vec<PairedHost> = self
            .list_hosts()?
            .into_iter()
            .filter(|h| h.alias != host.alias)
            .collect();
        hosts.push(host);
        atomic_write_json(&self.paths.hosts_file, &hosts)
    }

    pub fn remove_host(&self, alias_or_id: &str) -> Result<bool> {
        let hosts = self.list_hosts()?;
        let orig_len = hosts.len();
        let next: Vec<PairedHost> = hosts
            .into_iter()
            .filter(|h| h.alias != alias_or_id && h.device_id != alias_or_id)
            .collect();
        if next.len() == orig_len {
            return Ok(false);
        }
        atomic_write_json(&self.paths.hosts_file, &next)?;
        Ok(true)
    }

    pub fn remove_hosts_by_mesh(&self, mesh_id: &str) -> Result<usize> {
        let hosts = self.list_hosts()?;
        let orig_len = hosts.len();
        let next: Vec<PairedHost> = hosts
            .into_iter()
            .filter(|h| h.mesh_id.as_deref() != Some(mesh_id))
            .collect();
        let removed = orig_len - next.len();
        if removed > 0 {
            atomic_write_json(&self.paths.hosts_file, &next)?;
        }
        Ok(removed)
    }

    // ---- Host runtime state ----

    pub fn save_host_state(&self, state: &HostRuntimeState) -> Result<()> {
        atomic_write_json(&self.paths.host_state_file, state)
    }

    pub fn load_host_state(&self) -> Result<Option<HostRuntimeState>> {
        read_json_or_default(&self.paths.host_state_file, || None)
    }

    pub fn clear_all_local_state(&self, keep_identity: bool) -> Vec<String> {
        let mut targets = vec![
            self.paths.hosts_file.clone(),
            self.paths.authorized_peers_file.clone(),
            self.paths.pairing_tickets_file.clone(),
            self.paths.host_state_file.clone(),
            self.paths.home.join("mesh.json"),
            self.paths.home.join("mesh_invites.json"),
            self.paths.home.join("ca_root.json"),
            self.paths.home.join("ca_roots.json"),
        ];
        if !keep_identity {
            targets.push(self.paths.identity_file.clone());
        }
        let mut removed = Vec::new();
        for file in targets {
            if file.exists() && fs::remove_file(&file).is_ok() {
                if let Some(name) = file.file_name().and_then(|n| n.to_str()) {
                    removed.push(name.to_string());
                }
            }
        }
        removed
    }
}
