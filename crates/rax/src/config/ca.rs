use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::config::store::{
    LoadedIdentity, PairedHost, RaxStore, atomic_write_json, decode_b64url, decode_pkcs8_ed25519,
    device_id_from_public_key, encode_b64url, encode_pkcs8_ed25519, now_iso, now_unix_ms,
    random_bytes_vec, read_json_or_default, sha256_hex,
};
use crate::host::pairing::{format_host_port, parse_host_port};

pub const CERT_URI_PREFIX: &str = "rax://cert/";
pub const JOIN_URI_PREFIX: &str = "rax://join/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertRole {
    Host,
    Client,
    Both,
}

impl CertRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            CertRole::Host => "host",
            CertRole::Client => "client",
            CertRole::Both => "both",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s {
            "host" => Ok(CertRole::Host),
            "client" => Ok(CertRole::Client),
            "both" => Ok(CertRole::Both),
            _ => bail!("invalid role \"{s}\" (must be host, client, or both)"),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceCertificate {
    pub v: u8,
    pub id: String,
    pub name: String,
    pub pk: String,
    pub role: CertRole,
    pub iat: i64,
    pub exp: i64,
    pub root_pk: String,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshHostEntry {
    pub device_id: String,
    pub public_key: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    pub added_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshMemberRecord {
    pub device_id: String,
    pub public_key: String,
    pub name: String,
    pub role: CertRole,
    pub joined_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedMeshDirectory {
    pub v: u8,
    pub mesh_id: String,
    pub mesh_name: String,
    pub root_pk: String,
    pub version: u64,
    pub updated_at: i64,
    pub hosts: Vec<MeshHostEntry>,
    pub revoked_device_ids: Vec<String>,
    pub sig: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshCoordinatorInfo {
    pub device_id: String,
    pub public_key: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshMembership {
    pub mesh_id: String,
    pub mesh_name: String,
    pub root_pk: String,
    pub role: CertRole,
    pub is_coordinator: bool,
    pub coordinator: MeshCoordinatorInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<DeviceCertificate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory: Option<SignedMeshDirectory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<MeshMemberRecord>>,
    pub joined_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshInviteTicket {
    pub id: String,
    pub mesh_id: String,
    pub token_hash: String,
    pub role: CertRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub cert_days: u64,
    pub expires_at: i64,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshInviteBundle {
    pub v: u8,
    pub mesh_id: String,
    pub mesh_name: String,
    pub root_pk: String,
    pub coord_pk: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    pub tok: String,
    pub role: CertRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub exp: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaRootFile {
    pub version: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mesh_id: Option<String>,
    pub name: String,
    pub root_private_key_pkcs8: String,
    pub root_public_key: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedRootEntry {
    pub root_pk: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub added_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeshTrustConfig {
    pub version: u8,
    #[serde(default)]
    pub trusted_roots: Vec<TrustedRootEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<DeviceCertificate>,
    #[serde(default)]
    pub revoked_device_ids: Vec<String>,
    #[serde(default)]
    pub meshes: Vec<MeshMembership>,
}

impl Default for MeshTrustConfig {
    fn default() -> Self {
        Self {
            version: 1,
            trusted_roots: Vec::new(),
            certificate: None,
            revoked_device_ids: Vec::new(),
            meshes: Vec::new(),
        }
    }
}

fn ca_root_path(store: &RaxStore) -> PathBuf {
    store.paths.home.join("ca_root.json")
}

fn ca_roots_path(store: &RaxStore) -> PathBuf {
    store.paths.home.join("ca_roots.json")
}

fn mesh_config_path(store: &RaxStore) -> PathBuf {
    store.paths.home.join("mesh.json")
}

fn mesh_invites_path(store: &RaxStore) -> PathBuf {
    store.paths.home.join("mesh_invites.json")
}

pub fn mesh_id_from_root_pk(root_pk_b64: &str) -> Result<String> {
    let bytes = decode_b64url(root_pk_b64)?;
    Ok(device_id_from_public_key(&bytes))
}

pub fn cert_signing_payload(cert: &DeviceCertificate) -> Vec<u8> {
    format!(
        "rax-cert-v1:{}:{}:{}:{}:{}:{}:{}:{}",
        cert.v,
        cert.id,
        cert.name,
        cert.pk,
        cert.role.as_str(),
        cert.iat,
        cert.exp,
        cert.root_pk
    )
    .into_bytes()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalDirectoryPayload<'a> {
    v: u8,
    mesh_id: &'a str,
    mesh_name: &'a str,
    root_pk: &'a str,
    version: u64,
    updated_at: i64,
    hosts: Vec<&'a MeshHostEntry>,
    revoked_device_ids: Vec<&'a str>,
}

pub fn directory_signing_payload(dir: &SignedMeshDirectory) -> Result<Vec<u8>> {
    let mut hosts: Vec<&MeshHostEntry> = dir.hosts.iter().collect();
    hosts.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    let mut revoked_set: Vec<&str> = dir.revoked_device_ids.iter().map(String::as_str).collect();
    revoked_set.sort_unstable();
    revoked_set.dedup();
    let payload = CanonicalDirectoryPayload {
        v: dir.v,
        mesh_id: &dir.mesh_id,
        mesh_name: &dir.mesh_name,
        root_pk: &dir.root_pk,
        version: dir.version,
        updated_at: dir.updated_at,
        hosts,
        revoked_device_ids: revoked_set,
    };
    let json = serde_json::to_string(&payload)?;
    Ok(format!("rax-mesh-dir-v1:{json}").into_bytes())
}

pub fn encode_cert_uri(cert: &DeviceCertificate) -> Result<String> {
    Ok(format!("{CERT_URI_PREFIX}{}", encode_b64url(&serde_json::to_vec(cert)?)))
}

pub fn decode_cert_uri(uri: &str) -> Result<DeviceCertificate> {
    let encoded = uri
        .trim()
        .strip_prefix(CERT_URI_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("certificate URI must start with \"{CERT_URI_PREFIX}\""))?;
    let bytes = decode_b64url(encoded)?;
    let cert: DeviceCertificate = serde_json::from_slice(&bytes).context("malformed DeviceCertificate")?;
    if cert.v != 1 {
        bail!("unsupported certificate version");
    }
    Ok(cert)
}

pub fn encode_mesh_invite_uri(bundle: &MeshInviteBundle) -> Result<String> {
    Ok(format!(
        "{JOIN_URI_PREFIX}{}",
        encode_b64url(&serde_json::to_vec(bundle)?)
    ))
}

pub fn decode_mesh_invite_uri(uri: &str) -> Result<MeshInviteBundle> {
    let encoded = uri
        .trim()
        .strip_prefix(JOIN_URI_PREFIX)
        .ok_or_else(|| anyhow::anyhow!("mesh invite URI must start with \"{JOIN_URI_PREFIX}\""))?;
    let bytes = decode_b64url(encoded).context("malformed mesh invite URI payload")?;
    let mut bundle: MeshInviteBundle =
        serde_json::from_slice(&bytes).context("malformed mesh invite URI payload")?;
    if bundle.v != 1 || bundle.mesh_id.is_empty() || bundle.tok.is_empty() {
        bail!("incomplete mesh invite URI fields");
    }
    let has_addr = bundle.addr.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
    let has_relay = bundle.relay.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
    if !has_addr && !has_relay {
        bail!("mesh invite URI must specify at least addr or relay");
    }
    if decode_b64url(&bundle.root_pk)?.len() != 32 {
        bail!("invalid CA root public key in mesh invite URI");
    }
    if decode_b64url(&bundle.coord_pk)?.len() != 32 {
        bail!("invalid coordinator public key in mesh invite URI");
    }
    if let Some(addr) = bundle.addr.as_deref() {
        let trimmed = addr.trim().to_string();
        parse_host_port(&trimmed, 19765)?;
        bundle.addr = Some(trimmed);
    }
    if let Some(relay) = bundle.relay.as_deref() {
        bundle.relay = Some(relay.trim().to_string());
    }
    Ok(bundle)
}

pub fn load_mesh_config(store: &RaxStore) -> Result<MeshTrustConfig> {
    read_json_or_default(&mesh_config_path(store), MeshTrustConfig::default)
}

pub fn save_mesh_config(store: &RaxStore, cfg: &MeshTrustConfig) -> Result<()> {
    atomic_write_json(&mesh_config_path(store), cfg)
}

pub fn load_ca_roots(store: &RaxStore) -> Result<Vec<CaRootFile>> {
    let list: Vec<CaRootFile> = read_json_or_default(&ca_roots_path(store), Vec::new)?;
    let legacy: Option<CaRootFile> = read_json_or_default(&ca_root_path(store), || None)?;
    let mut by_pk: BTreeMap<String, CaRootFile> = BTreeMap::new();
    if let Some(mut r) = legacy {
        if r.mesh_id.is_none() {
            r.mesh_id = Some(mesh_id_from_root_pk(&r.root_public_key)?);
        }
        by_pk.insert(r.root_public_key.clone(), r);
    }
    for mut r in list {
        if r.mesh_id.is_none() {
            r.mesh_id = Some(mesh_id_from_root_pk(&r.root_public_key)?);
        }
        by_pk.insert(r.root_public_key.clone(), r);
    }
    Ok(by_pk.into_values().collect())
}

fn save_ca_root_record(store: &RaxStore, mut root: CaRootFile) -> Result<()> {
    if root.mesh_id.is_none() {
        root.mesh_id = Some(mesh_id_from_root_pk(&root.root_public_key)?);
    }
    let mut all: Vec<CaRootFile> = load_ca_roots(store)?
        .into_iter()
        .filter(|r| r.root_public_key != root.root_public_key)
        .collect();
    all.push(root.clone());
    atomic_write_json(&ca_roots_path(store), &all)?;
    if !ca_root_path(store).exists() {
        atomic_write_json(&ca_root_path(store), &root)?;
    }
    Ok(())
}

pub fn load_ca_root(store: &RaxStore) -> Result<Option<CaRootFile>> {
    let legacy: Option<CaRootFile> = read_json_or_default(&ca_root_path(store), || None)?;
    if let Some(mut r) = legacy {
        if r.mesh_id.is_none() {
            r.mesh_id = Some(mesh_id_from_root_pk(&r.root_public_key)?);
        }
        return Ok(Some(r));
    }
    Ok(load_ca_roots(store)?.into_iter().next())
}

pub fn find_ca_root(store: &RaxStore, query: Option<&str>) -> Result<Option<CaRootFile>> {
    let all = load_ca_roots(store)?;
    if all.is_empty() {
        return Ok(None);
    }
    let Some(q) = query else {
        return if all.len() == 1 {
            Ok(Some(all[0].clone()))
        } else {
            load_ca_root(store)
        };
    };
    Ok(all
        .into_iter()
        .find(|r| r.mesh_id.as_deref() == Some(q) || r.name == q || r.root_public_key == q))
}

fn create_fresh_ca_root(store: &RaxStore, name: &str) -> Result<CaRootFile> {
    let signing_key = SigningKey::generate(&mut OsRng);
    let pub_bytes = signing_key.verifying_key().to_bytes();
    let root_public_key = encode_b64url(&pub_bytes);
    let root = CaRootFile {
        version: 1,
        mesh_id: Some(device_id_from_public_key(&pub_bytes)),
        name: name.to_string(),
        root_private_key_pkcs8: encode_pkcs8_ed25519(&signing_key.to_bytes()),
        root_public_key: root_public_key.clone(),
        created_at: now_iso(),
    };
    save_ca_root_record(store, root.clone())?;
    trust_ca_root(store, &root_public_key, Some(name))?;
    Ok(root)
}

pub fn init_ca_root(store: &RaxStore, name: &str) -> Result<CaRootFile> {
    if let Some(existing) = read_json_or_default::<Option<CaRootFile>>(&ca_root_path(store), || None)? {
        let mut r = existing;
        if r.mesh_id.is_none() {
            r.mesh_id = Some(mesh_id_from_root_pk(&r.root_public_key)?);
        }
        return Ok(r);
    }
    create_fresh_ca_root(store, name)
}

pub fn trust_ca_root(store: &RaxStore, root_pk: &str, name: Option<&str>) -> Result<MeshTrustConfig> {
    if decode_b64url(root_pk)?.len() != 32 {
        bail!("invalid CA root public key (expected 32-byte base64url Ed25519 key)");
    }
    let mut cfg = load_mesh_config(store)?;
    if !cfg.trusted_roots.iter().any(|r| r.root_pk == root_pk) {
        cfg.trusted_roots.push(TrustedRootEntry {
            root_pk: root_pk.to_string(),
            name: name.map(str::to_string),
            added_at: now_iso(),
        });
        save_mesh_config(store, &cfg)?;
    }
    Ok(cfg)
}

fn sign_with_ca_root(root: &CaRootFile, payload: &[u8]) -> Result<String> {
    let seed = decode_pkcs8_ed25519(&root.root_private_key_pkcs8)?;
    let signing_key = SigningKey::from_bytes(&seed);
    let sig: Signature = signing_key.sign(payload);
    Ok(encode_b64url(&sig.to_bytes()))
}

pub fn sign_mesh_directory(root: &CaRootFile, mut dir: SignedMeshDirectory) -> Result<SignedMeshDirectory> {
    let payload = directory_signing_payload(&dir)?;
    dir.sig = sign_with_ca_root(root, &payload)?;
    Ok(dir)
}

pub fn verify_signed_mesh_directory(dir: &SignedMeshDirectory, expected_root_pk: &str) -> Result<()> {
    if dir.v != 1 {
        bail!("unsupported directory version");
    }
    if dir.root_pk != expected_root_pk {
        bail!("directory rootPk mismatch");
    }
    if dir.mesh_id != mesh_id_from_root_pk(&dir.root_pk)? {
        bail!("directory meshId mismatch");
    }
    let root_bytes = decode_b64url(&dir.root_pk)?;
    let sig_bytes = decode_b64url(&dir.sig)?;
    let root_arr: [u8; 32] = root_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("malformed directory root key"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("malformed directory signature"))?;
    let verifying = VerifyingKey::from_bytes(&root_arr)?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = directory_signing_payload(dir)?;
    verifying
        .verify(&payload, &sig)
        .map_err(|_| anyhow::anyhow!("invalid directory CA signature"))
}

fn sign_device_cert_with_root(
    root: &CaRootFile,
    public_key_b64: &str,
    name: &str,
    role: CertRole,
    days: u64,
) -> Result<DeviceCertificate> {
    let pk_bytes = decode_b64url(public_key_b64)?;
    if pk_bytes.len() != 32 {
        bail!("invalid device X25519 public key");
    }
    let now_ms = now_unix_ms();
    let id = device_id_from_public_key(&pk_bytes);
    let trimmed_name = name.trim();
    let mut cert = DeviceCertificate {
        v: 1,
        id: id.clone(),
        name: if trimmed_name.is_empty() {
            id
        } else {
            trimmed_name.to_string()
        },
        pk: public_key_b64.to_string(),
        role,
        iat: now_ms,
        exp: now_ms + (days as i64) * 24 * 60 * 60 * 1000,
        root_pk: root.root_public_key.clone(),
        sig: String::new(),
    };
    let payload = cert_signing_payload(&cert);
    cert.sig = sign_with_ca_root(root, &payload)?;
    Ok(cert)
}

pub fn issue_device_certificate(
    store: &RaxStore,
    public_key_b64: &str,
    name: &str,
    role: CertRole,
    days: u64,
    mesh_query: Option<&str>,
) -> Result<(DeviceCertificate, String)> {
    let root = find_ca_root(store, mesh_query)?
        .ok_or_else(|| anyhow::anyhow!("CA root not initialized on this machine; run `rax mesh init` first"))?;
    let cert = sign_device_cert_with_root(&root, public_key_b64, name, role, days)?;
    let uri = encode_cert_uri(&cert)?;
    Ok((cert, uri))
}

pub fn install_device_certificate(store: &RaxStore, uri: &str) -> Result<DeviceCertificate> {
    let cert = decode_cert_uri(uri)?;
    let id = store.load_or_create_identity(None)?;
    if cert.pk != id.x25519_public_key_b64 {
        bail!(
            "certificate public key ({}) does not match local device identity ({})",
            cert.id,
            id.device_id
        );
    }
    let mut cfg = load_mesh_config(store)?;
    if !cfg.trusted_roots.iter().any(|r| r.root_pk == cert.root_pk) {
        cfg.trusted_roots.push(TrustedRootEntry {
            root_pk: cert.root_pk.clone(),
            name: None,
            added_at: now_iso(),
        });
    }
    cfg.certificate = Some(cert.clone());
    save_mesh_config(store, &cfg)?;
    Ok(cert)
}

pub fn revoke_mesh_device(store: &RaxStore, device_id: &str) -> Result<MeshTrustConfig> {
    let mut cfg = load_mesh_config(store)?;
    if !cfg.revoked_device_ids.iter().any(|id| id == device_id) {
        cfg.revoked_device_ids.push(device_id.to_string());
        save_mesh_config(store, &cfg)?;
    }
    Ok(cfg)
}

pub fn is_device_revoked_for_root(cfg: &MeshTrustConfig, root_pk: &str, device_id: &str) -> bool {
    if cfg.revoked_device_ids.iter().any(|id| id == device_id) {
        return true;
    }
    if let Some(m) = cfg.meshes.iter().find(|m| m.root_pk == root_pk) {
        if let Some(dir) = &m.directory {
            if dir.revoked_device_ids.iter().any(|id| id == device_id) {
                return true;
            }
        }
    }
    false
}

pub fn verify_device_certificate(
    cert: &DeviceCertificate,
    peer_public_key: &[u8; 32],
    mesh_config: &MeshTrustConfig,
    required_role: CertRole,
    now_ms: i64,
) -> Result<()> {
    if cert.v != 1 {
        bail!("unsupported cert version");
    }
    let peer_pk_b64 = encode_b64url(peer_public_key);
    let peer_device_id = device_id_from_public_key(peer_public_key);
    if cert.pk != peer_pk_b64 || cert.id != peer_device_id {
        bail!("cert public key mismatch");
    }
    if cert.role != CertRole::Both && cert.role != required_role {
        bail!("cert role {:?} does not allow {:?}", cert.role, required_role);
    }
    if now_ms < cert.iat - 60_000 || now_ms > cert.exp {
        bail!("cert expired or not yet valid");
    }
    if is_device_revoked_for_root(mesh_config, &cert.root_pk, &cert.id) {
        bail!("cert device is revoked");
    }
    if !mesh_config.trusted_roots.iter().any(|r| r.root_pk == cert.root_pk) {
        bail!("untrusted CA root");
    }
    let root_bytes: [u8; 32] = decode_b64url(&cert.root_pk)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("malformed root key"))?;
    let sig_bytes: [u8; 64] = decode_b64url(&cert.sig)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("malformed signature"))?;
    let verifying = VerifyingKey::from_bytes(&root_bytes)?;
    let sig = Signature::from_bytes(&sig_bytes);
    let payload = cert_signing_payload(cert);
    verifying
        .verify(&payload, &sig)
        .map_err(|_| anyhow::anyhow!("invalid CA signature"))
}

// ---- Multi-Mesh Coordinator & Member Operations ----

pub fn list_mesh_memberships(store: &RaxStore) -> Result<Vec<MeshMembership>> {
    Ok(load_mesh_config(store)?.meshes)
}

pub fn find_mesh_membership(store: &RaxStore, query: Option<&str>) -> Result<Option<MeshMembership>> {
    let meshes = list_mesh_memberships(store)?;
    if meshes.is_empty() {
        return Ok(None);
    }
    let Some(q) = query else {
        return Ok(if meshes.len() == 1 {
            Some(meshes[0].clone())
        } else {
            None
        });
    };
    Ok(meshes
        .into_iter()
        .find(|m| m.mesh_id == q || m.mesh_name == q || m.root_pk == q))
}

pub fn upsert_mesh_membership(store: &RaxStore, membership: MeshMembership) -> Result<()> {
    let mut cfg = load_mesh_config(store)?;
    cfg.meshes.retain(|m| m.mesh_id != membership.mesh_id);
    if !cfg.trusted_roots.iter().any(|r| r.root_pk == membership.root_pk) {
        cfg.trusted_roots.push(TrustedRootEntry {
            root_pk: membership.root_pk.clone(),
            name: Some(membership.mesh_name.clone()),
            added_at: now_iso(),
        });
    }
    cfg.meshes.push(membership);
    save_mesh_config(store, &cfg)
}

pub fn remove_mesh_membership(
    store: &RaxStore,
    query: &str,
) -> Result<(Option<MeshMembership>, usize)> {
    let mut cfg = load_mesh_config(store)?;
    let Some(idx) = cfg
        .meshes
        .iter()
        .position(|m| m.mesh_id == query || m.mesh_name == query || m.root_pk == query)
    else {
        return Ok((None, 0));
    };
    let target = cfg.meshes.remove(idx);
    cfg.trusted_roots.retain(|r| r.root_pk != target.root_pk);
    if cfg.certificate.as_ref().map(|c| c.root_pk.as_str()) == Some(target.root_pk.as_str()) {
        cfg.certificate = None;
    }
    save_mesh_config(store, &cfg)?;

    let roots: Vec<CaRootFile> = load_ca_roots(store)?
        .into_iter()
        .filter(|r| r.root_public_key != target.root_pk)
        .collect();
    if !roots.is_empty() {
        atomic_write_json(&ca_roots_path(store), &roots)?;
    } else if ca_roots_path(store).exists() {
        let _ = fs::remove_file(ca_roots_path(store));
    }
    if let Some(legacy) = read_json_or_default::<Option<CaRootFile>>(&ca_root_path(store), || None)? {
        if legacy.root_public_key == target.root_pk {
            let _ = fs::remove_file(ca_root_path(store));
        }
    }

    let removed_hosts = store.remove_hosts_by_mesh(&target.mesh_id)?;
    Ok((Some(target), removed_hosts))
}

#[derive(Default)]
pub struct InitMeshOptions {
    pub name: Option<String>,
    pub coordinator_name: Option<String>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub relay_url: Option<String>,
}

pub fn init_mesh(store: &RaxStore, options: InitMeshOptions) -> Result<MeshMembership> {
    let mesh_name = options
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
        .to_string();

    if let Some(mut existing) = list_mesh_memberships(store)?
        .into_iter()
        .find(|m| m.mesh_name == mesh_name && m.is_coordinator)
    {
        let mut changed = false;
        if let (Some(addr), Some(port)) = (options.address, options.port) {
            if existing.coordinator.address.as_deref() != Some(&addr) || existing.coordinator.port != Some(port) {
                existing.coordinator.address = Some(addr);
                existing.coordinator.port = Some(port);
                changed = true;
            }
        }
        if let Some(relay) = options.relay_url {
            if existing.coordinator.relay_url.as_deref() != Some(&relay) {
                existing.coordinator.relay_url = Some(relay);
                changed = true;
            }
        }
        if changed {
            if let (Some(root), Some(mut dir)) = (find_ca_root(store, Some(&existing.mesh_id))?, existing.directory.clone()) {
                if let Some(self_host) = dir.hosts.iter_mut().find(|h| h.device_id == existing.coordinator.device_id) {
                    self_host.address = existing.coordinator.address.clone();
                    self_host.port = existing.coordinator.port;
                    self_host.relay_url = existing.coordinator.relay_url.clone();
                }
                dir.version += 1;
                dir.updated_at = now_unix_ms();
                existing.directory = Some(sign_mesh_directory(&root, dir)?);
                upsert_mesh_membership(store, existing.clone())?;
            }
        }
        return Ok(existing);
    }

    let identity = store.load_or_create_identity(options.coordinator_name.as_deref())?;
    let state = store.load_host_state()?;
    let coord_name = options
        .coordinator_name
        .or_else(|| state.as_ref().map(|s| s.name.clone()))
        .unwrap_or_else(|| identity.name.clone());

    let mut address = options.address;
    let mut port = options.port;
    let relay_url = options.relay_url.or_else(|| state.as_ref().and_then(|s| s.relay_url.clone()));

    if address.is_none() {
        if let Some(st) = &state {
            if let Some(pub_addr) = &st.public_address {
                let parsed = parse_host_port(pub_addr, if st.listen_port > 0 { st.listen_port } else { 19765 })?;
                address = Some(parsed.address);
                port = Some(parsed.port);
            } else if st.listen_port > 0 {
                address = Some(if st.listen_address == "0.0.0.0" {
                    "127.0.0.1".to_string()
                } else {
                    st.listen_address.clone()
                });
                port = Some(st.listen_port);
            }
        }
    }

    let root = create_fresh_ca_root(store, &mesh_name)?;
    let mesh_id = root.mesh_id.clone().unwrap();
    let now_str = now_iso();

    let self_cert = sign_device_cert_with_root(
        &root,
        &identity.x25519_public_key_b64,
        &coord_name,
        CertRole::Both,
        365,
    )?;

    let hosts = vec![MeshHostEntry {
        device_id: identity.device_id.clone(),
        public_key: identity.x25519_public_key_b64.clone(),
        name: coord_name.clone(),
        address: address.clone(),
        port,
        relay_url: relay_url.clone(),
        added_at: now_str.clone(),
    }];

    let directory = sign_mesh_directory(
        &root,
        SignedMeshDirectory {
            v: 1,
            mesh_id: mesh_id.clone(),
            mesh_name: mesh_name.clone(),
            root_pk: root.root_public_key.clone(),
            version: 1,
            updated_at: now_unix_ms(),
            hosts,
            revoked_device_ids: Vec::new(),
            sig: String::new(),
        },
    )?;

    let membership = MeshMembership {
        mesh_id,
        mesh_name,
        root_pk: root.root_public_key,
        role: CertRole::Both,
        is_coordinator: true,
        coordinator: MeshCoordinatorInfo {
            device_id: identity.device_id.clone(),
            public_key: identity.x25519_public_key_b64.clone(),
            name: coord_name.clone(),
            address,
            port,
            relay_url,
        },
        certificate: Some(self_cert),
        directory: Some(directory),
        members: Some(vec![MeshMemberRecord {
            device_id: identity.device_id,
            public_key: identity.x25519_public_key_b64,
            name: coord_name,
            role: CertRole::Both,
            joined_at: now_str.clone(),
            revoked_at: None,
        }]),
        joined_at: now_str,
    };

    upsert_mesh_membership(store, membership.clone())?;
    Ok(membership)
}

pub fn list_mesh_invite_tickets(store: &RaxStore, now_ms: i64) -> Result<Vec<MeshInviteTicket>> {
    Ok(read_json_or_default::<Vec<MeshInviteTicket>>(&mesh_invites_path(store), Vec::new)?
        .into_iter()
        .filter(|t| t.expires_at > now_ms)
        .collect())
}

pub struct CreateInviteOptions {
    pub mesh_query: Option<String>,
    pub role: CertRole,
    pub name: Option<String>,
    pub ttl_seconds: u64,
    pub cert_days: u64,
    pub public_addr_override: Option<String>,
    pub relay_url_override: Option<String>,
}

impl Default for CreateInviteOptions {
    fn default() -> Self {
        Self {
            mesh_query: None,
            role: CertRole::Client,
            name: None,
            ttl_seconds: 600,
            cert_days: 90,
            public_addr_override: None,
            relay_url_override: None,
        }
    }
}

pub fn create_mesh_invite(
    store: &RaxStore,
    options: CreateInviteOptions,
) -> Result<(String, i64, MeshMembership)> {
    let coordinators: Vec<MeshMembership> = list_mesh_memberships(store)?
        .into_iter()
        .filter(|m| m.is_coordinator)
        .collect();
    let mesh = match options.mesh_query.as_deref() {
        Some(q) => coordinators
            .iter()
            .find(|m| m.mesh_id == q || m.mesh_name == q)
            .cloned(),
        None if coordinators.len() == 1 => Some(coordinators[0].clone()),
        None => None,
    };
    let Some(mesh) = mesh else {
        if coordinators.is_empty() {
            bail!("no Mesh coordinator initialized on this machine; run `rax mesh init` first");
        }
        let names: Vec<&str> = coordinators.iter().map(|m| m.mesh_name.as_str()).collect();
        bail!("multiple Meshes found ({}); specify --mesh <name>", names.join(", "));
    };

    let state = store.load_host_state()?;
    let mut addr = options.public_addr_override;
    if addr.is_none() {
        if let (Some(a), Some(p)) = (&mesh.coordinator.address, mesh.coordinator.port) {
            addr = Some(format_host_port(a, p));
        }
    }
    if addr.is_none() {
        if let Some(st) = &state {
            if let Some(pub_addr) = &st.public_address {
                addr = Some(pub_addr.clone());
            } else if st.listen_port > 0 {
                let h = if st.listen_address == "0.0.0.0" {
                    "127.0.0.1"
                } else {
                    &st.listen_address
                };
                addr = Some(format_host_port(h, st.listen_port));
            }
        }
    }
    let relay = options
        .relay_url_override
        .or_else(|| mesh.coordinator.relay_url.clone())
        .or_else(|| state.as_ref().and_then(|s| s.relay_url.clone()));

    if addr.is_none() && relay.is_none() {
        bail!("cannot determine coordinator address or relay; pass --public-addr <host:port> or --relay <ws://...>");
    }
    if let Some(a) = &addr {
        parse_host_port(a, 19765)?;
    }

    let now_ms = now_unix_ms();
    let raw_token = encode_b64url(&random_bytes_vec(24));
    let expires_at = now_ms + (options.ttl_seconds as i64) * 1000;
    let ticket = MeshInviteTicket {
        id: hex::encode(random_bytes_vec(6)),
        mesh_id: mesh.mesh_id.clone(),
        token_hash: sha256_hex(raw_token.as_bytes()),
        role: options.role,
        name: options.name.clone(),
        cert_days: options.cert_days,
        expires_at,
        created_at: now_iso(),
    };

    let mut active = list_mesh_invite_tickets(store, now_ms)?;
    active.push(ticket);
    atomic_write_json(&mesh_invites_path(store), &active)?;

    let uri = encode_mesh_invite_uri(&MeshInviteBundle {
        v: 1,
        mesh_id: mesh.mesh_id.clone(),
        mesh_name: mesh.mesh_name.clone(),
        root_pk: mesh.root_pk.clone(),
        coord_pk: mesh.coordinator.public_key.clone(),
        addr,
        relay,
        tok: raw_token,
        role: options.role,
        name: options.name,
        exp: expires_at,
    })?;

    Ok((uri, expires_at, mesh))
}

pub fn consume_mesh_invite(store: &RaxStore, mesh_id: &str, raw_token: &str) -> Result<Option<MeshInviteTicket>> {
    let now_ms = now_unix_ms();
    let hash = sha256_hex(raw_token.as_bytes());
    let mut active = list_mesh_invite_tickets(store, now_ms)?;
    if let Some(idx) = active
        .iter()
        .position(|t| t.mesh_id == mesh_id && t.token_hash == hash && t.expires_at > now_ms)
    {
        let ticket = active.remove(idx);
        atomic_write_json(&mesh_invites_path(store), &active)?;
        return Ok(Some(ticket));
    }
    Ok(None)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostEndpointInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

pub fn enroll_mesh_member(
    store: &RaxStore,
    mesh_id: &str,
    public_key_b64: &str,
    name: &str,
    role: CertRole,
    cert_days: u64,
    host_endpoint: Option<HostEndpointInfo>,
) -> Result<(DeviceCertificate, SignedMeshDirectory, String)> {
    let mut cfg = load_mesh_config(store)?;
    let mesh = cfg
        .meshes
        .iter_mut()
        .find(|m| m.mesh_id == mesh_id && m.is_coordinator)
        .ok_or_else(|| anyhow::anyhow!("mesh coordinator not found for meshId={mesh_id}"))?;
    let current_dir = mesh
        .directory
        .clone()
        .ok_or_else(|| anyhow::anyhow!("mesh directory missing on coordinator"))?;
    let root = find_ca_root(store, Some(&mesh.mesh_id))?
        .ok_or_else(|| anyhow::anyhow!("CA root private key missing for mesh \"{}\"", mesh.mesh_name))?;

    let pk_bytes = decode_b64url(public_key_b64)?;
    let device_id = device_id_from_public_key(&pk_bytes);
    let member_name = if name.trim().is_empty() {
        device_id.clone()
    } else {
        name.trim().to_string()
    };
    let now_str = now_iso();

    let certificate = sign_device_cert_with_root(&root, public_key_b64, &member_name, role, cert_days)?;

    let members = mesh.members.get_or_insert_with(Vec::new);
    members.retain(|m| m.device_id != device_id);
    members.push(MeshMemberRecord {
        device_id: device_id.clone(),
        public_key: public_key_b64.to_string(),
        name: member_name.clone(),
        role,
        joined_at: now_str.clone(),
        revoked_at: None,
    });

    let revoked_device_ids: Vec<String> = current_dir
        .revoked_device_ids
        .into_iter()
        .filter(|id| id != &device_id)
        .collect();
    cfg.revoked_device_ids.retain(|id| id != &device_id);

    let mut hosts = current_dir.hosts;
    if matches!(role, CertRole::Host | CertRole::Both) {
        if let Some(ep) = host_endpoint {
            if (ep.address.is_some() && ep.port.is_some()) || ep.relay_url.is_some() {
                hosts.retain(|h| h.device_id != device_id);
                hosts.push(MeshHostEntry {
                    device_id: device_id.clone(),
                    public_key: public_key_b64.to_string(),
                    name: ep
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&member_name)
                        .to_string(),
                    address: ep.address,
                    port: ep.port,
                    relay_url: ep.relay_url,
                    added_at: now_str,
                });
            }
        }
    }

    let directory = sign_mesh_directory(
        &root,
        SignedMeshDirectory {
            v: 1,
            mesh_id: mesh.mesh_id.clone(),
            mesh_name: mesh.mesh_name.clone(),
            root_pk: mesh.root_pk.clone(),
            version: current_dir.version + 1,
            updated_at: now_unix_ms(),
            hosts,
            revoked_device_ids,
            sig: String::new(),
        },
    )?;

    let mesh_name = mesh.mesh_name.clone();
    mesh.directory = Some(directory.clone());
    save_mesh_config(store, &cfg)?;

    Ok((certificate, directory, mesh_name))
}

pub struct RevokeMemberResult {
    pub mesh_name: String,
    pub mesh_id: String,
    pub revoked_device_id: String,
    pub revoked_name: Option<String>,
    pub directory: SignedMeshDirectory,
}

pub fn revoke_mesh_member_on_coordinator(
    store: &RaxStore,
    query: &str,
    mesh_query: Option<&str>,
) -> Result<RevokeMemberResult> {
    let mut cfg = load_mesh_config(store)?;
    let coord_indices: Vec<usize> = cfg
        .meshes
        .iter()
        .enumerate()
        .filter(|(_, m)| m.is_coordinator)
        .map(|(i, _)| i)
        .collect();

    let target_idx = match mesh_query {
        Some(q) => coord_indices
            .iter()
            .copied()
            .find(|&i| cfg.meshes[i].mesh_id == q || cfg.meshes[i].mesh_name == q),
        None if coord_indices.len() == 1 => Some(coord_indices[0]),
        None => None,
    };
    let Some(idx) = target_idx else {
        if coord_indices.is_empty() {
            bail!("no Mesh coordinator initialized on this machine");
        }
        let names: Vec<&str> = coord_indices
            .iter()
            .map(|&i| cfg.meshes[i].mesh_name.as_str())
            .collect();
        bail!("multiple Meshes found ({}); specify --mesh <name>", names.join(", "));
    };

    let mesh = &mut cfg.meshes[idx];
    let current_dir = mesh
        .directory
        .clone()
        .ok_or_else(|| anyhow::anyhow!("mesh directory missing on coordinator"))?;
    let root = find_ca_root(store, Some(&mesh.mesh_id))?
        .ok_or_else(|| anyhow::anyhow!("CA root private key missing for mesh \"{}\"", mesh.mesh_name))?;

    let member_match = mesh
        .members
        .as_mut()
        .and_then(|list| list.iter_mut().find(|m| m.device_id == query || m.name == query || m.public_key == query));
    let mut target_device_id = query.to_string();
    let mut target_name: Option<String> = None;

    if let Some(mem) = member_match {
        mem.revoked_at = Some(now_iso());
        target_device_id = mem.device_id.clone();
        target_name = Some(mem.name.clone());
    } else if let Some(host_entry) = current_dir
        .hosts
        .iter()
        .find(|h| h.device_id == query || h.name == query || h.public_key == query)
    {
        target_device_id = host_entry.device_id.clone();
        target_name = Some(host_entry.name.clone());
    }

    let mut revoked_device_ids = current_dir.revoked_device_ids;
    if !revoked_device_ids.iter().any(|id| id == &target_device_id) {
        revoked_device_ids.push(target_device_id.clone());
    }
    let hosts: Vec<MeshHostEntry> = current_dir
        .hosts
        .into_iter()
        .filter(|h| h.device_id != target_device_id)
        .collect();

    let directory = sign_mesh_directory(
        &root,
        SignedMeshDirectory {
            v: 1,
            mesh_id: mesh.mesh_id.clone(),
            mesh_name: mesh.mesh_name.clone(),
            root_pk: mesh.root_pk.clone(),
            version: current_dir.version + 1,
            updated_at: now_unix_ms(),
            hosts,
            revoked_device_ids,
            sig: String::new(),
        },
    )?;

    let mesh_name = mesh.mesh_name.clone();
    let mesh_id = mesh.mesh_id.clone();
    mesh.directory = Some(directory.clone());
    save_mesh_config(store, &cfg)?;

    Ok(RevokeMemberResult {
        mesh_name,
        mesh_id,
        revoked_device_id: target_device_id,
        revoked_name: target_name,
        directory,
    })
}

pub struct ApplyDirectoryResult {
    pub applied: bool,
    pub synced_hosts: usize,
    pub removed_hosts: usize,
    pub reason: Option<String>,
}

pub fn apply_mesh_directory(
    store: &RaxStore,
    dir: &SignedMeshDirectory,
    local_device_id: &str,
) -> Result<ApplyDirectoryResult> {
    let mut cfg = load_mesh_config(store)?;
    let Some(mesh) = cfg.meshes.iter_mut().find(|m| m.mesh_id == dir.mesh_id) else {
        return Ok(ApplyDirectoryResult {
            applied: false,
            synced_hosts: 0,
            removed_hosts: 0,
            reason: Some("unknown mesh".to_string()),
        });
    };

    if let Err(err) = verify_signed_mesh_directory(dir, &mesh.root_pk) {
        return Ok(ApplyDirectoryResult {
            applied: false,
            synced_hosts: 0,
            removed_hosts: 0,
            reason: Some(err.to_string()),
        });
    }
    if let Some(prev) = &mesh.directory {
        if dir.version < prev.version {
            return Ok(ApplyDirectoryResult {
                applied: false,
                synced_hosts: 0,
                removed_hosts: 0,
                reason: Some("stale directory version".to_string()),
            });
        }
    }

    mesh.mesh_name = dir.mesh_name.clone();
    mesh.directory = Some(dir.clone());
    if let Some(coord_entry) = dir.hosts.iter().find(|h| h.device_id == mesh.coordinator.device_id) {
        mesh.coordinator.name = coord_entry.name.clone();
        mesh.coordinator.address = coord_entry.address.clone();
        mesh.coordinator.port = coord_entry.port;
        mesh.coordinator.relay_url = coord_entry.relay_url.clone();
    }
    save_mesh_config(store, &cfg)?;

    let existing_hosts = store.list_hosts()?;
    let other_hosts: Vec<PairedHost> = existing_hosts
        .iter()
        .filter(|h| h.mesh_id.as_deref() != Some(dir.mesh_id.as_str()))
        .cloned()
        .collect();
    let prev_mesh_hosts: Vec<PairedHost> = existing_hosts
        .iter()
        .filter(|h| h.mesh_id.as_deref() == Some(dir.mesh_id.as_str()))
        .cloned()
        .collect();
    let mut used_aliases: HashSet<String> = other_hosts.iter().map(|h| h.alias.clone()).collect();

    let mut next_mesh_hosts = Vec::new();
    for entry in &dir.hosts {
        if entry.device_id == local_device_id {
            continue;
        }
        let prev = prev_mesh_hosts.iter().find(|h| h.device_id == entry.device_id);
        let mut alias = match prev {
            Some(p) if !used_aliases.contains(&p.alias) => p.alias.clone(),
            _ => entry.name.clone(),
        };
        if used_aliases.contains(&alias) {
            alias = format!("{}/{}", dir.mesh_name, entry.name);
        }
        let mut suffix = 2u32;
        while used_aliases.contains(&alias) {
            alias = format!("{}/{}-{}", dir.mesh_name, entry.name, suffix);
            suffix += 1;
        }
        used_aliases.insert(alias.clone());

        next_mesh_hosts.push(PairedHost {
            alias,
            public_key: entry.public_key.clone(),
            device_id: entry.device_id.clone(),
            address: entry.address.clone(),
            port: entry.port,
            relay_url: entry.relay_url.clone(),
            host_name: Some(entry.name.clone()),
            mesh_id: Some(dir.mesh_id.clone()),
            mesh_name: Some(dir.mesh_name.clone()),
            paired_at: prev
                .map(|p| p.paired_at.clone())
                .unwrap_or_else(|| entry.added_at.clone()),
        });
    }

    store.remove_hosts_by_mesh(&dir.mesh_id)?;
    for h in &next_mesh_hosts {
        store.upsert_host(h.clone())?;
    }

    let next_ids: HashSet<&str> = next_mesh_hosts.iter().map(|h| h.device_id.as_str()).collect();
    let removed_hosts = prev_mesh_hosts
        .iter()
        .filter(|h| !next_ids.contains(h.device_id.as_str()))
        .count();

    Ok(ApplyDirectoryResult {
        applied: true,
        synced_hosts: next_mesh_hosts.len(),
        removed_hosts,
        reason: None,
    })
}

pub fn select_certificate_for_host(
    store: &RaxStore,
    identity: &LoadedIdentity,
    target_mesh_id: Option<Option<&str>>,
) -> Result<Option<DeviceCertificate>> {
    let cfg = load_mesh_config(store)?;
    let now_ms = now_unix_ms();
    let is_valid = |c: &DeviceCertificate| c.pk == identity.x25519_public_key_b64 && c.exp > now_ms;

    if let Some(maybe_mesh_id) = target_mesh_id {
        let Some(mesh_id) = maybe_mesh_id else {
            return Ok(None); // standalone paired host -> regular auth
        };
        return Ok(cfg
            .meshes
            .into_iter()
            .find(|m| m.mesh_id == mesh_id)
            .and_then(|m| m.certificate)
            .filter(is_valid));
    }

    if let Some(c) = cfg.certificate.filter(is_valid) {
        return Ok(Some(c));
    }
    Ok(cfg
        .meshes
        .into_iter()
        .filter_map(|m| m.certificate)
        .find(is_valid))
}
