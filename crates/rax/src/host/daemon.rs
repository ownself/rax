use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use tokio::sync::oneshot;

use crate::config::ca::{
    CertRole, MeshInviteTicket, apply_mesh_directory, consume_mesh_invite, enroll_mesh_member,
    find_mesh_membership, is_device_revoked_for_root, list_mesh_memberships, load_mesh_config,
    mesh_id_from_root_pk, revoke_mesh_member_on_coordinator, verify_device_certificate,
};
use crate::config::store::{
    AuthorizedPeer, HostRuntimeState, LoadedIdentity, RaxStore, decode_b64url,
    device_id_from_public_key, encode_b64url, now_iso, now_unix_ms,
};
use crate::host::pairing::{PairingBundle, encode_pairing_uri, format_host_port};
use crate::host::session::{RemoteAgentSession, RemoteSessionOpenParams};
use crate::protocol::messages::{
    ControlMessage, HandshakePayload, RAX_PROTOCOL_VERSION, decode_handshake_payload,
};
use crate::protocol::streams::{DecodedStream, decode_incoming_stream};
use crate::relay::client::RelayClient;
use crate::relay::server::RaxRelayServer;
use crate::transport::agent_net::{
    AdmitInfo, ConnectToHostOptions, IncomingConn, RaxConnHandle, RaxEndpoint, TransportKind,
    collect_local_udp_candidates, connect_to_host, default_auth_handshake_payload,
};

pub fn which_binary(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    let exts: Vec<&str> = if cfg!(windows) {
        vec!["", ".exe", ".cmd", ".bat"]
    } else {
        vec![""]
    };
    for dir in std::env::split_paths(&path_var) {
        for ext in &exts {
            let candidate = dir.join(format!("{name}{ext}"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn resolve_agy_binary() -> Option<PathBuf> {
    if let Some(p) = which_binary("agy") {
        return Some(p);
    }
    let home = dirs::home_dir()?;
    let candidates = if cfg!(windows) {
        vec![
            home.join(".local").join("bin").join("agy.exe"),
            home.join(".local").join("bin").join("agy.cmd"),
        ]
    } else {
        vec![
            home.join(".local").join("bin").join("agy"),
            PathBuf::from("/usr/local/bin/agy"),
        ]
    };
    candidates.into_iter().find(|p| p.is_file())
}

pub fn detect_available_agents() -> Vec<String> {
    let mut found = Vec::new();
    for bin in ["claude", "pi", "codex"] {
        if which_binary(bin).is_some() {
            found.push(bin.to_string());
        }
    }
    if resolve_agy_binary().is_some() {
        found.push("agy".to_string());
    }
    found
}

#[derive(Clone)]
pub struct HostDaemonOptions {
    pub store: RaxStore,
    pub listen_address: String,
    pub listen_port: u16,
    pub public_address: Option<String>,
    pub relay_url: Option<String>,
    pub with_relay: bool,
    pub relay_listen_address: String,
    pub relay_listen_port: u16,
    pub udp: bool,
    pub name: Option<String>,
    pub revoke_check_interval_ms: u64,
    pub mesh_sync_interval_ms: u64,
}

impl HostDaemonOptions {
    pub fn with_store(store: RaxStore) -> Self {
        Self {
            store,
            listen_address: "0.0.0.0".to_string(),
            listen_port: 19765,
            public_address: None,
            relay_url: None,
            with_relay: false,
            relay_listen_address: "0.0.0.0".to_string(),
            relay_listen_port: 19766,
            udp: true,
            name: None,
            revoke_check_interval_ms: 2_000,
            mesh_sync_interval_ms: 30_000,
        }
    }
}

#[derive(Clone)]
struct CaPeerInfo {
    root_pk: String,
    mesh_id: String,
    role: CertRole,
}

#[derive(Clone)]
struct PendingJoin {
    ticket: MeshInviteTicket,
    name: String,
}

struct SharedHostState {
    active_conns: HashMap<u32, RaxConnHandle>,
    revoked_conn_ids: HashSet<u32>,
    freshly_paired: HashSet<String>,
    ca_authorized: HashMap<String, CaPeerInfo>,
    pending_mesh_joins: HashMap<String, PendingJoin>,
    observed_ip: Option<String>,
}

impl SharedHostState {
    fn new() -> Self {
        Self {
            active_conns: HashMap::new(),
            revoked_conn_ids: HashSet::new(),
            freshly_paired: HashSet::new(),
            ca_authorized: HashMap::new(),
            pending_mesh_joins: HashMap::new(),
            observed_ip: None,
        }
    }
}

pub struct RaxHostDaemon {
    pub identity: LoadedIdentity,
    pub store: RaxStore,
    pub host_name: String,
    options: HostDaemonOptions,
    endpoint: Option<RaxEndpoint>,
    embedded_relay: Option<RaxRelayServer>,
    relay_client: Option<RelayClient>,
    shared: Arc<Mutex<SharedHostState>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl RaxHostDaemon {
    pub fn new(options: HostDaemonOptions) -> Result<Self> {
        let identity = options.store.load_or_create_identity(options.name.as_deref())?;
        let host_name = options.name.clone().unwrap_or_else(|| identity.name.clone());
        Ok(Self {
            identity,
            store: options.store.clone(),
            host_name,
            options,
            endpoint: None,
            embedded_relay: None,
            relay_client: None,
            shared: Arc::new(Mutex::new(SharedHostState::new())),
            shutdown_tx: None,
            tasks: Vec::new(),
        })
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.endpoint.as_ref().and_then(|e| e.local_addr())
    }

    pub fn embedded_relay_url(&self) -> Option<&str> {
        self.embedded_relay.as_ref().map(|r| r.url())
    }

    pub fn create_pairing_uri(
        &self,
        ttl_seconds: u64,
        public_addr_override: Option<&str>,
        relay_url_override: Option<&str>,
    ) -> Result<(String, i64)> {
        let relay = relay_url_override
            .map(str::to_string)
            .or_else(|| self.options.relay_url.clone());
        let mut target_addr = public_addr_override
            .map(str::to_string)
            .or_else(|| self.options.public_address.clone());
        if target_addr.is_none() && self.options.udp {
            if let Some(bound) = self.local_addr() {
                let ip = if bound.ip().is_unspecified() {
                    "127.0.0.1".to_string()
                } else {
                    bound.ip().to_string()
                };
                target_addr = Some(format_host_port(&ip, bound.port()));
            }
        }
        let (raw_token, record) = self.store.create_pairing_ticket(ttl_seconds)?;
        let uri = encode_pairing_uri(&PairingBundle {
            v: 1,
            pk: self.identity.x25519_public_key_b64.clone(),
            addr: target_addr,
            relay,
            tok: raw_token,
            exp: record.expires_at,
            name: Some(self.host_name.clone()),
        })?;
        Ok((uri, record.expires_at))
    }

    pub async fn start(&mut self) -> Result<Option<SocketAddr>> {
        let bind_addr = if self.options.udp {
            let ip: IpAddr = self.options.listen_address.parse()?;
            Some(SocketAddr::new(ip, self.options.listen_port))
        } else {
            None
        };

        let store_admit = self.store.clone();
        let shared_admit = self.shared.clone();

        let (endpoint, mut accept_rx) =
            RaxEndpoint::start_server(&self.identity, bind_addr, move |peer: AdmitInfo| {
                admit_peer(&store_admit, &shared_admit, peer)
            })
            .await?;

        if self.options.with_relay {
            let relay = RaxRelayServer::start(
                &self.options.relay_listen_address,
                self.options.relay_listen_port,
            )
            .await?;
            self.embedded_relay = Some(relay);
        }

        if let Some(relay_url) = self.options.relay_url.clone() {
            let rc = RelayClient::connect(
                relay_url,
                self.identity.clone(),
                endpoint.clone(),
                1,
                true,
                8_000,
            )
            .await?;
            let obs = rc.observed_ip().await;
            if !obs.is_empty() {
                self.shared.lock().unwrap().observed_ip = Some(obs);
            }
            self.relay_client = Some(rc);
        }

        let bound = endpoint.local_addr();
        self.store.save_host_state(&HostRuntimeState {
            listen_address: bound
                .map(|a| a.ip().to_string())
                .unwrap_or_else(|| "relay".to_string()),
            listen_port: bound.map(|a| a.port()).unwrap_or(0),
            public_address: self.options.public_address.clone(),
            relay_url: self.options.relay_url.clone(),
            name: self.host_name.clone(),
            pid: std::process::id(),
            updated_at: now_iso(),
        })?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        self.shutdown_tx = Some(shutdown_tx);

        // Connection accept loop
        let store_loop = self.store.clone();
        let shared_loop = self.shared.clone();
        let identity_loop = self.identity.clone();
        let host_name_loop = self.host_name.clone();
        let udp_enabled = self.options.udp;
        let local_addr_loop = bound;

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    maybe_conn = accept_rx.recv() => {
                        let Some(incoming) = maybe_conn else { break; };
                        let store_c = store_loop.clone();
                        let shared_c = shared_loop.clone();
                        let id_c = identity_loop.clone();
                        let name_c = host_name_loop.clone();
                        tokio::spawn(async move {
                            handle_connection(
                                incoming,
                                store_c,
                                shared_c,
                                id_c,
                                name_c,
                                udp_enabled,
                                local_addr_loop,
                            ).await;
                        });
                    }
                }
            }
        });
        self.tasks.push(accept_task);

        if self.options.revoke_check_interval_ms > 0 {
            let store_rev = self.store.clone();
            let shared_rev = self.shared.clone();
            let dur = Duration::from_millis(self.options.revoke_check_interval_ms);
            let rev_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(dur);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let _ = enforce_authorized_peers_inner(&store_rev, &shared_rev);
                }
            });
            self.tasks.push(rev_task);
        }

        if self.options.mesh_sync_interval_ms > 0 {
            let store_sync = self.store.clone();
            let id_sync = self.identity.clone();
            let shared_sync = self.shared.clone();
            let dur = Duration::from_millis(self.options.mesh_sync_interval_ms);
            let sync_task = tokio::spawn(async move {
                let mut ticker = tokio::time::interval(dur);
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    if sync_joined_meshes_inner(&store_sync, &id_sync).await > 0 {
                        let _ = enforce_authorized_peers_inner(&store_sync, &shared_sync);
                    }
                }
            });
            self.tasks.push(sync_task);
        }

        self.endpoint = Some(endpoint);
        Ok(bound)
    }

    pub fn enforce_authorized_peers(&self) -> usize {
        enforce_authorized_peers_inner(&self.store, &self.shared)
    }

    pub async fn sync_joined_meshes(&self) -> usize {
        let updated = sync_joined_meshes_inner(&self.store, &self.identity).await;
        if updated > 0 {
            let _ = self.enforce_authorized_peers();
        }
        updated
    }

    pub async fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        for t in self.tasks.drain(..) {
            t.abort();
        }
        {
            let mut st = self.shared.lock().unwrap();
            for (_, conn) in st.active_conns.drain() {
                conn.close();
            }
            st.ca_authorized.clear();
            st.pending_mesh_joins.clear();
        }
        if let Some(mut rc) = self.relay_client.take() {
            rc.close().await;
        }
        if let Some(mut r) = self.embedded_relay.take() {
            r.stop().await;
        }
        if let Some(ep) = self.endpoint.take() {
            ep.close().await;
        }
    }
}

fn admit_peer(store: &RaxStore, shared: &Arc<Mutex<SharedHostState>>, peer: AdmitInfo) -> bool {
    let pk_b64 = encode_b64url(&peer.public_key);
    let device_id = device_id_from_public_key(&peer.public_key);
    let decoded = decode_handshake_payload(&peer.payload);

    // 1. One-time Mesh invite enrollment
    if let Some(HandshakePayload::MeshJoin { t, n, m }) = &decoded {
        if let Ok(Some(ticket)) = consume_mesh_invite(store, m, t) {
            let name = if n.trim().is_empty() {
                device_id
            } else {
                n.trim().to_string()
            };
            shared
                .lock()
                .unwrap()
                .pending_mesh_joins
                .insert(pk_b64, PendingJoin { ticket, name });
            return true;
        }
        return false;
    }

    // 2. Mini-CA / Multi-Mesh DeviceCertificate authentication
    if let Some(HandshakePayload::Cert { c }) = &decoded {
        if let Ok(mesh) = load_mesh_config(store) {
            let now_ms = now_unix_ms();
            let ok = verify_device_certificate(c, &peer.public_key, &mesh, CertRole::Client, now_ms)
                .is_ok()
                || verify_device_certificate(c, &peer.public_key, &mesh, CertRole::Host, now_ms)
                    .is_ok();
            if ok {
                if let Ok(mesh_id) = mesh_id_from_root_pk(&c.root_pk) {
                    shared.lock().unwrap().ca_authorized.insert(
                        pk_b64,
                        CaPeerInfo {
                            root_pk: c.root_pk.clone(),
                            mesh_id,
                            role: c.role,
                        },
                    );
                    return true;
                }
            }
        }
        return false;
    }

    // 3. Already authorized standalone peer
    if store.is_peer_authorized(&pk_b64).ok().flatten().is_some() {
        let _ = store.touch_authorized_peer(&pk_b64);
        return true;
    }

    // 4. First-time standalone pairing
    if let Some(HandshakePayload::Pair { t, n }) = decoded {
        if store.consume_pairing_ticket(&t).unwrap_or(false) {
            let now_str = now_iso();
            let peer_name = if n.trim().is_empty() {
                device_id.clone()
            } else {
                n.trim().to_string()
            };
            let _ = store.upsert_authorized_peer(AuthorizedPeer {
                public_key: pk_b64.clone(),
                device_id,
                name: peer_name,
                added_at: now_str.clone(),
                last_seen_at: Some(now_str),
            });
            shared.lock().unwrap().freshly_paired.insert(pk_b64);
            return true;
        }
        return false;
    }

    false
}

fn is_connection_authorized(
    store: &RaxStore,
    shared: &Arc<Mutex<SharedHostState>>,
    conn: &RaxConnHandle,
    require_client_role: bool,
) -> bool {
    let (is_pending_join, ca_info) = {
        let st = shared.lock().unwrap();
        (
            st.pending_mesh_joins.contains_key(&conn.remote_public_key_b64),
            st.ca_authorized.get(&conn.remote_public_key_b64).cloned(),
        )
    };
    if is_pending_join {
        return !require_client_role;
    }
    if store
        .is_peer_authorized(&conn.remote_public_key_b64)
        .ok()
        .flatten()
        .is_some()
    {
        return true;
    }
    if let Some(info) = ca_info {
        if require_client_role && info.role == CertRole::Host {
            return false;
        }
        if let Ok(mesh) = load_mesh_config(store) {
            let trusted = mesh.trusted_roots.iter().any(|r| r.root_pk == info.root_pk);
            return trusted && !is_device_revoked_for_root(&mesh, &info.root_pk, &conn.remote_device_id);
        }
    }
    false
}

fn enforce_authorized_peers_inner(
    store: &RaxStore,
    shared: &Arc<Mutex<SharedHostState>>,
) -> usize {
    let authorized: HashSet<String> = store
        .list_authorized_peers()
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.public_key)
        .collect();
    let mesh = load_mesh_config(store).unwrap_or_default();
    let trusted_roots: HashSet<&str> = mesh.trusted_roots.iter().map(|r| r.root_pk.as_str()).collect();

    let to_kick: Vec<RaxConnHandle> = {
        let mut st = shared.lock().unwrap();
        let mut kick = Vec::new();
        let conn_ids: Vec<u32> = st.active_conns.keys().copied().collect();
        for cid in conn_ids {
            let Some(conn) = st.active_conns.get(&cid) else { continue };
            if st.pending_mesh_joins.contains_key(&conn.remote_public_key_b64) {
                continue;
            }
            let by_peer = authorized.contains(&conn.remote_public_key_b64);
            let by_ca = st
                .ca_authorized
                .get(&conn.remote_public_key_b64)
                .map(|info| {
                    trusted_roots.contains(info.root_pk.as_str())
                        && !is_device_revoked_for_root(&mesh, &info.root_pk, &conn.remote_device_id)
                })
                .unwrap_or(false);
            if !by_peer && !by_ca {
                let conn = st.active_conns.remove(&cid).unwrap();
                st.revoked_conn_ids.insert(cid);
                st.ca_authorized.remove(&conn.remote_public_key_b64);
                kick.push(conn);
            }
        }
        kick
    };

    let kicked = to_kick.len();
    for conn in to_kick {
        let _ = conn.send_control(&ControlMessage::Kicked {
            reason: "peer access revoked".to_string(),
        });
        tokio::spawn(async move {
            conn.close_when_drained(200).await;
        });
    }
    kicked
}

async fn sync_joined_meshes_inner(store: &RaxStore, identity: &LoadedIdentity) -> usize {
    let joined: Vec<_> = list_mesh_memberships(store)
        .unwrap_or_default()
        .into_iter()
        .filter(|m| !m.is_coordinator && m.certificate.is_some())
        .collect();

    let mut updated = 0usize;
    for m in joined {
        if m.coordinator.address.is_none() && m.coordinator.relay_url.is_none() {
            continue;
        }
        let Ok(pk_vec) = decode_b64url(&m.coordinator.public_key) else { continue };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else { continue };
        let payload = default_auth_handshake_payload(Some(store), identity, Some(Some(&m.mesh_id)));
        let Ok(mut sess) = connect_to_host(ConnectToHostOptions {
            identity: identity.clone(),
            host_public_key: pk_arr,
            host_address: m.coordinator.address.clone(),
            host_port: m.coordinator.port,
            relay_url: m.coordinator.relay_url.clone(),
            handshake_payload: payload,
            udp: true,
            timeout_ms: 4_000,
        })
        .await
        else {
            continue;
        };

        let _ = sess.conn.send_control(&ControlMessage::MeshSyncReq {
            mesh_id: m.mesh_id.clone(),
            since_version: m.directory.as_ref().map(|d| d.version),
        });
        if let Ok(dir) = sess
            .wait_for_control(4_000, |msg| match msg {
                ControlMessage::MeshSyncAck { mesh_id, directory } if mesh_id == m.mesh_id => {
                    Some(Ok(directory))
                }
                ControlMessage::Error { code, message, .. } => {
                    Some(Err(anyhow::anyhow!("{code}: {message}")))
                }
                _ => None,
            })
            .await
        {
            if let Ok(res) = apply_mesh_directory(store, &dir, &identity.device_id) {
                if res.applied {
                    updated += 1;
                }
            }
        }
        sess.close().await;
    }
    updated
}

async fn handle_connection(
    mut incoming: IncomingConn,
    store: RaxStore,
    shared: Arc<Mutex<SharedHostState>>,
    identity: LoadedIdentity,
    host_name: String,
    udp_enabled: bool,
    local_addr: Option<SocketAddr>,
) {
    let conn = incoming.handle.clone();
    let was_paired_now = {
        let mut st = shared.lock().unwrap();
        st.active_conns.insert(conn.conn_id, conn.clone());
        st.freshly_paired.remove(&conn.remote_public_key_b64)
    };

    let sessions: Arc<Mutex<HashMap<String, Arc<RemoteAgentSession>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Spawn incoming stream demuxer (PtyIn + ReverseHttpRes) for this connection
    let sessions_streams = sessions.clone();
    let mut streams_rx = incoming.streams_rx;
    let stream_task = tokio::spawn(async move {
        while let Some(recv_stream) = streams_rx.recv().await {
            let sess_map = sessions_streams.clone();
            tokio::spawn(async move {
                match decode_incoming_stream(recv_stream).await {
                    Ok(DecodedStream::PtyIn {
                        session_id,
                        initial,
                        mut rx,
                    }) => {
                        let sess = sess_map.lock().unwrap().get(&session_id).cloned();
                        if let Some(s) = sess {
                            if !initial.is_empty() {
                                s.write_stdin(&initial);
                            }
                            while let Some(chunk) = rx.recv().await {
                                s.write_stdin(&chunk);
                            }
                            s.end_stdin();
                        }
                    }
                    Ok(DecodedStream::ReverseHttpRes { meta, body }) => {
                        let sess = sess_map.lock().unwrap().get(&meta.session_id).cloned();
                        if let Some(s) = sess {
                            s.handle_reverse_http_response(meta, body);
                        }
                    }
                    _ => {}
                }
            });
        }
    });

    while let Some(msg) = incoming.ctrl_rx.recv().await {
        if shared.lock().unwrap().revoked_conn_ids.contains(&conn.conn_id) {
            break;
        }
        match msg {
            ControlMessage::Hello { candidates, .. } => {
                if !is_connection_authorized(&store, &shared, &conn, false) {
                    let _ = conn.send_control(&ControlMessage::Kicked {
                        reason: "peer access revoked".to_string(),
                    });
                    conn.close_when_drained(200).await;
                    break;
                }
                let obs = shared.lock().unwrap().observed_ip.clone();
                let host_cands = if udp_enabled {
                    collect_local_udp_candidates(local_addr, obs.as_deref())
                } else {
                    Vec::new()
                };
                let _ = conn.send_control(&ControlMessage::HelloAck {
                    version: RAX_PROTOCOL_VERSION,
                    device_id: identity.device_id.clone(),
                    name: host_name.clone(),
                    platform: std::env::consts::OS.to_string(),
                    arch: std::env::consts::ARCH.to_string(),
                    paired: if was_paired_now { Some(true) } else { None },
                    available_agents: Some(detect_available_agents()),
                    candidates: if host_cands.is_empty() {
                        None
                    } else {
                        Some(host_cands)
                    },
                });
                if udp_enabled && conn.transport_kind().await == TransportKind::Relay {
                    if let Some(cands) = candidates {
                        for cand in cands {
                            if let Ok(ip) = cand.address.parse::<IpAddr>() {
                                conn.probe(SocketAddr::new(ip, cand.port));
                            }
                        }
                    }
                }
            }
            ControlMessage::Ping { seq, sent_at } => {
                let _ = conn.send_control(&ControlMessage::Pong {
                    seq,
                    sent_at,
                    host_time: now_unix_ms(),
                });
            }
            ControlMessage::Unpair => {
                let removed = store
                    .revoke_authorized_peer(&conn.remote_public_key_b64)
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                let _ = conn.send_control(&ControlMessage::UnpairAck { removed });
                conn.close_when_drained(200).await;
                break;
            }
            ControlMessage::MeshJoinReq {
                mesh_id,
                device_name,
                host_endpoint,
            } => {
                let pending = {
                    let mut st = shared.lock().unwrap();
                    match st.pending_mesh_joins.get(&conn.remote_public_key_b64) {
                        Some(p) if p.ticket.mesh_id == mesh_id => {
                            st.pending_mesh_joins.remove(&conn.remote_public_key_b64)
                        }
                        _ => None,
                    }
                };
                let Some(pending) = pending else {
                    let _ = conn.send_control(&ControlMessage::Error {
                        code: "MESH_JOIN_UNAUTHORIZED".to_string(),
                        message: "no valid mesh invite ticket for this connection".to_string(),
                        session_id: None,
                    });
                    continue;
                };
                let effective_name = if !device_name.trim().is_empty() {
                    device_name.trim().to_string()
                } else if let Some(n) = pending.ticket.name {
                    n
                } else {
                    pending.name
                };
                match enroll_mesh_member(
                    &store,
                    &pending.ticket.mesh_id,
                    &conn.remote_public_key_b64,
                    &effective_name,
                    pending.ticket.role,
                    pending.ticket.cert_days,
                    host_endpoint,
                ) {
                    Ok((cert, dir, mesh_name)) => {
                        shared.lock().unwrap().ca_authorized.insert(
                            conn.remote_public_key_b64.clone(),
                            CaPeerInfo {
                                root_pk: cert.root_pk.clone(),
                                mesh_id: dir.mesh_id.clone(),
                                role: cert.role,
                            },
                        );
                        let _ = conn.send_control(&ControlMessage::MeshJoinAck {
                            mesh_id: dir.mesh_id.clone(),
                            mesh_name,
                            certificate: cert,
                            directory: dir,
                        });
                    }
                    Err(err) => {
                        let _ = conn.send_control(&ControlMessage::Error {
                            code: "MESH_JOIN_FAILED".to_string(),
                            message: err.to_string(),
                            session_id: None,
                        });
                    }
                }
            }
            ControlMessage::MeshSyncReq { mesh_id, .. } => {
                if !is_connection_authorized(&store, &shared, &conn, false) {
                    let _ = conn.send_control(&ControlMessage::Kicked {
                        reason: "peer access revoked".to_string(),
                    });
                    conn.close_when_drained(200).await;
                    break;
                }
                match find_mesh_membership(&store, Some(&mesh_id)) {
                    Ok(Some(m)) if m.directory.is_some() => {
                        let _ = conn.send_control(&ControlMessage::MeshSyncAck {
                            mesh_id: m.mesh_id,
                            directory: m.directory.unwrap(),
                        });
                    }
                    _ => {
                        let _ = conn.send_control(&ControlMessage::Error {
                            code: "MESH_NOT_FOUND".to_string(),
                            message: format!("no directory for mesh \"{mesh_id}\""),
                            session_id: None,
                        });
                    }
                }
            }
            ControlMessage::MeshLeaveReq { mesh_id } => {
                if !is_connection_authorized(&store, &shared, &conn, false) {
                    let _ = conn.send_control(&ControlMessage::Kicked {
                        reason: "peer access revoked".to_string(),
                    });
                    conn.close_when_drained(200).await;
                    break;
                }
                let ca_mesh_mismatch = shared
                    .lock()
                    .unwrap()
                    .ca_authorized
                    .get(&conn.remote_public_key_b64)
                    .map(|info| info.mesh_id != mesh_id)
                    .unwrap_or(false);
                if ca_mesh_mismatch {
                    let _ = conn.send_control(&ControlMessage::Error {
                        code: "MESH_LEAVE_FORBIDDEN".to_string(),
                        message: "certificate does not belong to requested mesh".to_string(),
                        session_id: None,
                    });
                    continue;
                }
                match revoke_mesh_member_on_coordinator(&store, &conn.remote_device_id, Some(&mesh_id)) {
                    Ok(_) => {
                        shared
                            .lock()
                            .unwrap()
                            .ca_authorized
                            .remove(&conn.remote_public_key_b64);
                        let _ = conn.send_control(&ControlMessage::MeshLeaveAck { mesh_id, ok: true });
                        conn.close_when_drained(200).await;
                        let _ = enforce_authorized_peers_inner(&store, &shared);
                        break;
                    }
                    Err(err) => {
                        let _ = conn.send_control(&ControlMessage::Error {
                            code: "MESH_LEAVE_FAILED".to_string(),
                            message: err.to_string(),
                            session_id: None,
                        });
                    }
                }
            }
            ControlMessage::SessionOpen {
                session_id,
                agent,
                agent_args,
                workspace,
                tty,
                cols,
                rows,
                term,
                colorterm,
                codex_mode,
                local_has_codex,
            } => {
                if !is_connection_authorized(&store, &shared, &conn, true) {
                    let _ = conn.send_control(&ControlMessage::Kicked {
                        reason: "peer access revoked".to_string(),
                    });
                    conn.close_when_drained(200).await;
                    break;
                }
                let params = RemoteSessionOpenParams {
                    session_id: session_id.clone(),
                    agent,
                    agent_args,
                    workspace,
                    tty,
                    cols,
                    rows,
                    term,
                    colorterm,
                    codex_mode,
                    local_has_codex: local_has_codex.unwrap_or(false),
                };
                let sessions_on_exit = sessions.clone();
                let on_exit = Arc::new(move |sid: &str| {
                    sessions_on_exit.lock().unwrap().remove(sid);
                });
                match RemoteAgentSession::start(conn.clone(), params, Some(on_exit)).await {
                    Ok((sess, pid)) => {
                        sessions.lock().unwrap().insert(session_id.clone(), sess);
                        let _ = conn.send_control(&ControlMessage::SessionReady { session_id, pid });
                    }
                    Err(err) => {
                        let _ = conn.send_control(&ControlMessage::Error {
                            code: "SESSION_OPEN_FAILED".to_string(),
                            message: err.to_string(),
                            session_id: Some(session_id),
                        });
                    }
                }
            }
            ControlMessage::SessionResize {
                session_id,
                cols,
                rows,
            } => {
                if let Some(sess) = sessions.lock().unwrap().get(&session_id).cloned() {
                    sess.resize(cols, rows);
                }
            }
            ControlMessage::SessionClose { session_id, .. } => {
                let sess = { sessions.lock().unwrap().remove(&session_id) };
                if let Some(sess) = sess {
                    sess.close().await;
                }
            }
            ControlMessage::WsMessage {
                session_id,
                conn_id,
                data,
            } => {
                if let Some(sess) = sessions.lock().unwrap().get(&session_id).cloned() {
                    sess.handle_client_ws_message(&conn_id, data);
                }
            }
            ControlMessage::WsClose {
                session_id,
                conn_id,
            } => {
                if let Some(sess) = sessions.lock().unwrap().get(&session_id).cloned() {
                    sess.handle_client_ws_close(&conn_id);
                }
            }
            _ => {}
        }
    }

    stream_task.abort();
    let remaining: Vec<Arc<RemoteAgentSession>> = {
        let mut map = sessions.lock().unwrap();
        map.drain().map(|(_, s)| s).collect()
    };
    for s in remaining {
        s.close().await;
    }

    let mut st = shared.lock().unwrap();
    st.active_conns.remove(&conn.conn_id);
    st.revoked_conn_ids.remove(&conn.conn_id);
    st.pending_mesh_joins.remove(&conn.remote_public_key_b64);
}
