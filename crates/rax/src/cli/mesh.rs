use anyhow::{Result, bail};

use crate::config::ca::{
    CertRole, HostEndpointInfo, MeshCoordinatorInfo, MeshMembership, apply_mesh_directory,
    decode_mesh_invite_uri, find_mesh_membership, list_mesh_memberships, remove_mesh_membership,
    upsert_mesh_membership, verify_signed_mesh_directory,
};
use crate::config::store::{
    RaxStore, decode_b64url, device_id_from_public_key, now_iso, now_unix_ms,
};
use crate::host::pairing::{format_host_port, parse_host_port};
use crate::protocol::messages::{ControlMessage, HandshakePayload};
use crate::transport::agent_net::{
    ConnectToHostOptions, TransportKind, connect_to_host, default_auth_handshake_payload,
};

pub struct HostStatusEntry {
    pub alias: String,
    pub endpoint: String,
    pub device_id: String,
    pub online: bool,
    pub path: Option<TransportKind>,
    pub rtt_ms: Option<f64>,
    pub platform: Option<String>,
    pub arch: Option<String>,
    pub available_agents: Vec<String>,
    pub error: Option<String>,
}

pub async fn probe_hosts_status(store: &RaxStore, timeout_ms: u64) -> Result<Vec<HostStatusEntry>> {
    let hosts = store.list_hosts()?;
    if hosts.is_empty() {
        return Ok(Vec::new());
    }
    let identity = store.load_or_create_identity(None)?;

    let mut handles = Vec::with_capacity(hosts.len());
    for h in hosts {
        let store_c = store.clone();
        let id_c = identity.clone();
        handles.push(tokio::spawn(async move {
            let endpoint = match (&h.address, h.port) {
                (Some(a), Some(p)) => format_host_port(a, p),
                _ => h.relay_url.clone().unwrap_or_else(|| "relay".to_string()),
            };
            let pk_bytes = match decode_b64url(&h.public_key)
                .and_then(|v| <[u8; 32]>::try_from(v).map_err(|_| anyhow::anyhow!("bad host key")))
            {
                Ok(pk) => pk,
                Err(e) => {
                    return HostStatusEntry {
                        alias: h.alias,
                        endpoint,
                        device_id: h.device_id,
                        online: false,
                        path: None,
                        rtt_ms: None,
                        platform: None,
                        arch: None,
                        available_agents: Vec::new(),
                        error: Some(e.to_string()),
                    };
                }
            };
            let payload = default_auth_handshake_payload(Some(&store_c), &id_c, Some(h.mesh_id.as_deref()));
            match connect_to_host(ConnectToHostOptions {
                identity: id_c,
                host_public_key: pk_bytes,
                host_address: h.address.clone(),
                host_port: h.port,
                relay_url: h.relay_url.clone(),
                handshake_payload: payload,
                udp: true,
                timeout_ms,
            })
            .await
            {
                Ok(mut sess) => {
                    let ping_res = sess.ping(1, timeout_ms).await;
                    let kind = sess.conn.transport_kind().await;
                    let ack = sess.hello_ack.clone();
                    sess.close().await;
                    match ping_res {
                        Ok(rtt_ms) => HostStatusEntry {
                            alias: h.alias,
                            endpoint,
                            device_id: ack.device_id,
                            online: true,
                            path: Some(kind),
                            rtt_ms: Some(rtt_ms),
                            platform: Some(ack.platform),
                            arch: Some(ack.arch),
                            available_agents: ack.available_agents,
                            error: None,
                        },
                        Err(e) => HostStatusEntry {
                            alias: h.alias,
                            endpoint,
                            device_id: h.device_id,
                            online: false,
                            path: None,
                            rtt_ms: None,
                            platform: None,
                            arch: None,
                            available_agents: Vec::new(),
                            error: Some(e.to_string()),
                        },
                    }
                }
                Err(e) => HostStatusEntry {
                    alias: h.alias,
                    endpoint,
                    device_id: h.device_id,
                    online: false,
                    path: None,
                    rtt_ms: None,
                    platform: None,
                    arch: None,
                    available_agents: Vec::new(),
                    error: Some(e.to_string()),
                },
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(entry) = h.await {
            out.push(entry);
        }
    }
    Ok(out)
}

pub struct UnpairResult {
    pub alias: String,
    pub device_id: String,
    pub remote_notified: bool,
    pub remote_error: Option<String>,
}

pub async fn unpair_host(
    store: &RaxStore,
    alias_or_id: &str,
    local_only: bool,
    timeout_ms: u64,
) -> Result<UnpairResult> {
    let host = store
        .get_host(alias_or_id)?
        .ok_or_else(|| anyhow::anyhow!("unknown host \"{alias_or_id}\"; run `rax hosts` to list paired hosts"))?;
    if host.mesh_id.is_some() && !local_only {
        let mlabel = host.mesh_name.as_deref().or(host.mesh_id.as_deref()).unwrap_or("mesh");
        bail!(
            "host \"{}\" belongs to mesh \"{}\"; use `rax mesh leave {}` to leave that mesh (or pass --local to remove only this local entry)",
            host.alias,
            mlabel,
            mlabel
        );
    }

    let mut remote_notified = false;
    let mut remote_error = None;

    if !local_only {
        let identity = store.load_or_create_identity(None)?;
        let pk: [u8; 32] = decode_b64url(&host.public_key)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid host public key"))?;
        let payload = default_auth_handshake_payload(Some(store), &identity, Some(host.mesh_id.as_deref()));
        match connect_to_host(ConnectToHostOptions {
            identity,
            host_public_key: pk,
            host_address: host.address.clone(),
            host_port: host.port,
            relay_url: host.relay_url.clone(),
            handshake_payload: payload,
            udp: true,
            timeout_ms,
        })
        .await
        {
            Ok(mut sess) => {
                let _ = sess.conn.send_control(&ControlMessage::Unpair);
                if sess
                    .wait_for_control(timeout_ms, |m| match m {
                        ControlMessage::UnpairAck { .. } => Some(Ok(())),
                        _ => None,
                    })
                    .await
                    .is_ok()
                {
                    remote_notified = true;
                }
                sess.close().await;
            }
            Err(e) => {
                remote_error = Some(e.to_string());
            }
        }
    }

    store.remove_host(&host.alias)?;
    Ok(UnpairResult {
        alias: host.alias,
        device_id: host.device_id,
        remote_notified,
        remote_error,
    })
}

pub struct JoinMeshResult {
    pub mesh_id: String,
    pub mesh_name: String,
    pub role: CertRole,
    pub device_name: String,
    pub synced_hosts: usize,
    pub directory_version: u64,
    pub transport_path: TransportKind,
}

pub async fn join_mesh(
    store: &RaxStore,
    uri: &str,
    name_override: Option<&str>,
    public_addr_override: Option<&str>,
    relay_override: Option<&str>,
    timeout_ms: u64,
) -> Result<JoinMeshResult> {
    let bundle = decode_mesh_invite_uri(uri)?;
    if now_unix_ms() > bundle.exp {
        bail!("mesh invite URI has expired; generate a fresh one on the coordinator with `rax mesh invite`");
    }

    let identity = store.load_or_create_identity(name_override)?;
    let device_name = name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| bundle.name.clone())
        .unwrap_or_else(|| identity.name.clone());

    let parsed_coord = match &bundle.addr {
        Some(a) => Some(parse_host_port(a, 19765)?),
        None => None,
    };
    let coord_pk: [u8; 32] = decode_b64url(&bundle.coord_pk)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid coordinator public key"))?;

    let mut host_endpoint = None;
    if matches!(bundle.role, CertRole::Host | CertRole::Both) {
        let state = store.load_host_state()?;
        let parsed_host = if let Some(addr) = public_addr_override
            .map(str::to_string)
            .or_else(|| state.as_ref().and_then(|s| s.public_address.clone()))
        {
            Some(parse_host_port(
                &addr,
                state.as_ref().map(|s| s.listen_port).filter(|&p| p > 0).unwrap_or(19765),
            )?)
        } else if let Some(st) = &state {
            if st.listen_port > 0 {
                Some(crate::host::pairing::ParsedEndpoint {
                    address: if st.listen_address == "0.0.0.0" {
                        "127.0.0.1".to_string()
                    } else {
                        st.listen_address.clone()
                    },
                    port: st.listen_port,
                })
            } else {
                None
            }
        } else {
            None
        };
        let relay_url = relay_override
            .map(str::to_string)
            .or_else(|| state.as_ref().and_then(|s| s.relay_url.clone()));
        if parsed_host.is_some() || relay_url.is_some() {
            host_endpoint = Some(HostEndpointInfo {
                address: parsed_host.as_ref().map(|p| p.address.clone()),
                port: parsed_host.as_ref().map(|p| p.port),
                relay_url,
                name: Some(device_name.clone()),
            });
        }
    }

    let mut sess = connect_to_host(ConnectToHostOptions {
        identity: identity.clone(),
        host_public_key: coord_pk,
        host_address: parsed_coord.as_ref().map(|p| p.address.clone()),
        host_port: parsed_coord.as_ref().map(|p| p.port),
        relay_url: bundle.relay.clone(),
        handshake_payload: HandshakePayload::MeshJoin {
            t: bundle.tok.clone(),
            n: device_name.clone(),
            m: bundle.mesh_id.clone(),
        },
        udp: true,
        timeout_ms,
    })
    .await?;

    let transport_path = sess.conn.transport_kind().await;
    let coord_hello_name = sess.hello_ack.name.clone();
    sess.conn.send_control(&ControlMessage::MeshJoinReq {
        mesh_id: bundle.mesh_id.clone(),
        device_name: device_name.clone(),
        host_endpoint,
    })?;

    let ack_res = sess
        .wait_for_control(timeout_ms, |m| match m {
            ControlMessage::MeshJoinAck {
                mesh_id,
                mesh_name,
                certificate,
                directory,
            } if mesh_id == bundle.mesh_id => Some(Ok((mesh_name, certificate, directory))),
            ControlMessage::Error { code, message, .. } => {
                Some(Err(anyhow::anyhow!("{code}: {message}")))
            }
            _ => None,
        })
        .await;
    sess.close().await;

    let (mesh_name, certificate, directory) = ack_res?;
    if certificate.root_pk != bundle.root_pk {
        bail!("received certificate rootPk does not match invite rootPk");
    }
    if certificate.pk != identity.x25519_public_key_b64 {
        bail!("received certificate public key does not match local device");
    }
    verify_signed_mesh_directory(&directory, &bundle.root_pk)?;

    let membership = MeshMembership {
        mesh_id: bundle.mesh_id.clone(),
        mesh_name: mesh_name.clone(),
        root_pk: bundle.root_pk,
        role: certificate.role,
        is_coordinator: false,
        coordinator: MeshCoordinatorInfo {
            device_id: device_id_from_public_key(&coord_pk),
            public_key: bundle.coord_pk,
            name: if coord_hello_name.is_empty() {
                bundle.mesh_name
            } else {
                coord_hello_name
            },
            address: parsed_coord.as_ref().map(|p| p.address.clone()),
            port: parsed_coord.as_ref().map(|p| p.port),
            relay_url: bundle.relay,
        },
        certificate: Some(certificate.clone()),
        directory: None,
        members: None,
        joined_at: now_iso(),
    };
    upsert_mesh_membership(store, membership)?;
    let applied = apply_mesh_directory(store, &directory, &identity.device_id)?;

    Ok(JoinMeshResult {
        mesh_id: bundle.mesh_id,
        mesh_name,
        role: certificate.role,
        device_name: certificate.name,
        synced_hosts: applied.synced_hosts,
        directory_version: directory.version,
        transport_path,
    })
}

pub struct SyncMeshEntry {
    pub mesh_id: String,
    pub mesh_name: String,
    pub ok: bool,
    pub version: Option<u64>,
    pub synced_hosts: Option<usize>,
    pub removed_hosts: Option<usize>,
    pub error: Option<String>,
}

pub async fn sync_meshes(
    store: &RaxStore,
    mesh_query: Option<&str>,
    timeout_ms: u64,
) -> Result<Vec<SyncMeshEntry>> {
    let all = list_mesh_memberships(store)?;
    let targets: Vec<MeshMembership> = match mesh_query {
        Some(q) => all
            .into_iter()
            .filter(|m| m.mesh_id == q || m.mesh_name == q)
            .collect(),
        None => all,
    };

    let identity = store.load_or_create_identity(None)?;
    let mut results = Vec::new();

    for m in targets {
        if m.is_coordinator {
            results.push(SyncMeshEntry {
                mesh_id: m.mesh_id,
                mesh_name: m.mesh_name,
                ok: true,
                version: Some(m.directory.as_ref().map(|d| d.version).unwrap_or(0)),
                synced_hosts: Some(m.directory.as_ref().map(|d| d.hosts.len()).unwrap_or(0)),
                removed_hosts: Some(0),
                error: None,
            });
            continue;
        }

        let mut cands: Vec<(String, Option<String>, Option<u16>, Option<String>)> = Vec::new();
        if m.coordinator.address.is_some() || m.coordinator.relay_url.is_some() {
            cands.push((
                m.coordinator.public_key.clone(),
                m.coordinator.address.clone(),
                m.coordinator.port,
                m.coordinator.relay_url.clone(),
            ));
        }
        if let Some(dir) = &m.directory {
            for h in &dir.hosts {
                if h.device_id == identity.device_id || h.public_key == m.coordinator.public_key {
                    continue;
                }
                if h.address.is_some() || h.relay_url.is_some() {
                    cands.push((
                        h.public_key.clone(),
                        h.address.clone(),
                        h.port,
                        h.relay_url.clone(),
                    ));
                }
            }
        }

        let mut synced = false;
        let mut last_err = "no reachable mesh host".to_string();

        for (pk_b64, addr, port, relay_url) in cands {
            let Ok(pk_vec) = decode_b64url(&pk_b64) else { continue };
            let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else { continue };
            let payload = default_auth_handshake_payload(Some(store), &identity, Some(Some(&m.mesh_id)));
            match connect_to_host(ConnectToHostOptions {
                identity: identity.clone(),
                host_public_key: pk_arr,
                host_address: addr,
                host_port: port,
                relay_url,
                handshake_payload: payload,
                udp: true,
                timeout_ms,
            })
            .await
            {
                Ok(mut sess) => {
                    let _ = sess.conn.send_control(&ControlMessage::MeshSyncReq {
                        mesh_id: m.mesh_id.clone(),
                        since_version: m.directory.as_ref().map(|d| d.version),
                    });
                    let dir_res = sess
                        .wait_for_control(timeout_ms, |msg| match msg {
                            ControlMessage::MeshSyncAck { mesh_id, directory }
                                if mesh_id == m.mesh_id =>
                            {
                                Some(Ok(directory))
                            }
                            ControlMessage::Error { code, message, .. } => {
                                Some(Err(anyhow::anyhow!("{code}: {message}")))
                            }
                            _ => None,
                        })
                        .await;
                    sess.close().await;
                    match dir_res {
                        Ok(dir) => {
                            let applied = apply_mesh_directory(store, &dir, &identity.device_id)?;
                            results.push(SyncMeshEntry {
                                mesh_id: m.mesh_id.clone(),
                                mesh_name: dir.mesh_name,
                                ok: applied.applied,
                                version: Some(dir.version),
                                synced_hosts: Some(applied.synced_hosts),
                                removed_hosts: Some(applied.removed_hosts),
                                error: applied.reason,
                            });
                            synced = true;
                            break;
                        }
                        Err(e) => last_err = e.to_string(),
                    }
                }
                Err(e) => last_err = e.to_string(),
            }
        }

        if !synced {
            results.push(SyncMeshEntry {
                mesh_id: m.mesh_id,
                mesh_name: m.mesh_name,
                ok: false,
                version: None,
                synced_hosts: None,
                removed_hosts: None,
                error: Some(last_err),
            });
        }
    }

    Ok(results)
}

pub struct LeaveMeshResult {
    pub mesh_id: String,
    pub mesh_name: String,
    pub was_coordinator: bool,
    pub remote_notified: bool,
    pub remote_error: Option<String>,
    pub removed_hosts: usize,
}

pub async fn leave_mesh(
    store: &RaxStore,
    mesh_query: &str,
    local_only: bool,
    timeout_ms: u64,
) -> Result<LeaveMeshResult> {
    let membership = find_mesh_membership(store, Some(mesh_query))?
        .ok_or_else(|| anyhow::anyhow!("unknown mesh \"{mesh_query}\"; run `rax mesh list` to view joined meshes"))?;

    let mut remote_notified = false;
    let mut remote_error = None;

    if !local_only && !membership.is_coordinator && membership.certificate.is_some() {
        if membership.coordinator.address.is_some() || membership.coordinator.relay_url.is_some() {
            let identity = store.load_or_create_identity(None)?;
            if let Ok(pk_vec) = decode_b64url(&membership.coordinator.public_key) {
                if let Ok(pk_arr) = <[u8; 32]>::try_from(pk_vec) {
                    let payload = default_auth_handshake_payload(
                        Some(store),
                        &identity,
                        Some(Some(&membership.mesh_id)),
                    );
                    match connect_to_host(ConnectToHostOptions {
                        identity,
                        host_public_key: pk_arr,
                        host_address: membership.coordinator.address.clone(),
                        host_port: membership.coordinator.port,
                        relay_url: membership.coordinator.relay_url.clone(),
                        handshake_payload: payload,
                        udp: true,
                        timeout_ms,
                    })
                    .await
                    {
                        Ok(mut sess) => {
                            let _ = sess.conn.send_control(&ControlMessage::MeshLeaveReq {
                                mesh_id: membership.mesh_id.clone(),
                            });
                            if sess
                                .wait_for_control(timeout_ms, |m| match m {
                                    ControlMessage::MeshLeaveAck { mesh_id, .. }
                                        if mesh_id == membership.mesh_id =>
                                    {
                                        Some(Ok(()))
                                    }
                                    _ => None,
                                })
                                .await
                                .is_ok()
                            {
                                remote_notified = true;
                            }
                            sess.close().await;
                        }
                        Err(e) => remote_error = Some(e.to_string()),
                    }
                }
            }
        }
    }

    let (_, removed_hosts) = remove_mesh_membership(store, &membership.mesh_id)?;
    Ok(LeaveMeshResult {
        mesh_id: membership.mesh_id,
        mesh_name: membership.mesh_name,
        was_coordinator: membership.is_coordinator,
        remote_notified,
        remote_error,
        removed_hosts,
    })
}

pub struct ResetResult {
    pub meshes_left: Vec<LeaveMeshResult>,
    pub hosts_unpaired: Vec<UnpairResult>,
    pub daemon_stopped_pid: Option<u32>,
    pub removed_files: Vec<String>,
    pub identity_kept: bool,
}

pub async fn reset_all_local_state(
    store: &RaxStore,
    local_only: bool,
    keep_identity: bool,
    stop_local_daemon: bool,
    timeout_ms: u64,
) -> Result<ResetResult> {
    let mut meshes_left = Vec::new();
    let mut hosts_unpaired = Vec::new();

    for m in list_mesh_memberships(store).unwrap_or_default() {
        if let Ok(res) = leave_mesh(store, &m.mesh_id, local_only, timeout_ms).await {
            meshes_left.push(res);
        }
    }

    let standalone_hosts: Vec<_> = store
        .list_hosts()
        .unwrap_or_default()
        .into_iter()
        .filter(|h| h.mesh_id.is_none())
        .collect();
    for h in standalone_hosts {
        if let Ok(res) = unpair_host(store, &h.alias, local_only, timeout_ms).await {
            hosts_unpaired.push(res);
        }
    }

    let host_state = store.load_host_state().ok().flatten();
    let removed_files = store.clear_all_local_state(keep_identity);

    let mut daemon_stopped_pid = None;
    if stop_local_daemon {
        if let Some(st) = host_state {
            if st.pid > 0 && st.pid != std::process::id() {
                if terminate_pid(st.pid) {
                    daemon_stopped_pid = Some(st.pid);
                }
            }
        }
    }

    Ok(ResetResult {
        meshes_left,
        hosts_unpaired,
        daemon_stopped_pid,
        removed_files,
        identity_kept: keep_identity,
    })
}

fn terminate_pid(pid: u32) -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}
