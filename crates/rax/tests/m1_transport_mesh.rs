use std::time::Duration;

use rax::cli::mesh::{
    join_mesh, leave_mesh, probe_hosts_status, reset_all_local_state, sync_meshes, unpair_host,
};
use rax::config::ca::{
    CertRole, CreateInviteOptions, InitMeshOptions, create_mesh_invite, init_mesh,
    list_mesh_memberships, revoke_mesh_member_on_coordinator,
};
use rax::config::store::{PairedHost, RaxStore, decode_b64url, now_iso};
use rax::host::daemon::{HostDaemonOptions, RaxHostDaemon};
use rax::host::pairing::{PairingBundle, decode_pairing_uri, encode_pairing_uri};
use rax::protocol::framing::{FrameDecoder, encode_frame};
use rax::protocol::messages::{ControlMessage, HandshakePayload};
use rax::relay::server::RaxRelayServer;
use rax::transport::agent_net::{
    ConnectToHostOptions, TransportKind, connect_to_host, default_auth_handshake_payload,
};

fn tmp_store() -> (tempfile::TempDir, RaxStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = RaxStore::new(Some(dir.path().to_path_buf()));
    (dir, store)
}

#[test]
fn identity_framing_and_pairing_uri_roundtrip() {
    let (_d, store) = tmp_store();
    let id1 = store.load_or_create_identity(Some("box-a")).unwrap();
    let id2 = store.load_or_create_identity(None).unwrap();
    assert_eq!(id1.device_id, id2.device_id);
    assert_eq!(id1.x25519_public_key_b64, id2.x25519_public_key_b64);
    assert_eq!(id1.ed25519_public_key_b64, id2.ed25519_public_key_b64);

    let f1 = encode_frame(&ControlMessage::Ping { seq: 1, sent_at: 100 }).unwrap();
    let f2 = encode_frame(&ControlMessage::Pong {
        seq: 1,
        sent_at: 100,
        host_time: 105,
    })
    .unwrap();
    let mut combined = Vec::new();
    combined.extend_from_slice(&f1);
    combined.extend_from_slice(&f2);

    let mut dec = FrameDecoder::new();
    let mut decoded: Vec<ControlMessage> = Vec::new();
    for chunk in combined.chunks(5) {
        decoded.extend(dec.push::<ControlMessage>(chunk).unwrap());
    }
    assert_eq!(decoded.len(), 2);

    let uri = encode_pairing_uri(&PairingBundle {
        v: 1,
        pk: id1.x25519_public_key_b64.clone(),
        addr: Some("127.0.0.1:19765".to_string()),
        relay: None,
        tok: "secret-tok".to_string(),
        exp: 9_999_999_999_999,
        name: Some("box-a".to_string()),
    })
    .unwrap();
    let parsed = decode_pairing_uri(&uri).unwrap();
    assert_eq!(parsed.pk, id1.x25519_public_key_b64);
    assert_eq!(parsed.addr.as_deref(), Some("127.0.0.1:19765"));
    assert_eq!(parsed.tok, "secret-tok");
}

#[tokio::test]
async fn pairing_one_time_token_reconnect_and_unpair() {
    let (_d1, host_store) = tmp_store();
    let (_d2, client_store) = tmp_store();

    let mut opts = HostDaemonOptions::with_store(host_store.clone());
    opts.listen_address = "127.0.0.1".to_string();
    opts.listen_port = 0;
    opts.name = Some("rust-host".to_string());
    opts.revoke_check_interval_ms = 0;
    opts.mesh_sync_interval_ms = 0;

    let mut daemon = RaxHostDaemon::new(opts).unwrap();
    let bound = daemon.start().await.unwrap().unwrap();

    let (uri, _) = daemon
        .create_pairing_uri(120, Some(&format!("127.0.0.1:{}", bound.port())), None)
        .unwrap();
    let bundle = decode_pairing_uri(&uri).unwrap();
    let host_pk: [u8; 32] = decode_b64url(&bundle.pk).unwrap().try_into().unwrap();

    let client_id = client_store.load_or_create_identity(Some("rust-client")).unwrap();
    let mut sess = connect_to_host(ConnectToHostOptions {
        identity: client_id.clone(),
        host_public_key: host_pk,
        host_address: Some("127.0.0.1".to_string()),
        host_port: Some(bound.port()),
        relay_url: None,
        handshake_payload: HandshakePayload::Pair {
            t: bundle.tok.clone(),
            n: client_id.name.clone(),
        },
        udp: true,
        timeout_ms: 4_000,
    })
    .await
    .unwrap();
    assert_eq!(sess.hello_ack.paired, Some(true));
    let rtt = sess.ping(1, 3_000).await.unwrap();
    assert!(rtt >= 0.0);
    sess.close().await;

    // One-time token reuse by another client must fail
    let (_d3, rogue_store) = tmp_store();
    let rogue_id = rogue_store.load_or_create_identity(Some("rogue")).unwrap();
    let replay = connect_to_host(ConnectToHostOptions {
        identity: rogue_id,
        host_public_key: host_pk,
        host_address: Some("127.0.0.1".to_string()),
        host_port: Some(bound.port()),
        relay_url: None,
        handshake_payload: HandshakePayload::Pair {
            t: bundle.tok,
            n: "rogue".to_string(),
        },
        udp: true,
        timeout_ms: 600,
    })
    .await;
    assert!(replay.is_err());

    // Save host & unpair cleanly
    client_store
        .upsert_host(PairedHost {
            alias: "rust-host".to_string(),
            public_key: bundle.pk,
            device_id: daemon.identity.device_id.clone(),
            address: Some("127.0.0.1".to_string()),
            port: Some(bound.port()),
            relay_url: None,
            host_name: Some("rust-host".to_string()),
            mesh_id: None,
            mesh_name: None,
            paired_at: now_iso(),
        })
        .unwrap();

    let statuses = probe_hosts_status(&client_store, 3_000).await.unwrap();
    assert_eq!(statuses.len(), 1);
    assert!(statuses[0].online);

    assert_eq!(host_store.list_authorized_peers().unwrap().len(), 1);
    let unpair = unpair_host(&client_store, "rust-host", false, 3_000)
        .await
        .unwrap();
    assert!(unpair.remote_notified);
    assert_eq!(host_store.list_authorized_peers().unwrap().len(), 0);
    assert_eq!(client_store.list_hosts().unwrap().len(), 0);

    daemon.stop().await;
}

#[tokio::test]
async fn relay_only_and_p2p_probe_upgrade() {
    let mut relay = RaxRelayServer::start("127.0.0.1", 0).await.unwrap();
    let relay_url = relay.url().to_string();

    let (_d1, host_store) = tmp_store();
    let (_d2, client_store) = tmp_store();

    let mut opts = HostDaemonOptions::with_store(host_store);
    opts.listen_address = "127.0.0.1".to_string();
    opts.listen_port = 0;
    opts.relay_url = Some(relay_url.clone());
    opts.udp = true;
    opts.name = Some("relay-host".to_string());
    opts.revoke_check_interval_ms = 0;
    opts.mesh_sync_interval_ms = 0;

    let mut daemon = RaxHostDaemon::new(opts).unwrap();
    let _bound = daemon.start().await.unwrap().unwrap();
    let (uri, _) = daemon
        .create_pairing_uri(120, None, Some(&relay_url))
        .unwrap();
    let bundle = decode_pairing_uri(&uri).unwrap();
    let host_pk: [u8; 32] = decode_b64url(&bundle.pk).unwrap().try_into().unwrap();
    let client_id = client_store.load_or_create_identity(Some("nat-client")).unwrap();

    // 1. Relay-only (UDP disabled)
    let mut sess_relay = connect_to_host(ConnectToHostOptions {
        identity: client_id.clone(),
        host_public_key: host_pk,
        host_address: None,
        host_port: None,
        relay_url: Some(relay_url.clone()),
        handshake_payload: HandshakePayload::Pair {
            t: bundle.tok,
            n: client_id.name.clone(),
        },
        udp: false,
        timeout_ms: 5_000,
    })
    .await
    .unwrap();
    assert_eq!(sess_relay.conn.transport_kind().await, TransportKind::Relay);
    let rtt = sess_relay.ping(1, 3_000).await.unwrap();
    assert!(rtt >= 0.0);
    assert!(relay.stats().await.packets_forwarded > 0);
    sess_relay.close().await;

    // 2. Connect via relay with UDP enabled -> P2P probe upgrades to direct!
    let mut sess_up = connect_to_host(ConnectToHostOptions {
        identity: client_id.clone(),
        host_public_key: host_pk,
        host_address: None,
        host_port: None,
        relay_url: Some(relay_url),
        handshake_payload: HandshakePayload::Auth {
            n: client_id.name.clone(),
        },
        udp: true,
        timeout_ms: 5_000,
    })
    .await
    .unwrap();
    let mut upgraded = false;
    for seq in 1..=15 {
        let _ = sess_up.ping(seq, 2_000).await.unwrap();
        if sess_up.conn.transport_kind().await == TransportKind::Direct {
            upgraded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(upgraded, "expected relay session to upgrade to direct P2P UDP");
    sess_up.close().await;

    daemon.stop().await;
    relay.stop().await;
}

#[tokio::test]
async fn multi_mesh_join_sync_revoke_leave_and_reset() {
    let (_d1, coord_a_store) = tmp_store();
    let (_d2, coord_b_store) = tmp_store();
    let (_d3, host2_store) = tmp_store();
    let (_d4, client_store) = tmp_store();

    let make_daemon = |store: RaxStore, name: &str| {
        let mut o = HostDaemonOptions::with_store(store);
        o.listen_address = "127.0.0.1".to_string();
        o.listen_port = 0;
        o.name = Some(name.to_string());
        o.revoke_check_interval_ms = 0;
        o.mesh_sync_interval_ms = 0;
        RaxHostDaemon::new(o).unwrap()
    };

    let mut coord_a = make_daemon(coord_a_store.clone(), "gpu");
    let mut coord_b = make_daemon(coord_b_store.clone(), "gpu");
    let mut host2 = make_daemon(host2_store.clone(), "tokyo");

    let bound_a = coord_a.start().await.unwrap().unwrap();
    let bound_b = coord_b.start().await.unwrap().unwrap();
    let bound_h2 = host2.start().await.unwrap().unwrap();

    init_mesh(
        &coord_a_store,
        InitMeshOptions {
            name: Some("personal".to_string()),
            coordinator_name: Some("gpu".to_string()),
            address: Some("127.0.0.1".to_string()),
            port: Some(bound_a.port()),
            relay_url: None,
        },
    )
    .unwrap();
    init_mesh(
        &coord_b_store,
        InitMeshOptions {
            name: Some("work".to_string()),
            coordinator_name: Some("gpu".to_string()),
            address: Some("127.0.0.1".to_string()),
            port: Some(bound_b.port()),
            relay_url: None,
        },
    )
    .unwrap();

    // host2 joins personal mesh
    let (h2_inv, _, _) = create_mesh_invite(
        &coord_a_store,
        CreateInviteOptions {
            mesh_query: Some("personal".to_string()),
            role: CertRole::Host,
            name: Some("tokyo".to_string()),
            public_addr_override: Some(format!("127.0.0.1:{}", bound_a.port())),
            ..Default::default()
        },
    )
    .unwrap();
    join_mesh(
        &host2_store,
        &h2_inv,
        Some("tokyo"),
        Some(&format!("127.0.0.1:{}", bound_h2.port())),
        None,
        5_000,
    )
    .await
    .unwrap();

    // client joins BOTH personal and work meshes
    let (c_inv_a, _, _) = create_mesh_invite(
        &coord_a_store,
        CreateInviteOptions {
            mesh_query: Some("personal".to_string()),
            role: CertRole::Client,
            public_addr_override: Some(format!("127.0.0.1:{}", bound_a.port())),
            ..Default::default()
        },
    )
    .unwrap();
    let (c_inv_b, _, _) = create_mesh_invite(
        &coord_b_store,
        CreateInviteOptions {
            mesh_query: Some("work".to_string()),
            role: CertRole::Client,
            public_addr_override: Some(format!("127.0.0.1:{}", bound_b.port())),
            ..Default::default()
        },
    )
    .unwrap();

    let join_a = join_mesh(&client_store, &c_inv_a, Some("laptop"), None, None, 5_000)
        .await
        .unwrap();
    assert_eq!(join_a.synced_hosts, 2); // gpu + tokyo

    let join_b = join_mesh(&client_store, &c_inv_b, Some("laptop"), None, None, 5_000)
        .await
        .unwrap();
    assert_eq!(join_b.synced_hosts, 1);

    let mut aliases: Vec<String> = client_store
        .list_hosts()
        .unwrap()
        .into_iter()
        .map(|h| h.alias)
        .collect();
    aliases.sort();
    assert_eq!(aliases, vec!["gpu", "tokyo", "work/gpu"]);

    let statuses = probe_hosts_status(&client_store, 4_000).await.unwrap();
    assert_eq!(statuses.len(), 3);
    assert!(statuses.iter().all(|s| s.online));

    let sync_res = sync_meshes(&client_store, None, 3_000).await.unwrap();
    assert_eq!(sync_res.len(), 2);
    assert!(sync_res.iter().all(|r| r.ok));

    // Revoke client in `personal`, host2 syncs and rejects client while `work/gpu` stays ONLINE!
    let client_id = client_store.load_or_create_identity(None).unwrap();
    revoke_mesh_member_on_coordinator(&coord_a_store, "laptop", Some("personal")).unwrap();
    assert_eq!(host2.sync_joined_meshes().await, 1);

    let tokyo = client_store.get_host("tokyo").unwrap().unwrap();
    let tokyo_pk: [u8; 32] = decode_b64url(&tokyo.public_key).unwrap().try_into().unwrap();
    let payload = default_auth_handshake_payload(
        Some(&client_store),
        &client_id,
        Some(tokyo.mesh_id.as_deref()),
    );
    let denied = connect_to_host(ConnectToHostOptions {
        identity: client_id.clone(),
        host_public_key: tokyo_pk,
        host_address: tokyo.address,
        host_port: tokyo.port,
        relay_url: None,
        handshake_payload: payload,
        udp: true,
        timeout_ms: 600,
    })
    .await;
    assert!(denied.is_err());

    // Leave `personal` locally, then full reset notifies `work` coordinator and wipes state
    let leave_res = leave_mesh(&client_store, "personal", true, 2_000)
        .await
        .unwrap();
    assert_eq!(leave_res.removed_hosts, 2);
    assert_eq!(list_mesh_memberships(&client_store).unwrap().len(), 1);

    let reset = reset_all_local_state(&client_store, false, false, false, 3_000)
        .await
        .unwrap();
    assert_eq!(reset.meshes_left.len(), 1);
    assert!(reset.meshes_left[0].remote_notified);
    assert!(!client_store.paths.identity_file.exists());
    let work_dir = list_mesh_memberships(&coord_b_store).unwrap()[0]
        .directory
        .clone()
        .unwrap();
    assert!(work_dir.revoked_device_ids.contains(&client_id.device_id));

    host2.stop().await;
    coord_b.stop().await;
    coord_a.stop().await;
}
