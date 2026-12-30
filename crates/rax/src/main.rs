use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Result, bail};
use chrono::DateTime;
use clap::{Parser, Subcommand};

use rax::cli::mesh::{
    join_mesh, leave_mesh, probe_hosts_status, reset_all_local_state, sync_meshes, unpair_host,
};
use rax::cli::run::{RunAgentOptions, parse_agent_kind, parse_codex_mode, run_remote_agent};
use rax::config::ca::{
    CertRole, CreateInviteOptions, InitMeshOptions, create_mesh_invite, init_ca_root, init_mesh,
    install_device_certificate, issue_device_certificate, list_mesh_memberships, load_ca_root,
    load_mesh_config, revoke_mesh_device, revoke_mesh_member_on_coordinator, trust_ca_root,
};
use rax::config::store::{
    PairedHost, RaxStore, decode_b64url, device_id_from_public_key, now_iso, now_unix_ms,
};
use rax::host::daemon::{HostDaemonOptions, RaxHostDaemon};
use rax::host::launchers::agy::{run_agy_pre_tool_guard_hook, run_agy_session_start_hook};
use rax::host::pairing::{
    PairingBundle, decode_pairing_uri, encode_pairing_uri, format_host_port, parse_host_port,
};
use rax::protocol::messages::HandshakePayload;
use rax::relay::server::RaxRelayServer;
use rax::transport::agent_net::{
    ConnectToHostOptions, connect_to_host, default_auth_handshake_payload,
};

#[derive(Parser)]
#[command(
    name = "rax",
    version,
    about = "Remote Agent eXec — minimal E2EE remote coding agent tunnel (remote brain, local hands)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show or create local device identity
    Id,
    /// Start remote host daemon or manage host peers/pairing
    Host {
        #[command(subcommand)]
        sub: Option<HostSubcommand>,
        #[arg(long, default_value = "0.0.0.0:19765")]
        listen: String,
        #[arg(long)]
        public_addr: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long)]
        with_relay: bool,
        #[arg(long, default_value = "0.0.0.0:19766")]
        relay_listen: String,
        #[arg(long)]
        no_udp: bool,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        pair: bool,
        #[arg(long, default_value_t = 300)]
        ttl: u64,
    },
    /// Run standalone stateless E2EE ciphertext relay
    Relay {
        #[arg(long, default_value = "0.0.0.0:19766")]
        listen: String,
    },
    /// Pair with a remote host over E2EE Noise_IK
    Pair {
        uri: String,
        #[arg(long)]
        name: Option<String>,
    },
    /// Unpair a remote host (notifies host unless --local)
    Unpair {
        alias: String,
        #[arg(long)]
        local: bool,
    },
    /// List paired and mesh-synced remote hosts
    Hosts,
    /// Sync meshes & probe hosts (online/RTT/path/remote agents)
    Status {
        #[arg(long, default_value_t = 3000)]
        timeout: u64,
    },
    /// Test E2EE connectivity and RTT
    Ping {
        alias: String,
        #[arg(long, default_value_t = 4)]
        count: u32,
    },
    /// Manage multi-device Meshes
    Mesh {
        #[command(subcommand)]
        sub: Option<MeshSubcommand>,
    },
    /// Join a Mesh using a one-time invite URI (rax://join/...)
    Join {
        uri: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        public_addr: Option<String>,
        #[arg(long)]
        relay: Option<String>,
    },
    /// Legacy Mini-CA commands (kept for compatibility)
    Ca {
        #[command(subcommand)]
        sub: Option<CaSubcommand>,
    },
    /// Run a remote coding agent (claude, pi, codex, agy) against the local workspace
    Run {
        /// Agent name: claude, pi, codex, agy
        agent: String,
        /// Remote host alias (optional when only one host is paired)
        #[arg(long)]
        host: Option<String>,
        /// Local workspace directory (defaults to current working directory)
        #[arg(long)]
        workspace: Option<PathBuf>,
        /// Allow agent to access paths outside the local workspace (sensitive paths remain blocked)
        #[arg(long)]
        allow_outside: bool,
        /// Disable interactive PTY (pipe stdio directly)
        #[arg(long)]
        no_tty: bool,
        /// Codex execution mode: auto, mcp, exec-server
        #[arg(long)]
        codex_mode: Option<String>,
        /// Extra arguments passed directly to the remote agent (after --)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        agent_args: Vec<String>,
    },
    /// Leave all meshes, unpair all hosts, stop local daemon, and wipe ~/.rax
    Reset {
        #[arg(short = 'y', long)]
        yes: bool,
        #[arg(long)]
        local: bool,
        #[arg(long)]
        keep_id: bool,
    },
    /// Internal hook dispatcher for Antigravity (agy) remote guard
    #[command(name = "__hook", hide = true)]
    Hook {
        kind: String,
        path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum HostSubcommand {
    /// Generate a one-time pairing URI for a running host
    Pair {
        #[arg(long)]
        public_addr: Option<String>,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        #[arg(long)]
        name: Option<String>,
    },
    /// List authorized client peers
    Peers,
    /// Revoke an authorized client peer
    Revoke { target: String },
}

#[derive(Subcommand)]
enum MeshSubcommand {
    /// Initialize a multi-device Mesh on this coordinator host
    Init {
        #[arg(long, default_value = "default")]
        name: String,
        #[arg(long)]
        host_name: Option<String>,
        #[arg(long)]
        public_addr: Option<String>,
        #[arg(long)]
        relay: Option<String>,
    },
    /// Issue a one-time invite URI (rax://join/...)
    Invite {
        #[arg(long, default_value = "client")]
        role: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        mesh: Option<String>,
        #[arg(long, default_value_t = 600)]
        ttl: u64,
        #[arg(long, default_value_t = 90)]
        days: u64,
        #[arg(long)]
        public_addr: Option<String>,
        #[arg(long)]
        relay: Option<String>,
    },
    /// List joined Meshes and coordinator members
    List,
    /// Sync latest signed Host directory & revocation list
    Sync {
        mesh: Option<String>,
    },
    /// Revoke a Mesh client or host (propagates on sync)
    Revoke {
        target: String,
        #[arg(long)]
        mesh: Option<String>,
    },
    /// Leave a Mesh and remove its local cert & hosts
    Leave {
        mesh: String,
        #[arg(long)]
        local: bool,
    },
}

#[derive(Subcommand)]
enum CaSubcommand {
    Init {
        #[arg(long, default_value = "rax-mesh")]
        name: String,
    },
    Issue {
        #[arg(long)]
        pubkey: String,
        #[arg(long, default_value = "device")]
        name: String,
        #[arg(long, default_value = "both")]
        role: String,
        #[arg(long, default_value_t = 30)]
        days: u64,
    },
    Trust {
        root_pk: String,
        #[arg(long)]
        name: Option<String>,
    },
    Install { uri: String },
    Revoke { device_id: String },
    Info,
}

fn format_iso(ms: i64) -> String {
    DateTime::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| ms.to_string())
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    let store = RaxStore::new(None);

    match cli.command {
        Commands::Id => {
            let id = store.load_or_create_identity(None)?;
            println!("Device ID : {}", id.device_id);
            println!("Name      : {}", id.name);
            println!("X25519 PK : {}", id.x25519_public_key_b64);
            println!("Ed25519 PK: {}", id.ed25519_public_key_b64);
            println!("Config Dir: {}", store.paths.home.display());
        }
        Commands::Host {
            sub,
            listen,
            public_addr,
            relay,
            with_relay,
            relay_listen,
            no_udp,
            name,
            pair,
            ttl,
        } => match sub {
            Some(HostSubcommand::Pair {
                public_addr,
                relay,
                ttl,
                name,
            }) => {
                let id = store.load_or_create_identity(name.as_deref())?;
                let state = store.load_host_state()?;
                let pub_addr = public_addr
                    .or_else(|| state.as_ref().and_then(|s| s.public_address.clone()))
                    .or_else(|| {
                        state.as_ref().and_then(|s| {
                            if s.listen_port > 0 {
                                let host = if s.listen_address == "0.0.0.0" {
                                    "127.0.0.1"
                                } else {
                                    &s.listen_address
                                };
                                Some(format_host_port(host, s.listen_port))
                            } else {
                                None
                            }
                        })
                    });
                let relay_url = relay.or_else(|| state.as_ref().and_then(|s| s.relay_url.clone()));
                if pub_addr.is_none() && relay_url.is_none() {
                    bail!("cannot determine host address or relay; pass --public-addr <host:port> or --relay <ws://...>");
                }
                if let Some(a) = &pub_addr {
                    parse_host_port(a, 19765)?;
                }
                let (raw_token, record) = store.create_pairing_ticket(ttl)?;
                let uri = encode_pairing_uri(&PairingBundle {
                    v: 1,
                    pk: id.x25519_public_key_b64,
                    addr: pub_addr,
                    relay: relay_url,
                    tok: raw_token,
                    exp: record.expires_at,
                    name: name
                        .or_else(|| state.as_ref().map(|s| s.name.clone()))
                        .or(Some(id.name)),
                })?;
                println!(
                    "Pairing URI (expires {}, one-time):",
                    format_iso(record.expires_at)
                );
                println!("{uri}");
            }
            Some(HostSubcommand::Peers) => {
                let peers = store.list_authorized_peers()?;
                if peers.is_empty() {
                    println!("No authorized peers yet. Run `rax host pair` to issue a pairing URI.");
                    return Ok(());
                }
                for p in peers {
                    let seen = p
                        .last_seen_at
                        .map(|s| format!("  lastSeen={s}"))
                        .unwrap_or_default();
                    println!("{}  {}  added={}{}", p.device_id, p.name, p.added_at, seen);
                }
            }
            Some(HostSubcommand::Revoke { target }) => {
                let removed = store.revoke_authorized_peer(&target)?;
                if removed.is_empty() {
                    eprintln!("No authorized peer matched \"{target}\".");
                    std::process::exit(1);
                }
                for r in removed {
                    println!(
                        "Revoked peer {} ({}). Active sessions will be disconnected.",
                        r.name, r.device_id
                    );
                }
            }
            None => {
                let parsed_listen = parse_host_port(&listen, 19765)?;
                let parsed_relay = parse_host_port(&relay_listen, 19766)?;
                if let Some(a) = &public_addr {
                    parse_host_port(a, parsed_listen.port)?;
                }
                let mut opts = HostDaemonOptions::with_store(store);
                opts.listen_address = parsed_listen.address;
                opts.listen_port = parsed_listen.port;
                opts.public_address = public_addr.clone();
                opts.relay_url = relay.clone();
                opts.with_relay = with_relay;
                opts.relay_listen_address = parsed_relay.address;
                opts.relay_listen_port = parsed_relay.port;
                opts.udp = !no_udp;
                opts.name = name;

                let mut daemon = RaxHostDaemon::new(opts)?;
                let bound = daemon.start().await?;
                if let Some(addr) = bound {
                    println!(
                        "[rax host] listening on udp://{}",
                        format_host_port(&addr.ip().to_string(), addr.port())
                    );
                } else {
                    println!("[rax host] running in relay-only mode (UDP disabled)");
                }
                if let Some(r) = &relay {
                    println!("[rax host] registered on relay: {r}");
                }
                if let Some(url) = daemon.embedded_relay_url() {
                    println!("[rax host] embedded E2EE relay listening on {url}");
                }
                println!(
                    "[rax host] deviceId={} name={}",
                    daemon.identity.device_id, daemon.host_name
                );

                if pair {
                    let (uri, exp) =
                        daemon.create_pairing_uri(ttl, public_addr.as_deref(), relay.as_deref())?;
                    println!(
                        "\nPairing URI (expires {}, one-time):\n{uri}\n",
                        format_iso(exp)
                    );
                }

                tokio::signal::ctrl_c().await?;
                println!("\n[rax host] shutting down...");
                daemon.stop().await;
            }
        },
        Commands::Relay { listen } => {
            let parsed = parse_host_port(&listen, 19766)?;
            let mut relay = RaxRelayServer::start(&parsed.address, parsed.port).await?;
            let addr = relay.local_addr();
            println!(
                "[rax relay] stateless E2EE relay listening on {} (health: http://{}/health)",
                relay.url(),
                format_host_port(&addr.ip().to_string(), addr.port())
            );
            tokio::signal::ctrl_c().await?;
            println!("\n[rax relay] shutting down...");
            relay.stop().await;
        }
        Commands::Pair { uri, name } => {
            let bundle = decode_pairing_uri(&uri)?;
            if now_unix_ms() > bundle.exp {
                bail!("pairing URI has expired; generate a fresh one on the host with `rax host pair`");
            }
            let identity = store.load_or_create_identity(None)?;
            let host_pk: [u8; 32] = decode_b64url(&bundle.pk)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid host public key"))?;
            let parsed_addr = match &bundle.addr {
                Some(a) => Some(parse_host_port(a, 19765)?),
                None => None,
            };

            let sess = connect_to_host(ConnectToHostOptions {
                identity: identity.clone(),
                host_public_key: host_pk,
                host_address: parsed_addr.as_ref().map(|p| p.address.clone()),
                host_port: parsed_addr.as_ref().map(|p| p.port),
                relay_url: bundle.relay.clone(),
                handshake_payload: HandshakePayload::Pair {
                    t: bundle.tok,
                    n: identity.name.clone(),
                },
                udp: true,
                timeout_ms: 8_000,
            })
            .await?;

            let transport_kind = sess.conn.transport_kind().await;
            let ack = sess.hello_ack.clone();
            sess.close().await;

            let alias = name
                .or(bundle.name)
                .or_else(|| if ack.name.is_empty() { None } else { Some(ack.name.clone()) })
                .unwrap_or_else(|| device_id_from_public_key(&host_pk));

            store.upsert_host(PairedHost {
                alias: alias.clone(),
                public_key: bundle.pk,
                device_id: ack.device_id.clone(),
                address: parsed_addr.as_ref().map(|p| p.address.clone()),
                port: parsed_addr.as_ref().map(|p| p.port),
                relay_url: bundle.relay.clone(),
                host_name: Some(ack.name),
                mesh_id: None,
                mesh_name: None,
                paired_at: now_iso(),
            })?;

            let ep_label = match parsed_addr {
                Some(p) => format_host_port(&p.address, p.port),
                None => bundle.relay.unwrap_or_else(|| "relay".to_string()),
            };
            println!(
                "Paired with host \"{}\" ({}) via {} ({}).",
                alias,
                ack.device_id,
                transport_kind.as_str(),
                ep_label
            );
            if !ack.available_agents.is_empty() {
                println!("Remote agents detected: {}", ack.available_agents.join(", "));
            }
        }
        Commands::Unpair { alias, local } => {
            let res = unpair_host(&store, &alias, local, 3_000).await?;
            if local {
                println!(
                    "Removed local host \"{}\" ({}) without contacting remote host.",
                    res.alias, res.device_id
                );
            } else if res.remote_notified {
                println!(
                    "Unpaired host \"{}\" ({}) locally and revoked access on remote host.",
                    res.alias, res.device_id
                );
            } else {
                println!(
                    "Removed local host \"{}\" ({}); remote host was unreachable ({}).",
                    res.alias,
                    res.device_id,
                    res.remote_error.as_deref().unwrap_or("offline")
                );
            }
        }
        Commands::Hosts => {
            let hosts = store.list_hosts()?;
            if hosts.is_empty() {
                println!("No paired hosts yet. Run `rax pair <rax://pair/...>` or `rax join <rax://join/...>` first.");
                return Ok(());
            }
            for h in hosts {
                let ep = match (&h.address, h.port) {
                    (Some(a), Some(p)) => format_host_port(a, p),
                    _ => "(relay-only)".to_string(),
                };
                let relay_tag = h
                    .relay_url
                    .as_deref()
                    .map(|r| format!("  relay={r}"))
                    .unwrap_or_default();
                let mesh_tag = h
                    .mesh_id
                    .as_deref()
                    .map(|id| format!("  mesh={}", h.mesh_name.as_deref().unwrap_or(id)))
                    .unwrap_or_default();
                println!(
                    "{}  {}{}{}  id={}  paired={}",
                    h.alias, ep, relay_tag, mesh_tag, h.device_id, h.paired_at
                );
            }
        }
        Commands::Status { timeout } => {
            if list_mesh_memberships(&store)?.iter().any(|m| !m.is_coordinator) {
                let _ = sync_meshes(&store, None, timeout.min(2_500)).await;
            }
            let results = probe_hosts_status(&store, timeout).await?;
            if results.is_empty() {
                println!("No paired hosts yet. Run `rax pair <rax://pair/...>` or `rax join <rax://join/...>` first.");
                return Ok(());
            }
            for r in results {
                if r.online {
                    let agents = if r.available_agents.is_empty() {
                        "none".to_string()
                    } else {
                        r.available_agents.join(",")
                    };
                    println!(
                        "{}  ONLINE  {:.1}ms  path={}  {}  {}/{}  agents=[{}]",
                        r.alias,
                        r.rtt_ms.unwrap_or(0.0),
                        r.path.map(|p| p.as_str()).unwrap_or("unknown"),
                        r.endpoint,
                        r.platform.as_deref().unwrap_or("?"),
                        r.arch.as_deref().unwrap_or("?"),
                        agents
                    );
                } else {
                    println!(
                        "{}  OFFLINE  {}  ({})",
                        r.alias,
                        r.endpoint,
                        r.error.as_deref().unwrap_or("unreachable")
                    );
                }
            }
        }
        Commands::Ping { alias, count } => {
            let host = store
                .get_host(&alias)?
                .ok_or_else(|| anyhow::anyhow!("unknown host \"{alias}\"; run `rax hosts` to list paired hosts"))?;
            let identity = store.load_or_create_identity(None)?;
            let pk: [u8; 32] = decode_b64url(&host.public_key)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid host public key"))?;
            let payload =
                default_auth_handshake_payload(Some(&store), &identity, Some(host.mesh_id.as_deref()));

            let mut sess = connect_to_host(ConnectToHostOptions {
                identity,
                host_public_key: pk,
                host_address: host.address.clone(),
                host_port: host.port,
                relay_url: host.relay_url.clone(),
                handshake_payload: payload,
                udp: true,
                timeout_ms: 8_000,
            })
            .await?;

            let kind = sess.conn.transport_kind().await;
            println!(
                "Connected to {} ({}, {}/{}, path={})",
                host.alias,
                sess.hello_ack.device_id,
                sess.hello_ack.platform,
                sess.hello_ack.arch,
                kind.as_str()
            );
            let mut rtts = Vec::new();
            for seq in 1..=count {
                let rtt = sess.ping(seq, 5_000).await?;
                let p = sess.conn.transport_kind().await;
                rtts.push(rtt);
                println!("seq={seq} rtt={rtt:.2}ms path={}", p.as_str());
            }
            let avg = rtts.iter().sum::<f64>() / (rtts.len().max(1) as f64);
            println!("--- {}: {}/{} ok, avg={avg:.2}ms ---", host.alias, rtts.len(), count);
            sess.close().await;
        }
        Commands::Mesh { sub } => match sub.unwrap_or(MeshSubcommand::List) {
            MeshSubcommand::Init {
                name,
                host_name,
                public_addr,
                relay,
            } => {
                let parsed = match public_addr {
                    Some(a) => Some(parse_host_port(&a, 19765)?),
                    None => None,
                };
                let mesh = init_mesh(
                    &store,
                    InitMeshOptions {
                        name: Some(name),
                        coordinator_name: host_name,
                        address: parsed.as_ref().map(|p| p.address.clone()),
                        port: parsed.as_ref().map(|p| p.port),
                        relay_url: relay,
                    },
                )?;
                println!(
                    "Mesh \"{}\" initialized (id={}, coordinator={}).",
                    mesh.mesh_name, mesh.mesh_id, mesh.coordinator.name
                );
                println!("Run `rax mesh invite` to generate a one-time join URI for new clients or hosts.");
            }
            MeshSubcommand::Invite {
                role,
                name,
                mesh,
                ttl,
                days,
                public_addr,
                relay,
            } => {
                let parsed_role = CertRole::parse_str(&role)?;
                let (uri, exp, m) = create_mesh_invite(
                    &store,
                    CreateInviteOptions {
                        mesh_query: mesh,
                        role: parsed_role,
                        name,
                        ttl_seconds: ttl,
                        cert_days: days,
                        public_addr_override: public_addr,
                        relay_url_override: relay,
                    },
                )?;
                println!(
                    "Mesh \"{}\" invite URI (role={}, expires {}, one-time):",
                    m.mesh_name,
                    parsed_role.as_str(),
                    format_iso(exp)
                );
                println!("{uri}");
            }
            MeshSubcommand::List => {
                let meshes = list_mesh_memberships(&store)?;
                if meshes.is_empty() {
                    println!("Not a member of any Mesh yet. Run `rax mesh init` (on host) or `rax join <rax://join/...>`.");
                    return Ok(());
                }
                for m in meshes {
                    let ver = m.directory.as_ref().map(|d| d.version).unwrap_or(0);
                    let host_count = m.directory.as_ref().map(|d| d.hosts.len()).unwrap_or(0);
                    let rev_count = m
                        .directory
                        .as_ref()
                        .map(|d| d.revoked_device_ids.len())
                        .unwrap_or(0);
                    let tag = if m.is_coordinator { "coordinator" } else { "member" };
                    println!(
                        "{}  id={}  role={} ({})  hosts={}  revoked={}  dir=v{}",
                        m.mesh_name,
                        m.mesh_id,
                        m.role.as_str(),
                        tag,
                        host_count,
                        rev_count,
                        ver
                    );
                    if m.is_coordinator {
                        if let Some(members) = m.members {
                            for mem in members {
                                let status = match mem.revoked_at {
                                    Some(ts) => format!("REVOKED({ts})"),
                                    None => "active".to_string(),
                                };
                                println!(
                                    "  - {}  id={}  role={}  {}",
                                    mem.name,
                                    mem.device_id,
                                    mem.role.as_str(),
                                    status
                                );
                            }
                        }
                    }
                }
            }
            MeshSubcommand::Sync { mesh } => {
                let entries = sync_meshes(&store, mesh.as_deref(), 4_000).await?;
                if entries.is_empty() {
                    println!("No joined Meshes to sync.");
                    return Ok(());
                }
                for e in entries {
                    if e.ok {
                        let rem = match e.removed_hosts {
                            Some(n) if n > 0 => format!("  removed={n}"),
                            _ => String::new(),
                        };
                        println!(
                            "{}  SYNCED  dir=v{}  hosts={}{}",
                            e.mesh_name,
                            e.version.unwrap_or(0),
                            e.synced_hosts.unwrap_or(0),
                            rem
                        );
                    } else {
                        println!(
                            "{}  FAILED  ({})",
                            e.mesh_name,
                            e.error.as_deref().unwrap_or("unreachable")
                        );
                    }
                }
            }
            MeshSubcommand::Revoke { target, mesh } => {
                let res = revoke_mesh_member_on_coordinator(&store, &target, mesh.as_deref())?;
                let label = match res.revoked_name {
                    Some(n) => format!("{n} ({})", res.revoked_device_id),
                    None => res.revoked_device_id,
                };
                println!(
                    "Revoked {} from mesh \"{}\" (dir=v{}).",
                    label, res.mesh_name, res.directory.version
                );
                println!("Active sessions on this host will be disconnected; other hosts will enforce on next sync.");
            }
            MeshSubcommand::Leave { mesh, local } => {
                let res = leave_mesh(&store, &mesh, local, 3_000).await?;
                let note = if res.was_coordinator {
                    "coordinator root removed locally".to_string()
                } else if local {
                    "local only".to_string()
                } else if res.remote_notified {
                    "coordinator notified and membership revoked".to_string()
                } else {
                    format!(
                        "coordinator unreachable ({}), cleaned locally",
                        res.remote_error.as_deref().unwrap_or("offline")
                    )
                };
                println!(
                    "Left mesh \"{}\" ({}) [{}]; removed {} host(s).",
                    res.mesh_name, res.mesh_id, note, res.removed_hosts
                );
            }
        },
        Commands::Join {
            uri,
            name,
            public_addr,
            relay,
        } => {
            let res = join_mesh(
                &store,
                &uri,
                name.as_deref(),
                public_addr.as_deref(),
                relay.as_deref(),
                8_000,
            )
            .await?;
            println!(
                "Joined mesh \"{}\" ({}) as {} \"{}\" via {}.",
                res.mesh_name,
                res.mesh_id,
                res.role.as_str(),
                res.device_name,
                res.transport_path.as_str()
            );
            println!(
                "Synced {} remote host(s) (directory v{}).",
                res.synced_hosts, res.directory_version
            );
        }
        Commands::Ca { sub } => match sub.unwrap_or(CaSubcommand::Info) {
            CaSubcommand::Init { name } => {
                let root = init_ca_root(&store, &name)?;
                println!("CA Root initialized ({})", root.name);
                println!("Root Public Key: {}", root.root_public_key);
            }
            CaSubcommand::Issue {
                pubkey,
                name,
                role,
                days,
            } => {
                let parsed_role = CertRole::parse_str(&role)?;
                let (cert, uri) =
                    issue_device_certificate(&store, &pubkey, &name, parsed_role, days, None)?;
                println!(
                    "Issued certificate for {} ({}), role={}, expires={}:",
                    cert.name,
                    cert.id,
                    cert.role.as_str(),
                    format_iso(cert.exp)
                );
                println!("{uri}");
            }
            CaSubcommand::Trust { root_pk, name } => {
                trust_ca_root(&store, &root_pk, name.as_deref())?;
                println!("Trusted CA root {root_pk}");
            }
            CaSubcommand::Install { uri } => {
                let cert = install_device_certificate(&store, &uri)?;
                println!(
                    "Installed DeviceCertificate for {} ({}), role={}, expires={}",
                    cert.name,
                    cert.id,
                    cert.role.as_str(),
                    format_iso(cert.exp)
                );
            }
            CaSubcommand::Revoke { device_id } => {
                revoke_mesh_device(&store, &device_id)?;
                println!("Revoked mesh device {device_id}");
            }
            CaSubcommand::Info => {
                let root = load_ca_root(&store)?;
                let mesh = load_mesh_config(&store)?;
                match root {
                    Some(r) => println!("CA Root Owner : {} ({})", r.name, r.root_public_key),
                    None => println!("CA Root Owner : none"),
                }
                println!("Trusted Roots : {}", mesh.trusted_roots.len());
                for r in &mesh.trusted_roots {
                    let n = r.name.as_deref().map(|s| format!(" ({s})")).unwrap_or_default();
                    println!("  - {}{}", r.root_pk, n);
                }
                match &mesh.certificate {
                    Some(c) => println!(
                        "Device Cert   : {} ({}) exp={}",
                        c.name,
                        c.id,
                        format_iso(c.exp)
                    ),
                    None => println!("Device Cert   : none"),
                }
                let rev = if mesh.revoked_device_ids.is_empty() {
                    "none".to_string()
                } else {
                    mesh.revoked_device_ids.join(", ")
                };
                println!("Revoked IDs   : {rev}");
            }
        },
        Commands::Run {
            agent,
            host,
            workspace,
            allow_outside,
            no_tty,
            codex_mode,
            agent_args,
        } => {
            let agent_kind = parse_agent_kind(&agent)?;
            let parsed_codex_mode = match codex_mode {
                Some(m) => Some(parse_codex_mode(&m)?),
                None => None,
            };
            let target_host = match host {
                Some(alias) => store
                    .get_host(&alias)?
                    .ok_or_else(|| anyhow::anyhow!("unknown host alias \"{alias}\". Run `rax hosts` to list paired hosts."))?,
                None => {
                    let all = store.list_hosts()?;
                    if all.len() == 1 {
                        all.into_iter().next().unwrap()
                    } else if all.is_empty() {
                        bail!("no paired hosts found. Run `rax pair <uri>` or `rax join <uri>` first.");
                    } else {
                        let aliases: Vec<String> = all.into_iter().map(|h| h.alias).collect();
                        bail!(
                            "multiple paired hosts found ({}); specify one with `--host <alias>`.",
                            aliases.join(", ")
                        );
                    }
                }
            };
            let workspace_root = match workspace {
                Some(w) => w,
                None => std::env::current_dir()?,
            };
            let result = run_remote_agent(RunAgentOptions {
                store,
                host: target_host,
                agent: agent_kind,
                agent_args,
                workspace_root,
                allow_outside,
                codex_mode: parsed_codex_mode,
                codex_binary_path: None,
                keepalive_interval_ms: 20_000,
                tty: if no_tty { Some(false) } else { None },
                cols: None,
                rows: None,
                attach_terminal: true,
                on_stdout: None,
                on_audit: None,
                timeout_ms: 15_000,
            })
            .await?;
            if let Some(code) = result.exit_code {
                if code != 0 {
                    std::process::exit(code);
                }
            }
        }
        Commands::Hook { kind, path } => match kind.as_str() {
            "agy-session-start" => {
                let p = path.ok_or_else(|| anyhow::anyhow!("missing session-start payload path"))?;
                run_agy_session_start_hook(&p)?;
            }
            "agy-pre-tool-guard" => {
                run_agy_pre_tool_guard_hook()?;
            }
            other => bail!("unknown internal hook \"{other}\""),
        },
        Commands::Reset {
            yes,
            local,
            keep_id,
        } => {
            if !yes {
                if !io::stdin().is_terminal() {
                    eprintln!("Refusing to reset without confirmation in non-interactive mode. Pass `--yes` to proceed.");
                    std::process::exit(1);
                }
                print!(
                    "This will leave all meshes, unpair all hosts, stop any local rax host daemon, and delete local state in {}{}. Continue? [y/N] ",
                    store.paths.home.display(),
                    if keep_id { " (keeping device identity)" } else { "" }
                );
                io::stdout().flush()?;
                let mut line = String::new();
                io::stdin().read_line(&mut line)?;
                let norm = line.trim().to_lowercase();
                if norm != "y" && norm != "yes" {
                    println!("Reset cancelled.");
                    return Ok(());
                }
            }
            let res = reset_all_local_state(&store, local, keep_id, true, 3_000).await?;
            println!("Reset complete ({}):", store.paths.home.display());
            println!("  Meshes left       : {}", res.meshes_left.len());
            println!("  Hosts unpaired    : {}", res.hosts_unpaired.len());
            println!(
                "  Local daemon stop : {}",
                res.daemon_stopped_pid
                    .map(|p| format!("terminated PID {p}"))
                    .unwrap_or_else(|| "none".to_string())
            );
            println!(
                "  Files removed     : {}",
                if res.removed_files.is_empty() {
                    "none".to_string()
                } else {
                    res.removed_files.join(", ")
                }
            );
            println!(
                "  Device identity   : {}",
                if res.identity_kept {
                    "kept (--keep-id)"
                } else {
                    "cleared"
                }
            );
        }
    }

    Ok(())
}
