use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use agent_net_core::{
    Config, Endpoint, EndpointStats, Incoming, PUBLIC_KEY_LEN, PathAddress, Priority, StreamEvent,
};
use anyhow::{Result, bail};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::config::ca::select_certificate_for_host;
use crate::config::store::{LoadedIdentity, RaxStore, device_id_from_public_key, encode_b64url, now_unix_ms};
use crate::protocol::framing::{FrameDecoder, encode_frame};
use crate::protocol::messages::{
    ControlMessage, HandshakePayload, RAX_PROTOCOL_PROLOGUE, RAX_PROTOCOL_VERSION, UdpCandidate,
    encode_handshake_payload,
};
use crate::relay::client::RelayClient;
use crate::transport::crypto::RaxCrypto;

pub const RAX_MAX_PACKET_SIZE: usize = 1200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeerPath {
    Udp(SocketAddr),
    Link { id: u32, cost: u8 },
}

impl PathAddress for PeerPath {
    fn same_host(&self, other: &Self) -> bool {
        match (self, other) {
            (PeerPath::Udp(a), PeerPath::Udp(b)) => a.ip() == b.ip(),
            (PeerPath::Link { id: a, .. }, PeerPath::Link { id: b, .. }) => a == b,
            _ => false,
        }
    }

    fn cost(&self) -> u8 {
        match self {
            PeerPath::Udp(_) => 0,
            PeerPath::Link { cost, .. } => *cost,
        }
    }

    fn write_identity(&self, out: &mut Vec<u8>) {
        match self {
            PeerPath::Udp(addr) => {
                match addr.ip() {
                    IpAddr::V4(ip) => out.extend_from_slice(&ip.octets()),
                    IpAddr::V6(ip) => out.extend_from_slice(&ip.octets()),
                }
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            PeerPath::Link { id, .. } => {
                out.extend_from_slice(b"link:");
                out.extend_from_slice(&id.to_be_bytes());
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    Direct,
    Relay,
    Unknown,
}

impl TransportKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            TransportKind::Direct => "direct",
            TransportKind::Relay => "relay",
            TransportKind::Unknown => "unknown",
        }
    }
}

#[derive(Clone)]
pub struct VirtualLink {
    pub id: u32,
    pub cost: u8,
    in_tx: mpsc::UnboundedSender<(PeerPath, Vec<u8>)>,
    cmd_tx: mpsc::UnboundedSender<EndpointCmd>,
}

impl VirtualLink {
    pub fn path(&self) -> PeerPath {
        PeerPath::Link {
            id: self.id,
            cost: self.cost,
        }
    }

    pub fn deliver(&self, datagram: Vec<u8>) {
        let _ = self.in_tx.send((self.path(), datagram));
    }

    pub fn close(&self) {
        let _ = self.cmd_tx.send(EndpointCmd::DropLink { id: self.id });
    }
}

pub struct RaxRecvStream {
    pub stream_id: u32,
    pub rx: mpsc::UnboundedReceiver<Vec<u8>>,
}

#[derive(Clone)]
pub struct RaxSendStream {
    conn_id: u32,
    pub stream_id: u32,
    cmd_tx: mpsc::UnboundedSender<EndpointCmd>,
}

impl RaxSendStream {
    pub fn write(&self, data: Vec<u8>) {
        let _ = self.cmd_tx.send(EndpointCmd::SendStream {
            conn_id: self.conn_id,
            stream_id: self.stream_id,
            data,
        });
    }

    pub fn finish(&self) {
        let _ = self.cmd_tx.send(EndpointCmd::FinishStream {
            conn_id: self.conn_id,
            stream_id: self.stream_id,
        });
    }
}

pub struct IncomingConn {
    pub handle: RaxConnHandle,
    pub ctrl_rx: mpsc::UnboundedReceiver<ControlMessage>,
    pub streams_rx: mpsc::UnboundedReceiver<RaxRecvStream>,
}

#[derive(Clone)]
pub struct RaxConnHandle {
    pub conn_id: u32,
    pub remote_public_key: [u8; PUBLIC_KEY_LEN],
    pub remote_public_key_b64: String,
    pub remote_device_id: String,
    cmd_tx: mpsc::UnboundedSender<EndpointCmd>,
}

impl RaxConnHandle {
    pub fn send_control(&self, msg: &ControlMessage) -> Result<()> {
        let frame = encode_frame(msg)?;
        self.cmd_tx
            .send(EndpointCmd::SendDefault {
                conn_id: self.conn_id,
                data: frame,
            })
            .map_err(|_| anyhow::anyhow!("endpoint closed"))
    }

    pub async fn open_stream(&self, priority: Priority) -> Result<RaxSendStream> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(EndpointCmd::OpenStream {
                conn_id: self.conn_id,
                priority,
                reply: reply_tx,
            })
            .map_err(|_| anyhow::anyhow!("endpoint closed"))?;
        let stream_id = reply_rx.await.map_err(|_| anyhow::anyhow!("endpoint closed"))??;
        Ok(RaxSendStream {
            conn_id: self.conn_id,
            stream_id,
            cmd_tx: self.cmd_tx.clone(),
        })
    }

    pub fn probe(&self, addr: SocketAddr) {
        let _ = self.cmd_tx.send(EndpointCmd::Probe {
            conn_id: self.conn_id,
            path: PeerPath::Udp(addr),
        });
    }

    pub async fn transport_kind(&self) -> TransportKind {
        let (reply_tx, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(EndpointCmd::GetTransportKind {
                conn_id: self.conn_id,
                reply: reply_tx,
            })
            .is_err()
        {
            return TransportKind::Unknown;
        }
        reply_rx.await.unwrap_or(TransportKind::Unknown)
    }

    pub async fn close_when_drained(&self, max_wait_ms: u64) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self.cmd_tx.send(EndpointCmd::CloseConnDrained {
            conn_id: self.conn_id,
            reply: reply_tx,
        });
        let _ = tokio::time::timeout(Duration::from_millis(max_wait_ms), reply_rx).await;
        self.close();
    }

    pub fn close(&self) {
        let _ = self.cmd_tx.send(EndpointCmd::CloseConn {
            conn_id: self.conn_id,
        });
    }
}

pub struct AdmitInfo {
    pub public_key: [u8; PUBLIC_KEY_LEN],
    pub payload: Vec<u8>,
    pub from: PeerPath,
}

enum EndpointCmd {
    Connect {
        remote_pk: [u8; PUBLIC_KEY_LEN],
        payload: Vec<u8>,
        peer: PeerPath,
        reply: oneshot::Sender<Result<IncomingConn>>,
    },
    SendDefault {
        conn_id: u32,
        data: Vec<u8>,
    },
    OpenStream {
        conn_id: u32,
        priority: Priority,
        reply: oneshot::Sender<Result<u32>>,
    },
    SendStream {
        conn_id: u32,
        stream_id: u32,
        data: Vec<u8>,
    },
    FinishStream {
        conn_id: u32,
        stream_id: u32,
    },
    Probe {
        conn_id: u32,
        path: PeerPath,
    },
    CloseConn {
        conn_id: u32,
    },
    CloseConnDrained {
        conn_id: u32,
        reply: oneshot::Sender<()>,
    },
    CreateLink {
        out_tx: mpsc::UnboundedSender<Vec<u8>>,
        reply: oneshot::Sender<u32>,
    },
    DropLink {
        id: u32,
    },
    GetStats {
        reply: oneshot::Sender<EndpointStats>,
    },
    GetTransportKind {
        conn_id: u32,
        reply: oneshot::Sender<TransportKind>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

struct PendingSend {
    data: Vec<u8>,
    offset: usize,
}

struct ConnSlotState {
    remote_pk: [u8; PUBLIC_KEY_LEN],
    ctrl_tx: mpsc::UnboundedSender<ControlMessage>,
    streams_tx: mpsc::UnboundedSender<RaxRecvStream>,
    recv_streams: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
    decoder: FrameDecoder,
    default_queue: VecDeque<PendingSend>,
    stream_queues: HashMap<u32, VecDeque<PendingSend>>,
    stream_finish: HashSet<u32>,
    connect_waiter: Option<(oneshot::Sender<Result<IncomingConn>>, IncomingConn)>,
    drain_waiters: Vec<oneshot::Sender<()>>,
}

#[derive(Clone)]
pub struct RaxEndpoint {
    local_addr: Option<SocketAddr>,
    cmd_tx: mpsc::UnboundedSender<EndpointCmd>,
    link_in_tx: mpsc::UnboundedSender<(PeerPath, Vec<u8>)>,
}

impl RaxEndpoint {
    pub async fn start_client(
        identity: &LoadedIdentity,
        enable_udp: bool,
    ) -> Result<Self> {
        let (ep, _accept_rx) = Self::start_internal(identity, None, enable_udp, None).await?;
        Ok(ep)
    }

    pub async fn start_server<F>(
        identity: &LoadedIdentity,
        bind_addr: Option<SocketAddr>,
        admit: F,
    ) -> Result<(Self, mpsc::UnboundedReceiver<IncomingConn>)>
    where
        F: Fn(AdmitInfo) -> bool + Send + Sync + 'static,
    {
        Self::start_internal(
            identity,
            bind_addr,
            bind_addr.is_some(),
            Some(Arc::new(admit)),
        )
        .await
    }

    async fn start_internal(
        identity: &LoadedIdentity,
        bind_addr: Option<SocketAddr>,
        enable_udp: bool,
        admit: Option<Arc<dyn Fn(AdmitInfo) -> bool + Send + Sync>>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<IncomingConn>)> {
        let std_socket = if enable_udp {
            let target = bind_addr.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
            let sock = std::net::UdpSocket::bind(target)?;
            sock.set_nonblocking(true)?;
            Some(sock)
        } else {
            None
        };
        let local_addr = std_socket.as_ref().and_then(|s| s.local_addr().ok());

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<EndpointCmd>();
        let (link_in_tx, mut link_in_rx) = mpsc::unbounded_channel::<(PeerPath, Vec<u8>)>();
        let (accept_tx, accept_rx) = mpsc::unbounded_channel::<IncomingConn>();

        let secret_bytes = identity.x25519_secret_bytes;
        let cmd_tx_for_driver = cmd_tx.clone();

        std::thread::Builder::new()
            .name("rax-agent-net".to_string())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("failed to build endpoint runtime");
                rt.block_on(async move {
                    let socket = std_socket.and_then(|s| UdpSocket::from_std(s).ok());
                    let epoch = Instant::now();
                    let now_us = || epoch.elapsed().as_micros() as u64;
                    let mut core: Endpoint<RaxCrypto, PeerPath> = Endpoint::new(|| OsRng.next_u32());
                    let base_config = Config {
                        max_packet_size: RAX_MAX_PACKET_SIZE,
                        send_packet_size: RAX_MAX_PACKET_SIZE,
                        ..Config::default()
                    };

                    if let Some(admit_fn) = admit {
                        core.listen(
                            RAX_PROTOCOL_PROLOGUE,
                            base_config.clone(),
                            &[],
                            move || RaxCrypto::from_secret_bytes(secret_bytes),
                            move |incoming: &Incoming<RaxCrypto>, from: PeerPath| {
                                admit_fn(AdmitInfo {
                                    public_key: *incoming.remote_static(),
                                    payload: incoming.payload().to_vec(),
                                    from,
                                })
                            },
                        );
                    }

                    let mut conns: HashMap<u32, ConnSlotState> = HashMap::new();
                    let mut links: HashMap<u32, mpsc::UnboundedSender<Vec<u8>>> = HashMap::new();
                    let mut next_link_id: u32 = 1;
                    let mut udp_buf = vec![0u8; 65_536];
                    let mut tx_buf = vec![0u8; RAX_MAX_PACKET_SIZE.max(2048)];
                    let mut io_buf = vec![0u8; 65_536];

                    loop {
                        // Step 1: Process pending queues, reads, events, accepts, and transmits
                        let t_now = now_us();

                        // Accept newly admitted incoming connections
                        while let Some(conn_id) = core.accept() {
                            if let Some(sc) = core.connection(conn_id) {
                                let remote_pk = *sc.remote_static();
                                let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
                                let (streams_tx, streams_rx) = mpsc::unbounded_channel();
                                let handle = RaxConnHandle {
                                    conn_id,
                                    remote_public_key: remote_pk,
                                    remote_public_key_b64: encode_b64url(&remote_pk),
                                    remote_device_id: device_id_from_public_key(&remote_pk),
                                    cmd_tx: cmd_tx_for_driver.clone(),
                                };
                                conns.insert(
                                    conn_id,
                                    ConnSlotState {
                                        remote_pk,
                                        ctrl_tx,
                                        streams_tx,
                                        recv_streams: HashMap::new(),
                                        decoder: FrameDecoder::new(),
                                        default_queue: VecDeque::new(),
                                        stream_queues: HashMap::new(),
                                        stream_finish: HashSet::new(),
                                        connect_waiter: None,
                                        drain_waiters: Vec::new(),
                                    },
                                );
                                let _ = accept_tx.send(IncomingConn {
                                    handle,
                                    ctrl_rx,
                                    streams_rx,
                                });
                            }
                        }

                        // Poll each active connection
                        let active_ids: Vec<u32> = conns.keys().copied().collect();
                        let mut dead_ids = Vec::new();
                        for conn_id in active_ids {
                            let Some(sc) = core.connection_mut(conn_id) else {
                                dead_ids.push(conn_id);
                                continue;
                            };
                            let Some(slot) = conns.get_mut(&conn_id) else {
                                continue;
                            };

                            if sc.is_dead() {
                                dead_ids.push(conn_id);
                                continue;
                            }

                            if sc.is_established() {
                                if let Some((waiter, incoming)) = slot.connect_waiter.take() {
                                    let _ = waiter.send(Ok(incoming));
                                }
                            }

                            // Flush queued default-stream writes
                            while let Some(front) = slot.default_queue.front_mut() {
                                let written = sc.send(t_now, &front.data[front.offset..]);
                                if written == 0 {
                                    break;
                                }
                                front.offset += written;
                                if front.offset >= front.data.len() {
                                    slot.default_queue.pop_front();
                                }
                            }

                            // Flush queued unidirectional stream writes
                            let sids: Vec<u32> = slot.stream_queues.keys().copied().collect();
                            for sid in sids {
                                if let Some(q) = slot.stream_queues.get_mut(&sid) {
                                    while let Some(front) = q.front_mut() {
                                        let written = sc.send_stream(t_now, sid, &front.data[front.offset..]);
                                        if written == 0 {
                                            break;
                                        }
                                        front.offset += written;
                                        if front.offset >= front.data.len() {
                                            q.pop_front();
                                        }
                                    }
                                    if q.is_empty() {
                                        slot.stream_queues.remove(&sid);
                                        if slot.stream_finish.remove(&sid) {
                                            sc.finish_stream(sid);
                                        }
                                    }
                                }
                            }

                            // Read default-stream JSON control frames
                            loop {
                                let n = sc.recv(t_now, &mut io_buf);
                                if n == 0 {
                                    break;
                                }
                                match slot.decoder.push::<ControlMessage>(&io_buf[..n]) {
                                    Ok(msgs) => {
                                        for m in msgs {
                                            let _ = slot.ctrl_tx.send(m);
                                        }
                                    }
                                    Err(_) => {
                                        sc.close();
                                        dead_ids.push(conn_id);
                                        break;
                                    }
                                }
                            }

                            // Drain unidirectional stream events
                            while let Some(ev) = sc.poll_event() {
                                match ev {
                                    StreamEvent::Opened(sid) => {
                                        slot.recv_streams.entry(sid).or_insert_with(|| {
                                            let (stx, srx) = mpsc::unbounded_channel();
                                            let _ = slot.streams_tx.send(RaxRecvStream {
                                                stream_id: sid,
                                                rx: srx,
                                            });
                                            stx
                                        });
                                    }
                                    StreamEvent::Finished(sid) => {
                                        if let Some(tx) = slot.recv_streams.remove(&sid) {
                                            loop {
                                                let n = sc.recv_stream(t_now, sid, &mut io_buf);
                                                if n == 0 {
                                                    break;
                                                }
                                                let _ = tx.send(io_buf[..n].to_vec());
                                            }
                                            drop(tx);
                                        }
                                    }
                                }
                            }

                            // Drain available bytes on all open incoming streams
                            for (&sid, tx) in &slot.recv_streams {
                                loop {
                                    let n = sc.recv_stream(t_now, sid, &mut io_buf);
                                    if n == 0 {
                                        break;
                                    }
                                    let _ = tx.send(io_buf[..n].to_vec());
                                }
                            }

                            // Check drain waiters (after default_queue empty & no buffered bytes)
                            if !slot.drain_waiters.is_empty() && slot.default_queue.is_empty() {
                                let progress = sc.send_progress(t_now);
                                let queued_total: usize = progress.queued.iter().sum();
                                if queued_total == 0 {
                                    for w in slot.drain_waiters.drain(..) {
                                        let _ = w.send(());
                                    }
                                }
                            }

                            let _ = slot.remote_pk;
                        }

                        // Transmit all ready datagrams (including close packets!)
                        let t_tx = now_us();
                        while let Some((size, dest)) = core.poll_transmit(t_tx, &mut tx_buf) {
                            match dest {
                                PeerPath::Udp(addr) => {
                                    if let Some(sock) = &socket {
                                        let _ = sock.try_send_to(&tx_buf[..size], addr);
                                    }
                                }
                                PeerPath::Link { id, .. } => {
                                    if let Some(ltx) = links.get(&id) {
                                        let _ = ltx.send(tx_buf[..size].to_vec());
                                    }
                                }
                            }
                        }

                        for dead_id in dead_ids {
                            if let Some(mut slot) = conns.remove(&dead_id) {
                                if let Some((waiter, _)) = slot.connect_waiter.take() {
                                    let _ = waiter.send(Err(anyhow::anyhow!("connection closed during handshake")));
                                }
                                for w in slot.drain_waiters.drain(..) {
                                    let _ = w.send(());
                                }
                            }
                            core.close(dead_id);
                        }

                        // Compute next timer wake
                        let sleep_dur = match core.next_wake() {
                            Some(wake_us) => {
                                let cur = now_us();
                                if wake_us <= cur {
                                    Duration::from_micros(100)
                                } else {
                                    Duration::from_micros((wake_us - cur).min(200_000))
                                }
                            }
                            None => Duration::from_secs(60),
                        };

                        // Wait for next UDP datagram, Relay datagram, command, or timer tick
                        tokio::select! {
                            _ = tokio::time::sleep(sleep_dur) => {
                                core.tick(now_us());
                            }
                            udp_res = async {
                                match &socket {
                                    Some(sock) => sock.recv_from(&mut udp_buf).await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                if let Ok((n, from)) = udp_res {
                                    core.on_datagram(now_us(), PeerPath::Udp(from), &udp_buf[..n]);
                                }
                            }
                            Some((path, datagram)) = link_in_rx.recv() => {
                                core.on_datagram(now_us(), path, &datagram);
                            }
                            maybe_cmd = cmd_rx.recv() => {
                                let Some(cmd) = maybe_cmd else { break; };
                                let mut shutdown_reply = None;
                                handle_cmd(
                                    cmd,
                                    now_us(),
                                    &mut core,
                                    &base_config,
                                    secret_bytes,
                                    &cmd_tx_for_driver,
                                    &mut conns,
                                    &mut links,
                                    &mut next_link_id,
                                    &mut shutdown_reply,
                                );
                                if let Some(reply) = shutdown_reply {
                                    let t_end = now_us();
                                    while let Some((size, dest)) = core.poll_transmit(t_end, &mut tx_buf) {
                                        match dest {
                                            PeerPath::Udp(addr) => {
                                                if let Some(sock) = &socket {
                                                    let _ = sock.try_send_to(&tx_buf[..size], addr);
                                                }
                                            }
                                            PeerPath::Link { id, .. } => {
                                                if let Some(ltx) = links.get(&id) {
                                                    let _ = ltx.send(tx_buf[..size].to_vec());
                                                }
                                            }
                                        }
                                    }
                                    let _ = reply.send(());
                                    break;
                                }
                            }
                        }
                    }
                });
            })?;

        Ok((
            Self {
                local_addr,
                cmd_tx,
                link_in_tx,
            },
            accept_rx,
        ))
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    pub async fn create_link(
        &self,
        cost: u8,
        out_tx: mpsc::UnboundedSender<Vec<u8>>,
    ) -> VirtualLink {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self.cmd_tx.send(EndpointCmd::CreateLink {
            out_tx,
            reply: reply_tx,
        });
        let id = reply_rx.await.unwrap_or(0);
        VirtualLink {
            id,
            cost,
            in_tx: self.link_in_tx.clone(),
            cmd_tx: self.cmd_tx.clone(),
        }
    }

    pub async fn connect(
        &self,
        remote_pk: [u8; PUBLIC_KEY_LEN],
        payload: Vec<u8>,
        peer: PeerPath,
        timeout_ms: u64,
    ) -> Result<IncomingConn> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(EndpointCmd::Connect {
                remote_pk,
                payload,
                peer,
                reply: reply_tx,
            })
            .map_err(|_| anyhow::anyhow!("endpoint closed"))?;
        match tokio::time::timeout(Duration::from_millis(timeout_ms), reply_rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => bail!("endpoint closed during connect"),
            Err(_) => bail!("connection handshake timed out"),
        }
    }

    pub async fn stats(&self) -> Result<EndpointStats> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(EndpointCmd::GetStats { reply: reply_tx })
            .map_err(|_| anyhow::anyhow!("endpoint closed"))?;
        reply_rx.await.map_err(|_| anyhow::anyhow!("endpoint closed"))
    }

    pub async fn close(&self) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let _ = self.cmd_tx.send(EndpointCmd::Shutdown { reply: reply_tx });
        let _ = tokio::time::timeout(Duration::from_millis(300), reply_rx).await;
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_cmd(
    cmd: EndpointCmd,
    now_us: u64,
    core: &mut Endpoint<RaxCrypto, PeerPath>,
    base_config: &Config,
    secret_bytes: [u8; 32],
    cmd_tx: &mpsc::UnboundedSender<EndpointCmd>,
    conns: &mut HashMap<u32, ConnSlotState>,
    links: &mut HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>,
    next_link_id: &mut u32,
    shutdown_reply: &mut Option<oneshot::Sender<()>>,
) {
    match cmd {
        EndpointCmd::Connect {
            remote_pk,
            payload,
            peer,
            reply,
        } => {
            let crypto = RaxCrypto::from_secret_bytes(secret_bytes);
            match core.connect(
                now_us,
                crypto,
                base_config.clone(),
                RAX_PROTOCOL_PROLOGUE,
                &remote_pk,
                &payload,
                peer,
            ) {
                Ok(conn_id) => {
                    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
                    let (streams_tx, streams_rx) = mpsc::unbounded_channel();
                    let handle = RaxConnHandle {
                        conn_id,
                        remote_public_key: remote_pk,
                        remote_public_key_b64: encode_b64url(&remote_pk),
                        remote_device_id: device_id_from_public_key(&remote_pk),
                        cmd_tx: cmd_tx.clone(),
                    };
                    let incoming = IncomingConn {
                        handle,
                        ctrl_rx,
                        streams_rx,
                    };
                    conns.insert(
                        conn_id,
                        ConnSlotState {
                            remote_pk,
                            ctrl_tx,
                            streams_tx,
                            recv_streams: HashMap::new(),
                            decoder: FrameDecoder::new(),
                            default_queue: VecDeque::new(),
                            stream_queues: HashMap::new(),
                            stream_finish: HashSet::new(),
                            connect_waiter: Some((reply, incoming)),
                            drain_waiters: Vec::new(),
                        },
                    );
                }
                Err(e) => {
                    let _ = reply.send(Err(anyhow::anyhow!("handshake init error: {e:?}")));
                }
            }
        }
        EndpointCmd::SendDefault { conn_id, data } => {
            if let Some(slot) = conns.get_mut(&conn_id) {
                slot.default_queue.push_back(PendingSend { data, offset: 0 });
            }
        }
        EndpointCmd::OpenStream {
            conn_id,
            priority,
            reply,
        } => {
            let res = core
                .connection_mut(conn_id)
                .and_then(|sc| sc.open_stream(priority))
                .ok_or_else(|| anyhow::anyhow!("failed to open stream on connection {conn_id}"));
            let _ = reply.send(res);
        }
        EndpointCmd::SendStream {
            conn_id,
            stream_id,
            data,
        } => {
            if let Some(slot) = conns.get_mut(&conn_id) {
                slot.stream_queues
                    .entry(stream_id)
                    .or_default()
                    .push_back(PendingSend { data, offset: 0 });
            }
        }
        EndpointCmd::FinishStream { conn_id, stream_id } => {
            if let Some(slot) = conns.get_mut(&conn_id) {
                let empty = slot
                    .stream_queues
                    .get(&stream_id)
                    .map_or(true, |q| q.is_empty());
                if empty {
                    if let Some(sc) = core.connection_mut(conn_id) {
                        sc.finish_stream(stream_id);
                    }
                } else {
                    slot.stream_finish.insert(stream_id);
                }
            }
        }
        EndpointCmd::Probe { conn_id, path } => {
            core.probe(now_us, conn_id, path);
        }
        EndpointCmd::CloseConn { conn_id } => {
            if let Some(sc) = core.connection_mut(conn_id) {
                sc.close();
            }
            conns.remove(&conn_id);
        }
        EndpointCmd::CloseConnDrained { conn_id, reply } => {
            if let Some(slot) = conns.get_mut(&conn_id) {
                slot.drain_waiters.push(reply);
            } else {
                let _ = reply.send(());
            }
        }
        EndpointCmd::CreateLink { out_tx, reply } => {
            let id = *next_link_id;
            *next_link_id += 1;
            links.insert(id, out_tx);
            let _ = reply.send(id);
        }
        EndpointCmd::DropLink { id } => {
            links.remove(&id);
        }
        EndpointCmd::GetStats { reply } => {
            let _ = reply.send(core.stats());
        }
        EndpointCmd::GetTransportKind { conn_id, reply } => {
            let kind = match core.peer_addr(conn_id) {
                Some(PeerPath::Udp(_)) => TransportKind::Direct,
                Some(PeerPath::Link { .. }) => TransportKind::Relay,
                None => TransportKind::Unknown,
            };
            let _ = reply.send(kind);
        }
        EndpointCmd::Shutdown { reply } => {
            let ids: Vec<u32> = core.ids().collect();
            for id in ids {
                if let Some(sc) = core.connection_mut(id) {
                    sc.close();
                }
            }
            conns.clear();
            *shutdown_reply = Some(reply);
        }
    }
}

pub fn collect_local_udp_candidates(local_addr: Option<SocketAddr>, observed_ip: Option<&str>) -> Vec<UdpCandidate> {
    let Some(bound) = local_addr else {
        return Vec::new();
    };
    let port = bound.port();
    if port == 0 {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    fn push_v4(seen: &mut HashSet<String>, out: &mut Vec<UdpCandidate>, port: u16, addr_str: &str) {
        let clean = addr_str.strip_prefix("::ffff:").unwrap_or(addr_str);
        if clean.parse::<std::net::Ipv4Addr>().is_ok() && seen.insert(clean.to_string()) {
            out.push(UdpCandidate {
                address: clean.to_string(),
                port,
            });
        }
    }

    match bound.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => push_v4(&mut seen, &mut out, port, "127.0.0.1"),
        IpAddr::V4(v4) if !v4.is_unspecified() => push_v4(&mut seen, &mut out, port, &v4.to_string()),
        _ => {
            if let Ok(ifaces) = if_addrs::get_if_addrs() {
                for iface in ifaces {
                    if !iface.is_loopback() {
                        if let IpAddr::V4(v4) = iface.ip() {
                            push_v4(&mut seen, &mut out, port, &v4.to_string());
                        }
                    }
                }
            }
            if out.is_empty() {
                push_v4(&mut seen, &mut out, port, "127.0.0.1");
            }
        }
    }

    if let Some(obs) = observed_ip {
        push_v4(&mut seen, &mut out, port, obs);
    }
    out.truncate(6);
    out
}

pub fn default_auth_handshake_payload(
    store: Option<&RaxStore>,
    identity: &LoadedIdentity,
    target_mesh_id: Option<Option<&str>>,
) -> HandshakePayload {
    if let Some(st) = store {
        if let Ok(Some(cert)) = select_certificate_for_host(st, identity, target_mesh_id) {
            return HandshakePayload::Cert { c: cert };
        }
    }
    HandshakePayload::Auth {
        n: identity.name.clone(),
    }
}

pub async fn resolve_udp_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs = tokio::net::lookup_host((host, port)).await?;
    for a in addrs {
        if a.is_ipv4() {
            return Ok(a);
        }
    }
    bail!("could not resolve IPv4 address for {host}:{port}")
}

pub struct ClientSession {
    pub endpoint: RaxEndpoint,
    pub conn: RaxConnHandle,
    pub ctrl_rx: mpsc::UnboundedReceiver<ControlMessage>,
    pub streams_rx: mpsc::UnboundedReceiver<RaxRecvStream>,
    pub hello_ack: HelloAckInfo,
    relay_client: Option<RelayClient>,
}

#[derive(Clone, Debug)]
pub struct HelloAckInfo {
    pub version: u32,
    pub device_id: String,
    pub name: String,
    pub platform: String,
    pub arch: String,
    pub paired: Option<bool>,
    pub available_agents: Vec<String>,
    pub candidates: Vec<UdpCandidate>,
}

impl ClientSession {
    pub async fn ping(&mut self, seq: u32, timeout_ms: u64) -> Result<f64> {
        let t0 = Instant::now();
        let sent_at = now_unix_ms();
        self.conn.send_control(&ControlMessage::Ping { seq, sent_at })?;
        let deadline = Duration::from_millis(timeout_ms);
        let msg = tokio::time::timeout(deadline, async {
            while let Some(m) = self.ctrl_rx.recv().await {
                match m {
                    ControlMessage::Pong { seq: s, .. } if s == seq => return Ok(()),
                    ControlMessage::Kicked { reason } => bail!("kicked by host: {reason}"),
                    ControlMessage::Error { code, message, .. } => bail!("{code}: {message}"),
                    _ => {}
                }
            }
            bail!("connection closed while waiting for pong")
        })
        .await
        .map_err(|_| anyhow::anyhow!("ping timed out"))??;
        let _ = msg;
        Ok(t0.elapsed().as_secs_f64() * 1000.0)
    }

    pub async fn wait_for_control<T>(
        &mut self,
        timeout_ms: u64,
        mut matcher: impl FnMut(ControlMessage) -> Option<Result<T>>,
    ) -> Result<T> {
        tokio::time::timeout(Duration::from_millis(timeout_ms), async {
            while let Some(m) = self.ctrl_rx.recv().await {
                if let Some(res) = matcher(m) {
                    return res;
                }
            }
            bail!("connection closed before expected control message")
        })
        .await
        .map_err(|_| anyhow::anyhow!("timed out waiting for control response"))?
    }

    pub async fn close(mut self) {
        self.conn.close_when_drained(200).await;
        if let Some(mut rc) = self.relay_client.take() {
            rc.close().await;
        }
        self.endpoint.close().await;
    }

    pub fn into_parts(
        self,
    ) -> (
        RaxConnHandle,
        mpsc::UnboundedReceiver<ControlMessage>,
        mpsc::UnboundedReceiver<RaxRecvStream>,
        HelloAckInfo,
        ClientTransportCloser,
    ) {
        let closer = ClientTransportCloser {
            conn: self.conn.clone(),
            relay_client: self.relay_client,
            endpoint: self.endpoint,
        };
        (
            self.conn,
            self.ctrl_rx,
            self.streams_rx,
            self.hello_ack,
            closer,
        )
    }
}

pub struct ClientTransportCloser {
    conn: RaxConnHandle,
    relay_client: Option<RelayClient>,
    endpoint: RaxEndpoint,
}

impl ClientTransportCloser {
    pub async fn close(mut self, drain_ms: u64) {
        self.conn.close_when_drained(drain_ms).await;
        if let Some(mut rc) = self.relay_client.take() {
            rc.close().await;
        }
        self.endpoint.close().await;
    }
}

pub struct ConnectToHostOptions {
    pub identity: LoadedIdentity,
    pub host_public_key: [u8; PUBLIC_KEY_LEN],
    pub host_address: Option<String>,
    pub host_port: Option<u16>,
    pub relay_url: Option<String>,
    pub handshake_payload: HandshakePayload,
    pub udp: bool,
    pub timeout_ms: u64,
}

pub async fn connect_to_host(opts: ConnectToHostOptions) -> Result<ClientSession> {
    let has_direct = opts.udp && opts.host_address.is_some() && opts.host_port.is_some();
    let has_relay = opts.relay_url.is_some();
    if !has_direct && !has_relay {
        bail!("host has neither direct UDP address nor relayUrl");
    }

    let endpoint = RaxEndpoint::start_client(&opts.identity, opts.udp).await?;
    let payload_bytes = encode_handshake_payload(&opts.handshake_payload);

    let mut relay_client: Option<RelayClient> = None;
    let incoming = if has_direct {
        let addr = resolve_udp_addr(opts.host_address.as_deref().unwrap(), opts.host_port.unwrap()).await?;
        let direct_timeout = if has_relay {
            opts.timeout_ms.min(3_500)
        } else {
            opts.timeout_ms
        };
        match endpoint
            .connect(
                opts.host_public_key,
                payload_bytes.clone(),
                PeerPath::Udp(addr),
                direct_timeout,
            )
            .await
        {
            Ok(conn) => conn,
            Err(direct_err) => {
                if let Some(relay_url) = opts.relay_url.clone() {
                    let rc = RelayClient::connect(
                        relay_url,
                        opts.identity.clone(),
                        endpoint.clone(),
                        1,
                        false,
                        opts.timeout_ms,
                    )
                    .await?;
                    let link = rc.get_or_create_link(opts.host_public_key).await;
                    let conn = endpoint
                        .connect(opts.host_public_key, payload_bytes, link.path(), opts.timeout_ms)
                        .await?;
                    relay_client = Some(rc);
                    conn
                } else {
                    endpoint.close().await;
                    return Err(direct_err);
                }
            }
        }
    } else {
        let relay_url = opts.relay_url.clone().unwrap();
        let rc = RelayClient::connect(
            relay_url,
            opts.identity.clone(),
            endpoint.clone(),
            1,
            false,
            opts.timeout_ms,
        )
        .await?;
        let link = rc.get_or_create_link(opts.host_public_key).await;
        let conn = match endpoint
            .connect(opts.host_public_key, payload_bytes, link.path(), opts.timeout_ms)
            .await
        {
            Ok(c) => c,
            Err(e) => {
                let mut rc = rc;
                rc.close().await;
                endpoint.close().await;
                return Err(e);
            }
        };
        relay_client = Some(rc);
        conn
    };

    let IncomingConn {
        handle: conn,
        mut ctrl_rx,
        streams_rx,
    } = incoming;

    let observed_ip = match &relay_client {
        Some(rc) => {
            let ip = rc.observed_ip().await;
            if ip.is_empty() { None } else { Some(ip) }
        }
        None => None,
    };
    let candidates = if opts.udp {
        collect_local_udp_candidates(endpoint.local_addr(), observed_ip.as_deref())
    } else {
        Vec::new()
    };

    conn.send_control(&ControlMessage::Hello {
        version: RAX_PROTOCOL_VERSION,
        device_id: opts.identity.device_id.clone(),
        name: opts.identity.name.clone(),
        platform: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        candidates: if candidates.is_empty() {
            None
        } else {
            Some(candidates)
        },
    })?;

    let hello_ack = match tokio::time::timeout(Duration::from_millis(opts.timeout_ms), async {
        while let Some(m) = ctrl_rx.recv().await {
            match m {
                ControlMessage::HelloAck {
                    version,
                    device_id,
                    name,
                    platform,
                    arch,
                    paired,
                    available_agents,
                    candidates,
                } => {
                    return Ok(HelloAckInfo {
                        version,
                        device_id,
                        name,
                        platform,
                        arch,
                        paired,
                        available_agents: available_agents.unwrap_or_default(),
                        candidates: candidates.unwrap_or_default(),
                    });
                }
                ControlMessage::Kicked { reason } => bail!("kicked by host: {reason}"),
                ControlMessage::Error { code, message, .. } => bail!("{code}: {message}"),
                _ => {}
            }
        }
        bail!("connection closed before hello_ack")
    })
    .await
    {
        Ok(Ok(ack)) => ack,
        Ok(Err(e)) => {
            conn.close();
            if let Some(mut rc) = relay_client {
                rc.close().await;
            }
            endpoint.close().await;
            return Err(e);
        }
        Err(_) => {
            conn.close();
            if let Some(mut rc) = relay_client {
                rc.close().await;
            }
            endpoint.close().await;
            bail!("timed out waiting for hello_ack")
        }
    };

    // If connected over relay and UDP is enabled, probe host's UDP candidates for P2P upgrade
    if opts.udp && conn.transport_kind().await == TransportKind::Relay {
        for cand in &hello_ack.candidates {
            if let Ok(ip) = cand.address.parse::<IpAddr>() {
                conn.probe(SocketAddr::new(ip, cand.port));
            }
        }
        if let (Some(addr), Some(port)) = (&opts.host_address, opts.host_port) {
            if let Ok(sa) = resolve_udp_addr(addr, port).await {
                conn.probe(sa);
            }
        }
    }

    Ok(ClientSession {
        endpoint,
        conn,
        ctrl_rx,
        streams_rx,
        hello_ack,
        relay_client,
    })
}
