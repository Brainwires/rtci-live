//! Shared server configuration, state, and background drivers.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rtci_live_chat::{ChatEngine, ClientMsg, Role, ServerEvent};
use rtci_sfu::driver::SfuDriver;
use rtci_sfu::sfu::{Sfu, SfuConfig};
use rtci_stream_driver::runtime::{AsyncUdpSocket, Runtime, TokioRuntime};
use rtci_swarm::{MediaKind, OriginSigner, StreamId, SwarmTracker, TrackerConfig};
use rtci_whip::Protocol;
use rtci_whip::link::IceServer;
use rtci_whip::server::Endpoint;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::broadcast;

use crate::dc_hub::DataChannelHub;
use crate::dvr::{DvrConfig, DvrEngine};
use crate::ingest::{IngestProtocol, IngestTracker, run_rtmp_listener, run_srt_listener};
use crate::swarm_hub::{SwarmHub, hex_encode};

/// Runtime configuration for `rtci-live-server`.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// HTTP/WebSocket listen address.
    pub http_addr: SocketAddr,
    /// Shared UDP media port for WHIP/WHEP (`rtci-sfu`).
    pub udp_addr: SocketAddr,
    /// Shared UDP port for WebRTC `chat`/`mod` DataChannels (`rtci`).
    pub dc_udp_addr: SocketAddr,
    /// Optional RTMP 1.0 TCP ingest listen address (e.g. `127.0.0.1:1935` or `127.0.0.1:0`).
    pub rtmp_addr: Option<SocketAddr>,
    /// Optional SRT UDP ingest listen address (e.g. `127.0.0.1:9000` or `127.0.0.1:0`).
    pub srt_addr: Option<SocketAddr>,
    /// Public channel slug (e.g. `"live"`).
    pub channel: String,
    /// Streamer WHIP stream key & bearer token.
    pub stream_key: String,
    /// Streamer/Owner admin bearer token for `/api/mod/*` and Owner chat role.
    pub admin_token: String,
    /// Initial broadcast title.
    pub title: String,
    /// Initial broadcast category.
    pub category: String,
    /// STUN/TURN URLs advertised in WHIP/WHEP `Link` headers.
    pub ice_servers: Vec<String>,
    /// Maximum Tier-0 origin seed peers before steering viewers to P2P swarm.
    pub max_seed_peers: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            http_addr: "127.0.0.1:8080".parse().expect("valid addr"),
            udp_addr: "127.0.0.1:5000".parse().expect("valid addr"),
            dc_udp_addr: "127.0.0.1:0".parse().expect("valid addr"),
            rtmp_addr: None,
            srt_addr: None,
            channel: "live".to_owned(),
            stream_key: "dev-stream-key".to_owned(),
            admin_token: "dev-admin-token".to_owned(),
            title: "rtci-live Broadcast".to_owned(),
            category: "Technology".to_owned(),
            ice_servers: Vec::new(),
            max_seed_peers: 4,
        }
    }
}

/// Shared application state cloned into Axum handlers and background tasks.
#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub sfu: Arc<Mutex<Sfu>>,
    pub runtime: Arc<dyn Runtime>,
    pub whip_endpoint: Arc<Endpoint>,
    pub whep_endpoint: Arc<Endpoint>,
    pub chat: Arc<Mutex<ChatEngine>>,
    pub chat_tx: broadcast::Sender<String>,
    pub swarm: Arc<Mutex<SwarmTracker>>,
    pub swarm_hub: Arc<Mutex<SwarmHub>>,
    pub origin_signer: Arc<OriginSigner>,
    pub dc_hub: Arc<Mutex<DataChannelHub>>,
    pub dvr: Arc<Mutex<DvrEngine>>,
    pub ingest: Arc<Mutex<IngestTracker>>,
    pub active_ws_viewers: Arc<AtomicU64>,
    pub stream_id: StreamId,
    pub media_udp_addr: SocketAddr,
    pub dc_udp_addr: SocketAddr,
    pub rtmp_addr: Option<SocketAddr>,
    pub srt_addr: Option<SocketAddr>,
    rtmp_listener: Arc<Mutex<Option<TcpListener>>>,
    srt_socket: Arc<Mutex<Option<UdpSocket>>>,
}

/// Helper to lock a mutex recovering gracefully on poison.
pub fn lock_unpoison<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// Current wall-clock timestamp in milliseconds since UNIX epoch.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl AppState {
    /// Initializes SFU, UDP sockets, DataChannel hub, chat engine, and swarm tracker.
    pub async fn initialize(
        config: ServerConfig,
    ) -> Result<(Self, SfuDriver, UdpSocket), Box<dyn std::error::Error>> {
        let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime::new());
        let media_socket: Arc<dyn AsyncUdpSocket> = runtime.bind_udp(config.udp_addr)?;
        let media_udp_addr = media_socket.local_addr()?;

        let dc_socket = UdpSocket::bind(config.dc_udp_addr).await?;
        let dc_udp_addr = dc_socket.local_addr()?;

        let (rtmp_listener, rtmp_addr) = if let Some(addr) = config.rtmp_addr {
            let listener = TcpListener::bind(addr).await?;
            let bound = listener.local_addr()?;
            (Some(listener), Some(bound))
        } else {
            (None, None)
        };

        let (srt_socket, srt_addr) = if let Some(addr) = config.srt_addr {
            let socket = UdpSocket::bind(addr).await?;
            let bound = socket.local_addr()?;
            (Some(socket), Some(bound))
        } else {
            (None, None)
        };

        let sfu = Arc::new(Mutex::new(Sfu::new(SfuConfig::new(media_udp_addr))));
        let driver = SfuDriver::new(runtime.clone(), media_socket, sfu.clone());

        let ice_servers: Vec<IceServer> = config
            .ice_servers
            .iter()
            .cloned()
            .map(IceServer::new)
            .collect();

        let whip_key = config.stream_key.clone();
        let whip_endpoint = Endpoint::new(
            Protocol::Whip,
            format!("/whip/{}", config.stream_key),
            "/whip/",
        )
        .with_ice_servers(ice_servers.clone())
        .with_bearer_auth(move |given| given == whip_key);

        let whep_endpoint = Endpoint::new(
            Protocol::Whep,
            format!("/whep/{}", config.channel),
            "/whep/",
        )
        .with_ice_servers(ice_servers);

        let chat = ChatEngine::new(
            config.channel.clone(),
            config.title.clone(),
            config.category.clone(),
            "owner",
            "Streamer",
        );

        let (chat_tx, _) = broadcast::channel(512);
        let stream_id = StreamId::from_name(&config.channel);

        let swarm = SwarmTracker::new(TrackerConfig {
            max_seed_peers: config.max_seed_peers,
            ..TrackerConfig::default()
        });

        let state = Self {
            config: Arc::new(config),
            sfu,
            runtime,
            whip_endpoint: Arc::new(whip_endpoint),
            whep_endpoint: Arc::new(whep_endpoint),
            chat: Arc::new(Mutex::new(chat)),
            chat_tx,
            swarm: Arc::new(Mutex::new(swarm)),
            swarm_hub: Arc::new(Mutex::new(SwarmHub::new())),
            origin_signer: Arc::new(OriginSigner::generate()),
            dc_hub: Arc::new(Mutex::new(DataChannelHub::new(dc_udp_addr))),
            dvr: Arc::new(Mutex::new(DvrEngine::new(DvrConfig::default()))),
            ingest: Arc::new(Mutex::new(IngestTracker::new())),
            active_ws_viewers: Arc::new(AtomicU64::new(0)),
            stream_id,
            media_udp_addr,
            dc_udp_addr,
            rtmp_addr,
            srt_addr,
            rtmp_listener: Arc::new(Mutex::new(rtmp_listener)),
            srt_socket: Arc::new(Mutex::new(srt_socket)),
        };

        Ok((state, driver, dc_socket))
    }

    /// Returns the hex-encoded 32-byte Ed25519 origin public key.
    pub fn origin_public_key_hex(&self) -> String {
        hex_encode(&self.origin_signer.public_key_bytes())
    }

    /// Broadcasts fresh [`rtci_swarm::SwarmAssignment`] snapshots to all connected `/ws/swarm` peers.
    pub fn broadcast_swarm_assignments(&self) {
        let pk_hex = self.origin_public_key_hex();
        let swarm = lock_unpoison(&self.swarm);
        let hub = lock_unpoison(&self.swarm_hub);
        hub.broadcast_assignments(&swarm, self.stream_id, &pk_hex);
    }

    /// Produces a signed origin chunk, stores it in the origin fallback ring buffer, and pushes
    /// the encoded `SwarmControl::Chunk` binary frame exclusively to Tier-0 `Seed` peers.
    pub fn emit_and_seed_origin_chunk(
        &self,
        payload: Vec<u8>,
        kind: MediaKind,
    ) -> Result<(rtci_swarm::Chunk, usize, Vec<String>), rtci_swarm::SwarmError> {
        let seed_peers = lock_unpoison(&self.swarm).seed_peer_ids(self.stream_id);
        let mut hub = lock_unpoison(&self.swarm_hub);
        let (chunk, wire) =
            hub.emit_origin_chunk(&self.origin_signer, self.stream_id, payload, kind)?;
        let delivered = hub.push_chunk_to_seeds(&seed_peers, &wire);
        let seed_names = seed_peers.into_iter().map(|p| p.0).collect();
        Ok((chunk, delivered, seed_names))
    }

    /// Returns the currently active ingest protocol (`WHIP`, `RTMP`, or `SRT`), if live.
    pub fn active_ingest_protocol(&self) -> Option<IngestProtocol> {
        if lock_unpoison(&self.sfu).publisher().is_some() {
            return Some(IngestProtocol::Whip);
        }
        lock_unpoison(&self.ingest).active_non_whip_protocol()
    }

    /// Broadcasts a [`ServerEvent`] to all WebSocket and WebRTC DataChannel clients.
    ///
    /// When `event` is [`ServerEvent::ClipCreated`], the live DVR ring exports the real
    /// WebM and fMP4 clip files before broadcasting so download URLs are immediately ready.
    pub fn broadcast_event(&self, event: &ServerEvent) {
        if let ServerEvent::ClipCreated(marker) = event
            && let Err(e) = lock_unpoison(&self.dvr).capture_clip(marker)
        {
            log::warn!("failed to capture DVR clip {}: {e}", marker.id);
        }
        if let Ok(json) = serde_json::to_string(event) {
            let _ = self.chat_tx.send(json.clone());
            let now = self.runtime.now();
            lock_unpoison(&self.dc_hub).broadcast_text(now, &json);
        }
    }

    /// Recomputes live publisher and viewer counts and broadcasts metadata updates if changed.
    pub fn sync_stream_metadata(&self) {
        let (whip_live, whep_viewers) = {
            let sfu = lock_unpoison(&self.sfu);
            (
                sfu.publisher().is_some(),
                sfu.subscriber_list().len() as u64,
            )
        };
        let ingest_live = lock_unpoison(&self.ingest).is_ingest_live();
        let is_live = whip_live || ingest_live;
        let ws_viewers = self.active_ws_viewers.load(Ordering::Relaxed);
        let dc_viewers = lock_unpoison(&self.dc_hub).peer_count() as u64;
        let swarm_viewers = lock_unpoison(&self.swarm)
            .metrics(self.stream_id)
            .active_peers as u64;
        let total_viewers = whep_viewers.max(ws_viewers + dc_viewers).max(swarm_viewers);

        let event = lock_unpoison(&self.chat).set_stream_status(is_live, total_viewers);
        if let Some(ev) = event {
            self.broadcast_event(&ev);
        }
    }

    /// Spawns background loops for SFU media UDP, WebRTC DataChannel chat UDP, reaction
    /// coalescing, and stale swarm peer eviction.
    pub fn spawn_background_tasks(&self, mut driver: SfuDriver, dc_socket: UdpSocket) {
        // 1. SFU UDP driver loop
        tokio::spawn(async move {
            loop {
                if let Err(e) = driver.step(Duration::from_millis(10)).await {
                    log::error!("sfu udp error: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        });

        // 2. WebRTC DataChannel chat/mod UDP loop
        let dc_state = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            loop {
                tokio::select! {
                    recv = dc_socket.recv_from(&mut buf) => {
                        if let Ok((len, from)) = recv {
                            let now = dc_state.runtime.now();
                            lock_unpoison(&dc_state.dc_hub).handle_datagram(now, from, &buf[..len]);
                        }
                    }
                    _ = tick.tick() => {
                        let now = dc_state.runtime.now();
                        lock_unpoison(&dc_state.dc_hub).handle_timeout(now);
                    }
                }

                // Process newly opened chat DataChannels -> send initial RoomSnapshot
                let opened: Vec<(String, String)> = {
                    let mut hub = lock_unpoison(&dc_state.dc_hub);
                    std::iter::from_fn(|| hub.poll_newly_opened()).collect()
                };
                for (session_id, user_id) in opened {
                    let snap = lock_unpoison(&dc_state.chat).snapshot_for(&user_id);
                    if let Ok(json) = serde_json::to_string(&snap) {
                        let now = dc_state.runtime.now();
                        lock_unpoison(&dc_state.dc_hub).send_text_to_session(
                            now,
                            &session_id,
                            &json,
                        );
                    }
                    dc_state.sync_stream_metadata();
                }

                // Process incoming DataChannel JSON messages through authoritative ChatEngine
                let incoming: Vec<_> = {
                    let mut hub = lock_unpoison(&dc_state.dc_hub);
                    std::iter::from_fn(|| hub.poll_incoming()).collect()
                };
                for msg in incoming {
                    let Ok(client_msg) = serde_json::from_str::<ClientMsg>(&msg.text) else {
                        continue;
                    };
                    let outcome = {
                        let mut chat = lock_unpoison(&dc_state.chat);
                        chat.ensure_user(&msg.user_id, &msg.user_id, Role::Viewer);
                        chat.handle_client_msg(&msg.user_id, client_msg, now_unix_ms())
                    };
                    for ev in outcome.broadcast {
                        dc_state.broadcast_event(&ev);
                    }
                    for ev in outcome.direct {
                        if let Ok(json) = serde_json::to_string(&ev) {
                            let now = dc_state.runtime.now();
                            lock_unpoison(&dc_state.dc_hub).send_text_to_session(
                                now,
                                &msg.session_id,
                                &json,
                            );
                        }
                    }
                }

                // Flush outbound UDP datagrams
                let outbound: Vec<_> = {
                    let mut hub = lock_unpoison(&dc_state.dc_hub);
                    std::iter::from_fn(|| hub.poll_transmit()).collect()
                };
                for (to, data) in outbound {
                    let _ = dc_socket.send_to(&data, to).await;
                }
            }
        });

        // 3. RTMP 1.0 TCP & SRT UDP ingest listeners (rtci-ingest)
        if let Some(listener) = lock_unpoison(&self.rtmp_listener).take() {
            let rtmp_state = self.clone();
            tokio::spawn(async move {
                run_rtmp_listener(rtmp_state, listener).await;
            });
        }
        if let Some(socket) = lock_unpoison(&self.srt_socket).take() {
            let srt_state = self.clone();
            tokio::spawn(async move {
                run_srt_listener(srt_state, socket).await;
            });
        }

        // 4. Periodic 5 Hz reaction burst flush & stale swarm peer eviction
        let bg_state = self.clone();
        tokio::spawn(async move {
            let mut reaction_tick = tokio::time::interval(Duration::from_millis(200));
            let mut counter = 0u64;
            loop {
                reaction_tick.tick().await;
                counter = counter.wrapping_add(1);
                let now_ms = now_unix_ms();

                let burst = lock_unpoison(&bg_state.chat).flush_reactions(now_ms);
                if let Some(ev) = burst {
                    bg_state.broadcast_event(&ev);
                }

                // While a WHIP publisher is live, periodically emit signed origin chunks to
                // Tier-0 Seed peers and mirror frames into the DVR ring if RTMP/SRT isn't
                // actively feeding it.
                if counter.is_multiple_of(2) {
                    let whip_live = lock_unpoison(&bg_state.sfu).publisher().is_some();
                    let ingest_live = lock_unpoison(&bg_state.ingest).is_ingest_live();
                    let has_swarm_ws =
                        lock_unpoison(&bg_state.swarm_hub).connected_peer_count() > 0;
                    if whip_live && has_swarm_ws {
                        let payload = format!("rtci-live-origin-chunk-ts-{now_ms}").into_bytes();
                        let _ = bg_state.emit_and_seed_origin_chunk(payload, MediaKind::Video);
                    }
                    if whip_live && !ingest_live {
                        lock_unpoison(&bg_state.dvr).inject_synthetic_gop(1);
                    }
                }

                // Every 5 seconds: evict stale swarm peers & refresh stream metadata
                if counter.is_multiple_of(25) {
                    let evicted = lock_unpoison(&bg_state.swarm).evict_stale(now_ms);
                    if !evicted.is_empty() {
                        bg_state.broadcast_swarm_assignments();
                    }
                    bg_state.sync_stream_metadata();
                }
            }
        });
    }
}
