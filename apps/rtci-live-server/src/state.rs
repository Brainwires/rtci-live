//! Shared server configuration, state, and background drivers.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rtci_live_chat::{ChatEngine, ClientMsg, ClipMarker, Role, ServerEvent};
use rtci_sfu::sfu::SfuConfig;
use rtci_stream_driver::runtime::{AsyncUdpSocket, Runtime, TokioRuntime};
use rtci_swarm::{
    Chunk, MediaKind, OriginSigner, PeerId, StreamId, SwarmAssignment, SwarmTracker, TrackerConfig,
};
use rtci_whip::Protocol;
use rtci_whip::link::IceServer;
use rtci_whip::server::Endpoint;
use serde::Serialize;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Notify, broadcast, mpsc};

use crate::dc_hub::DataChannelHub;
use crate::dvr::{ClipSummary, DvrConfig, DvrEngine, DvrStatus};
use crate::ingest::{
    IngestProtocol, IngestStatsSnapshot, IngestTracker, emit_ready_swarm_chunks,
    push_assembled_frame_to_dvr, run_rtmp_listener, run_srt_listener,
};
use crate::live_sfu::{LiveSfu, LiveSfuDriver, SfuMetricsSnapshot};
use crate::media_pipeline::{GopChunkAccumulator, MediaFrameAssembler};
use crate::swarm_hub::{SwarmHub, hex_encode};

const METRICS_CACHE_TTL: Duration = Duration::from_millis(500);
const SWARM_COALESCE_WINDOW: Duration = Duration::from_millis(25);

type UserWsSenderMap = HashMap<String, Vec<(u64, mpsc::Sender<String>)>>;

/// Video simulcast/single-layer bitrate entry for `/api/metrics`.
#[derive(Debug, Clone, Serialize)]
pub struct LayerMetric {
    pub rid: String,
    pub bitrate_kbps: f64,
}

/// Cached lock-free metrics payload returned by `GET /api/metrics` and `/metrics`.
#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub channel: String,
    pub is_live: bool,
    pub ingest_protocol: Option<&'static str>,
    pub active_publishers: usize,
    pub whep_subscribers: usize,
    pub ws_viewers: u64,
    pub dc_viewers: usize,
    pub viewer_count: u64,
    pub layers: Vec<LayerMetric>,
    pub swarm: rtci_swarm::SwarmMetricsSnapshot,
    pub ingest_stats: IngestStatsSnapshot,
    pub dvr: DvrStatus,
    pub origin_egress_ratio: f64,
    pub p2p_offload_ratio: f64,
}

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
    /// STUN/TURN URLs advertised in WHIP/WHEP `Link` headers and `/api/channel`.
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
    pub sfu: Arc<Mutex<LiveSfu>>,
    pub sfu_notify: Arc<Notify>,
    pub sfu_metrics: Arc<RwLock<SfuMetricsSnapshot>>,
    pub runtime: Arc<dyn Runtime>,
    pub whip_endpoint: Arc<Endpoint>,
    pub whep_endpoint: Arc<Endpoint>,
    pub chat: Arc<Mutex<ChatEngine>>,
    pub chat_tx: broadcast::Sender<String>,
    pub swarm: Arc<Mutex<SwarmTracker>>,
    pub swarm_hub: Arc<Mutex<SwarmHub>>,
    pub origin_signer: Arc<OriginSigner>,
    pub dc_hub: Arc<Mutex<DataChannelHub>>,
    pub dc_notify: Arc<Notify>,
    pub dvr: Arc<Mutex<DvrEngine>>,
    pub ingest: Arc<Mutex<IngestTracker>>,
    pub active_ws_viewers: Arc<AtomicU64>,
    pub stream_id: StreamId,
    pub media_udp_addr: SocketAddr,
    pub dc_udp_addr: SocketAddr,
    pub rtmp_addr: Option<SocketAddr>,
    pub srt_addr: Option<SocketAddr>,
    user_ws_senders: Arc<Mutex<UserWsSenderMap>>,
    next_ws_conn_id: Arc<AtomicU64>,
    pending_swarm_updates: Arc<Mutex<HashSet<PeerId>>>,
    swarm_coalesce_notify: Arc<Notify>,
    background_running: Arc<AtomicBool>,
    metrics_cache: Arc<RwLock<Option<(Instant, MetricsSnapshot)>>>,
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
    ) -> Result<(Self, LiveSfuDriver, UdpSocket), Box<dyn std::error::Error>> {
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

        let sfu = Arc::new(Mutex::new(LiveSfu::new(SfuConfig::new(media_udp_addr))));
        let sfu_notify = Arc::new(Notify::new());
        let sfu_metrics = Arc::new(RwLock::new(SfuMetricsSnapshot::default()));
        let driver = LiveSfuDriver::new(
            runtime.clone(),
            media_socket,
            sfu.clone(),
            sfu_notify.clone(),
            sfu_metrics.clone(),
        );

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
            sfu_notify,
            sfu_metrics,
            runtime,
            whip_endpoint: Arc::new(whip_endpoint),
            whep_endpoint: Arc::new(whep_endpoint),
            chat: Arc::new(Mutex::new(chat)),
            chat_tx,
            swarm: Arc::new(Mutex::new(swarm)),
            swarm_hub: Arc::new(Mutex::new(SwarmHub::new())),
            origin_signer: Arc::new(OriginSigner::generate()),
            dc_hub: Arc::new(Mutex::new(DataChannelHub::new(dc_udp_addr))),
            dc_notify: Arc::new(Notify::new()),
            dvr: Arc::new(Mutex::new(DvrEngine::new(DvrConfig::default()))),
            ingest: Arc::new(Mutex::new(IngestTracker::new())),
            active_ws_viewers: Arc::new(AtomicU64::new(0)),
            stream_id,
            media_udp_addr,
            dc_udp_addr,
            rtmp_addr,
            srt_addr,
            user_ws_senders: Arc::new(Mutex::new(HashMap::new())),
            next_ws_conn_id: Arc::new(AtomicU64::new(1)),
            pending_swarm_updates: Arc::new(Mutex::new(HashSet::new())),
            swarm_coalesce_notify: Arc::new(Notify::new()),
            background_running: Arc::new(AtomicBool::new(false)),
            metrics_cache: Arc::new(RwLock::new(None)),
            rtmp_listener: Arc::new(Mutex::new(rtmp_listener)),
            srt_socket: Arc::new(Mutex::new(srt_socket)),
        };

        Ok((state, driver, dc_socket))
    }

    /// Returns the hex-encoded 32-byte Ed25519 origin public key.
    pub fn origin_public_key_hex(&self) -> String {
        hex_encode(&self.origin_signer.public_key_bytes())
    }

    /// Refreshes the off-hot-path [`SfuMetricsSnapshot`] after control-plane SFU mutations
    /// (`publish`, `subscribe`, `delete`, external ingest start/stop) and invalidates the
    /// HTTP metrics cache.
    pub fn refresh_sfu_metrics(&self) {
        let now = self.runtime.now();
        let snap = lock_unpoison(&self.sfu).metrics_snapshot(now);
        if let Ok(mut guard) = self.sfu_metrics.write() {
            *guard = snap;
        }
        self.invalidate_metrics_cache();
    }

    /// Invalidates the cached HTTP `/api/metrics` snapshot after a control-plane mutation.
    pub fn invalidate_metrics_cache(&self) {
        if let Ok(mut guard) = self.metrics_cache.write() {
            *guard = None;
        }
    }

    /// Reads the cached [`MetricsSnapshot`] without EVER locking `Mutex<LiveSfu>`.
    ///
    /// Serves hot `/api/metrics` polling straight from `RwLock` with zero mutex contention
    /// against the SFU media forwarding loop.
    pub fn get_metrics_snapshot(&self) -> MetricsSnapshot {
        if let Ok(guard) = self.metrics_cache.read()
            && let Some((ts, snap)) = guard.as_ref()
            && ts.elapsed() < METRICS_CACHE_TTL
        {
            return snap.clone();
        }

        let sfu_snap = self
            .sfu_metrics
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let whip_publishers = usize::from(sfu_snap.whip_live);
        let whep_subscribers = sfu_snap.whep_subscribers;
        let layers: Vec<LayerMetric> = sfu_snap
            .layers
            .into_iter()
            .map(|(rid, bitrate_kbps)| LayerMetric { rid, bitrate_kbps })
            .collect();

        let ingest_stats = lock_unpoison(&self.ingest).snapshot();
        let ingest_protocol = if sfu_snap.whip_live {
            Some(IngestProtocol::Whip.as_str())
        } else if ingest_stats.active_rtmp_sessions > 0 {
            Some(IngestProtocol::Rtmp.as_str())
        } else if ingest_stats.active_srt_sessions > 0 {
            Some(IngestProtocol::Srt.as_str())
        } else {
            None
        };
        let active_publishers =
            whip_publishers + ingest_stats.active_rtmp_sessions + ingest_stats.active_srt_sessions;
        let dvr = lock_unpoison(&self.dvr).status();
        let swarm = lock_unpoison(&self.swarm).metrics(self.stream_id);
        let meta = lock_unpoison(&self.chat).metadata().clone();
        let dc_viewers = lock_unpoison(&self.dc_hub).peer_count();
        let ws_viewers = self.active_ws_viewers.load(Ordering::Relaxed);
        let p2p_offload_ratio = swarm.origin_offload_ratio;
        let origin_egress_ratio = if swarm.total_p2p_chunks_rx + swarm.total_origin_chunks_rx == 0 {
            1.0
        } else {
            1.0 - p2p_offload_ratio
        };

        let snap = MetricsSnapshot {
            channel: meta.channel,
            is_live: meta.is_live,
            ingest_protocol,
            active_publishers,
            whep_subscribers,
            ws_viewers,
            dc_viewers,
            viewer_count: meta.viewer_count,
            layers,
            swarm,
            ingest_stats,
            dvr,
            origin_egress_ratio,
            p2p_offload_ratio,
        };

        if let Ok(mut guard) = self.metrics_cache.write() {
            *guard = Some((Instant::now(), snap.clone()));
        }
        snap
    }

    /// Registers an authorized RTMP/SRT ingest session as the live SFU publisher so WHEP
    /// subscribers can watch RTMP/SRT streams immediately.
    pub fn begin_external_ingest(&self, proto: IngestProtocol) {
        lock_unpoison(&self.sfu).begin_external_publisher(proto);
        self.refresh_sfu_metrics();
        self.sfu_notify.notify_one();
    }

    /// Clears the external RTMP/SRT publisher from the SFU on disconnect.
    pub fn end_external_ingest(&self, proto: IngestProtocol) {
        lock_unpoison(&self.sfu).end_external_publisher(proto);
        self.refresh_sfu_metrics();
        self.sfu_notify.notify_one();
    }

    /// Pushes incremental [`SwarmAssignment`] updates ONLY to affected peers.
    ///
    /// If `immediate_peer` is provided (e.g. a newly joining peer), that peer receives its
    /// assignment immediately while updates to other affected peers are coalesced across rapid
    /// join/leave bursts.
    pub fn dispatch_swarm_updates(
        &self,
        assignments: Vec<SwarmAssignment>,
        immediate_peer: Option<&PeerId>,
    ) {
        if assignments.is_empty() {
            return;
        }
        let pk_hex = self.origin_public_key_hex();
        let coalesce = self.background_running.load(Ordering::Relaxed);
        let mut immediate = Vec::new();
        let mut deferred = Vec::new();

        for a in assignments {
            if !coalesce || immediate_peer.is_some_and(|p| *p == a.peer_id) {
                immediate.push(a);
            } else {
                deferred.push(a.peer_id);
            }
        }

        if !immediate.is_empty() {
            let hub = lock_unpoison(&self.swarm_hub);
            hub.push_assignments(&immediate, self.stream_id, &pk_hex);
        }

        if !deferred.is_empty() {
            let mut pending = lock_unpoison(&self.pending_swarm_updates);
            for pid in deferred {
                pending.insert(pid);
            }
            drop(pending);
            self.swarm_coalesce_notify.notify_one();
        }
    }

    /// Produces a signed origin chunk using real media timestamps and GOP flags, stores it in
    /// the origin fallback ring buffer, and pushes encoded `SwarmControl::Chunk` binary frames
    /// exclusively to Tier-0 `Seed` peers.
    pub fn emit_and_seed_origin_chunk_with_meta(
        &self,
        payload: Vec<u8>,
        kind: MediaKind,
        pts_us: u64,
        is_keyframe: bool,
        end_of_gop: bool,
    ) -> Result<(Vec<Chunk>, usize), rtci_swarm::SwarmError> {
        let seed_peers = lock_unpoison(&self.swarm).seed_peer_ids(self.stream_id);
        let mut hub = lock_unpoison(&self.swarm_hub);
        let emitted = hub.emit_origin_chunk_with_meta(
            &self.origin_signer,
            self.stream_id,
            payload,
            kind,
            pts_us,
            is_keyframe,
            end_of_gop,
        )?;
        let mut delivered = 0;
        let mut chunks = Vec::with_capacity(emitted.len());
        for (chunk, wire) in emitted {
            if !seed_peers.is_empty() {
                delivered += hub.push_chunk_to_seeds(&seed_peers, &wire);
            }
            chunks.push(chunk);
        }
        Ok((chunks, delivered))
    }

    /// Convenience helper for synthetic/test chunk emission (`/swarm/emit-test-chunk`).
    pub fn emit_and_seed_origin_chunk(
        &self,
        payload: Vec<u8>,
        kind: MediaKind,
    ) -> Result<(Chunk, usize, Vec<String>), rtci_swarm::SwarmError> {
        let seed_peers = lock_unpoison(&self.swarm).seed_peer_ids(self.stream_id);
        let mut hub = lock_unpoison(&self.swarm_hub);
        let (chunk, wire) =
            hub.emit_origin_chunk(&self.origin_signer, self.stream_id, payload, kind)?;
        let delivered = hub.push_chunk_to_seeds(&seed_peers, &wire);
        let seed_names = seed_peers.into_iter().map(|p| p.0).collect();
        Ok((chunk, delivered, seed_names))
    }

    /// Returns the currently active ingest protocol (`WHIP`, `RTMP`, or `SRT`), if live.
    /// Reads the off-hot-path SFU metrics snapshot without locking `Mutex<LiveSfu>`.
    pub fn active_ingest_protocol(&self) -> Option<IngestProtocol> {
        if self.sfu_metrics.read().is_ok_and(|g| g.whip_live) {
            return Some(IngestProtocol::Whip);
        }
        lock_unpoison(&self.ingest).active_non_whip_protocol()
    }

    /// Registers a bounded per-user chat WebSocket direct sender for targeted events
    /// (such as `PointsUpdated`).
    pub fn register_user_ws(&self, user_id: &str, tx: mpsc::Sender<String>) -> u64 {
        let conn_id = self.next_ws_conn_id.fetch_add(1, Ordering::Relaxed);
        let mut map = lock_unpoison(&self.user_ws_senders);
        map.entry(user_id.to_owned())
            .or_default()
            .push((conn_id, tx));
        conn_id
    }

    /// Unregisters a previously registered chat WebSocket direct sender.
    pub fn unregister_user_ws(&self, user_id: &str, conn_id: u64) {
        let mut map = lock_unpoison(&self.user_ws_senders);
        if let Some(list) = map.get_mut(user_id) {
            list.retain(|(id, _)| *id != conn_id);
            if list.is_empty() {
                map.remove(user_id);
            }
        }
    }

    /// Delivers a [`ServerEvent`] exclusively to `user_id`'s connected WS and DataChannel
    /// sessions (never broadcasting per-user events like `PointsUpdated` to the entire room).
    pub fn send_event_to_user(&self, user_id: &str, event: &ServerEvent) {
        let Ok(json) = serde_json::to_string(event) else {
            return;
        };
        let senders: Vec<mpsc::Sender<String>> = {
            let map = lock_unpoison(&self.user_ws_senders);
            map.get(user_id)
                .map(|list| list.iter().map(|(_, tx)| tx.clone()).collect())
                .unwrap_or_default()
        };
        for tx in senders {
            let _ = tx.try_send(json.clone());
        }
        let now = self.runtime.now();
        let dc_sent = lock_unpoison(&self.dc_hub).send_text_to_user(now, user_id, &json);
        if dc_sent > 0 {
            self.dc_notify.notify_one();
        }
    }

    /// Offloads heavy WebM + fMP4 clip muxing to `tokio::task::spawn_blocking` outside
    /// `Mutex<DvrEngine>`, then stores the completed clip in the DVR ring.
    pub async fn export_clip_async(&self, marker: &ClipMarker) -> Result<ClipSummary, String> {
        let job = {
            let dvr = lock_unpoison(&self.dvr);
            dvr.prepare_clip_export(marker)
        };
        let muxed = tokio::task::spawn_blocking(move || DvrEngine::mux_clip_export(job))
            .await
            .map_err(|e| format!("clip mux worker panicked: {e}"))??;
        let summary = lock_unpoison(&self.dvr).store_muxed_clip(muxed);
        self.invalidate_metrics_cache();
        Ok(summary)
    }

    /// Broadcasts a [`ServerEvent`] asynchronously, offloading `ClipCreated` DVR muxing to
    /// `spawn_blocking` outside `Mutex<DvrEngine>`, routing `PointsUpdated` exclusively to the
    /// affected viewer, and waking the DataChannel UDP writer immediately via `Notify`.
    pub async fn broadcast_event_async(&self, event: &ServerEvent) {
        if let ServerEvent::PointsUpdated { user_id, .. } = event {
            self.send_event_to_user(user_id, event);
            return;
        }
        if let ServerEvent::ClipCreated(marker) = event
            && let Err(e) = self.export_clip_async(marker).await
        {
            log::warn!("failed to capture DVR clip {}: {e}", marker.id);
        }
        self.broadcast_serialized(event);
    }

    /// Broadcasts a non-blocking [`ServerEvent`] synchronously (routing `PointsUpdated` only
    /// to its target user and waking the DataChannel UDP writer immediately via `Notify`).
    pub fn broadcast_event(&self, event: &ServerEvent) {
        if let ServerEvent::PointsUpdated { user_id, .. } = event {
            self.send_event_to_user(user_id, event);
            return;
        }
        if let ServerEvent::ClipCreated(marker) = event
            && let Err(e) = lock_unpoison(&self.dvr).capture_clip(marker)
        {
            log::warn!("failed to capture DVR clip {}: {e}", marker.id);
        }
        self.broadcast_serialized(event);
    }

    fn broadcast_serialized(&self, event: &ServerEvent) {
        if let Ok(json) = serde_json::to_string(event) {
            let _ = self.chat_tx.send(json.clone());
            let now = self.runtime.now();
            let has_dc_peers = {
                let mut hub = lock_unpoison(&self.dc_hub);
                let count = hub.peer_count();
                if count > 0 {
                    hub.broadcast_text(now, &json);
                }
                count > 0
            };
            if has_dc_peers {
                self.dc_notify.notify_one();
            }
        }
    }

    /// Recomputes live publisher and viewer counts without locking `Mutex<LiveSfu>` and
    /// broadcasts metadata updates if changed.
    pub fn sync_stream_metadata(&self) {
        let (whip_live, whep_viewers) = self
            .sfu_metrics
            .read()
            .map(|g| (g.whip_live, g.whep_subscribers as u64))
            .unwrap_or((false, 0));
        let ingest_live = lock_unpoison(&self.ingest).is_ingest_live();
        let is_live = whip_live || ingest_live;
        let ws_viewers = self.active_ws_viewers.load(Ordering::Relaxed);
        let dc_viewers = lock_unpoison(&self.dc_hub).peer_count() as u64;
        let swarm_viewers = lock_unpoison(&self.swarm)
            .metrics(self.stream_id)
            .active_peers as u64;
        let total_viewers = whep_viewers.max(ws_viewers + dc_viewers).max(swarm_viewers);

        let event = lock_unpoison(&self.chat).set_stream_status(is_live, total_viewers);
        self.invalidate_metrics_cache();
        if let Some(ev) = event {
            self.broadcast_event(&ev);
        }
    }

    /// Spawns background loops for SFU media UDP (with real WHIP DVR/Swarm capture),
    /// WebRTC DataChannel chat UDP (with immediate `Notify` wakeup), swarm assignment
    /// coalescing, RTMP/SRT ingest, reaction coalescing, and stale swarm peer eviction.
    pub fn spawn_background_tasks(&self, mut driver: LiveSfuDriver, dc_socket: UdpSocket) {
        self.background_running.store(true, Ordering::Relaxed);

        // 1. Batched SFU UDP driver loop + real WHIP frame/GOP capture into DVR & Swarm
        let sfu_state = self.clone();
        tokio::spawn(async move {
            let mut whip_assembler = MediaFrameAssembler::new();
            let mut whip_chunker = GopChunkAccumulator::default();
            loop {
                match driver.step(Duration::from_millis(10)).await {
                    Ok(captured) => {
                        if captured.is_empty() {
                            continue;
                        }
                        let mut ready_chunks = Vec::new();
                        {
                            let mut dvr = lock_unpoison(&sfu_state.dvr);
                            for cap in &captured {
                                let frames = whip_assembler.push_rtp(
                                    cap.codec,
                                    Some(cap.clock_rate),
                                    &cap.packet,
                                );
                                for frame in &frames {
                                    push_assembled_frame_to_dvr(&mut dvr, frame);
                                    ready_chunks.extend(whip_chunker.push(frame));
                                }
                            }
                        }
                        emit_ready_swarm_chunks(&sfu_state, &ready_chunks, false);
                    }
                    Err(e) => {
                        log::error!("sfu udp error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        });

        // 2. WebRTC DataChannel chat/mod UDP loop with immediate Notify wakeup & batched recv
        let dc_state = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            loop {
                tokio::select! {
                    recv = dc_socket.recv_from(&mut buf) => {
                        if let Ok((len, from)) = recv {
                            let now = dc_state.runtime.now();
                            let mut hub = lock_unpoison(&dc_state.dc_hub);
                            hub.handle_datagram(now, from, &buf[..len]);
                            for _ in 0..32 {
                                match dc_socket.try_recv_from(&mut buf) {
                                    Ok((n, addr)) => hub.handle_datagram(now, addr, &buf[..n]),
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    _ = tick.tick() => {
                        let now = dc_state.runtime.now();
                        lock_unpoison(&dc_state.dc_hub).handle_timeout(now);
                    }
                    _ = dc_state.dc_notify.notified() => {
                        // Immediately wake up to flush outbound broadcast / direct / offer datagrams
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
                        dc_state.broadcast_event_async(&ev).await;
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

                // Flush outbound UDP datagrams outside Mutex<DataChannelHub>
                let outbound: Vec<_> = {
                    let mut hub = lock_unpoison(&dc_state.dc_hub);
                    std::iter::from_fn(|| hub.poll_transmit()).collect()
                };
                for (to, data) in outbound {
                    let _ = dc_socket.send_to(&data, to).await;
                }
            }
        });

        // 3. Coalesced incremental swarm assignment delivery loop (eliminates join/leave storms)
        let swarm_state = self.clone();
        tokio::spawn(async move {
            loop {
                swarm_state.swarm_coalesce_notify.notified().await;
                tokio::time::sleep(SWARM_COALESCE_WINDOW).await;
                let peer_ids: Vec<PeerId> = {
                    let mut pending = lock_unpoison(&swarm_state.pending_swarm_updates);
                    pending.drain().collect()
                };
                if peer_ids.is_empty() {
                    continue;
                }
                let pk_hex = swarm_state.origin_public_key_hex();
                let swarm = lock_unpoison(&swarm_state.swarm);
                let hub = lock_unpoison(&swarm_state.swarm_hub);
                hub.push_assignments_for_peers(&swarm, swarm_state.stream_id, &peer_ids, &pk_hex);
            }
        });

        // 4. RTMP 1.0 TCP & SRT UDP ingest listeners (rtci-ingest)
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

        // 5. Periodic 5 Hz reaction burst flush & 5s stale swarm peer eviction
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

                // Every 5 seconds: evict stale swarm peers incrementally & refresh stream metadata
                if counter.is_multiple_of(25) {
                    let (evicted, updates) =
                        lock_unpoison(&bg_state.swarm).evict_stale_with_updates(now_ms);
                    if !evicted.is_empty() {
                        bg_state.dispatch_swarm_updates(updates, None);
                    }
                    bg_state.sync_stream_metadata();
                }
            }
        });
    }
}
