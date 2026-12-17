//! RTMP 1.0 (TCP) and SRT + MPEG-TS (UDP) broadcast ingest listeners built on `rtci-ingest`.
//!
//! Each listener runs the sans-I/O protocol engine (`RtmpIngest` or `SrtIngest`), verifies the
//! publisher's stream key against `ServerConfig::stream_key`, demuxes incoming media into WebRTC
//! RTP packets, feeds live encoded frames into [`crate::dvr::DvrEngine`], and emits Ed25519-signed
//! [`rtci_swarm::Chunk`]s into the P2P swarm hub.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use rtci_ingest::h264::{NALU_TYPE_FU_A, NALU_TYPE_IDR, NALU_TYPE_SPS};
use rtci_ingest::rtmp::{Amf0Value, RtmpIngest, encode_amf0};
use rtci_ingest::srt::{SrtIngest, SrtState};
use rtci_ingest::{IngestCodec, IngestEvent, IngestTrack};
use rtci_record::VideoCodec;
use rtci_swarm::MediaKind;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use crate::state::{AppState, lock_unpoison};

/// Active broadcast ingest protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum IngestProtocol {
    /// RFC 9725 WebRTC-HTTP Ingestion Protocol.
    Whip,
    /// RTMP 1.0 over TCP (`rtci-ingest::rtmp`).
    Rtmp,
    /// Secure Reliable Transport + MPEG-TS over UDP (`rtci-ingest::srt`).
    Srt,
}

impl IngestProtocol {
    /// Uppercase display label used in `/health`, `/api/channel`, and studio UI.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Whip => "WHIP",
            Self::Rtmp => "RTMP",
            Self::Srt => "SRT",
        }
    }
}

/// Snapshot of RTMP/SRT ingest telemetry exposed on `/api/channel` and `/api/metrics`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct IngestStatsSnapshot {
    /// Number of currently connected & authorized RTMP publishers.
    pub active_rtmp_sessions: usize,
    /// Number of currently connected & authorized SRT publishers.
    pub active_srt_sessions: usize,
    /// Total RTP packets produced by RTMP ingest.
    pub rtmp_packets_received: u64,
    /// Total RTP packets produced by SRT ingest.
    pub srt_packets_received: u64,
    /// Total RTMP publish attempts rejected for invalid stream key.
    pub rtmp_rejected_auth: u64,
    /// Total SRT publish attempts rejected for invalid stream key.
    pub srt_rejected_auth: u64,
    /// Total Ed25519-signed swarm chunks emitted from RTMP/SRT ingest.
    pub swarm_chunks_emitted: u64,
}

/// Shared mutable tracker for live RTMP and SRT ingest sessions.
#[derive(Debug, Default)]
pub struct IngestTracker {
    active_rtmp_sessions: usize,
    active_srt_sessions: usize,
    rtmp_packets_received: u64,
    srt_packets_received: u64,
    rtmp_rejected_auth: u64,
    srt_rejected_auth: u64,
    swarm_chunks_emitted: u64,
}

impl IngestTracker {
    /// Creates an empty ingest tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if any authorized RTMP or SRT publisher is currently active.
    pub fn is_ingest_live(&self) -> bool {
        self.active_rtmp_sessions > 0 || self.active_srt_sessions > 0
    }

    /// Returns the currently active non-WHIP ingest protocol, if any.
    pub fn active_non_whip_protocol(&self) -> Option<IngestProtocol> {
        if self.active_rtmp_sessions > 0 {
            Some(IngestProtocol::Rtmp)
        } else if self.active_srt_sessions > 0 {
            Some(IngestProtocol::Srt)
        } else {
            None
        }
    }

    /// Returns a serializable telemetry snapshot.
    pub fn snapshot(&self) -> IngestStatsSnapshot {
        IngestStatsSnapshot {
            active_rtmp_sessions: self.active_rtmp_sessions,
            active_srt_sessions: self.active_srt_sessions,
            rtmp_packets_received: self.rtmp_packets_received,
            srt_packets_received: self.srt_packets_received,
            rtmp_rejected_auth: self.rtmp_rejected_auth,
            srt_rejected_auth: self.srt_rejected_auth,
            swarm_chunks_emitted: self.swarm_chunks_emitted,
        }
    }

    fn on_session_start(&mut self, proto: IngestProtocol) {
        match proto {
            IngestProtocol::Rtmp => {
                self.active_rtmp_sessions = self.active_rtmp_sessions.saturating_add(1);
            }
            IngestProtocol::Srt => {
                self.active_srt_sessions = self.active_srt_sessions.saturating_add(1);
            }
            IngestProtocol::Whip => {}
        }
    }

    fn on_session_end(&mut self, proto: IngestProtocol) {
        match proto {
            IngestProtocol::Rtmp => {
                self.active_rtmp_sessions = self.active_rtmp_sessions.saturating_sub(1);
            }
            IngestProtocol::Srt => {
                self.active_srt_sessions = self.active_srt_sessions.saturating_sub(1);
            }
            IngestProtocol::Whip => {}
        }
    }

    fn on_auth_rejected(&mut self, proto: IngestProtocol) {
        match proto {
            IngestProtocol::Rtmp => {
                self.rtmp_rejected_auth = self.rtmp_rejected_auth.saturating_add(1);
            }
            IngestProtocol::Srt => {
                self.srt_rejected_auth = self.srt_rejected_auth.saturating_add(1);
            }
            IngestProtocol::Whip => {}
        }
    }

    fn on_packet(&mut self, proto: IngestProtocol) {
        match proto {
            IngestProtocol::Rtmp => {
                self.rtmp_packets_received = self.rtmp_packets_received.saturating_add(1);
            }
            IngestProtocol::Srt => {
                self.srt_packets_received = self.srt_packets_received.saturating_add(1);
            }
            IngestProtocol::Whip => {}
        }
    }

    fn on_swarm_chunk(&mut self) {
        self.swarm_chunks_emitted = self.swarm_chunks_emitted.saturating_add(1);
    }
}

/// Runs the RTMP 1.0 TCP accept loop until the listener fails.
pub async fn run_rtmp_listener(app: AppState, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                let conn_app = app.clone();
                tokio::spawn(async move {
                    handle_rtmp_connection(conn_app, stream, peer_addr).await;
                });
            }
            Err(e) => {
                log::error!("rtmp accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_rtmp_connection(app: AppState, mut stream: TcpStream, peer_addr: SocketAddr) {
    let mut rtmp = RtmpIngest::new();
    let mut tracks: HashMap<u8, IngestTrack> = HashMap::new();
    let mut authorized = false;
    let mut saw_video_packet = false;
    let mut buf = vec![0u8; 16_384];

    'conn: loop {
        let n = match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                log::debug!("rtmp read error from {peer_addr}: {e}");
                break;
            }
        };

        if let Err(e) = rtmp.feed(&buf[..n]) {
            log::warn!("rtmp protocol error from {peer_addr}: {e}");
            break;
        }

        // Inspect events BEFORE flushing transmit queue so invalid stream keys never receive
        // `NetStream.Publish.Start` and are cleanly rejected.
        let mut rejected = false;
        let mut closed = false;
        while let Some(ev) = rtmp.poll_event() {
            match ev {
                IngestEvent::StreamPublished {
                    app: rtmp_app,
                    stream_key,
                } => {
                    if stream_key == app.config.stream_key {
                        if !authorized {
                            authorized = true;
                            lock_unpoison(&app.ingest).on_session_start(IngestProtocol::Rtmp);
                            app.sync_stream_metadata();
                            log::info!(
                                "RTMP publisher authorized from {peer_addr} (app={rtmp_app})"
                            );
                        }
                    } else {
                        log::warn!(
                            "RTMP publisher rejected from {peer_addr}: invalid stream key '{stream_key}'"
                        );
                        lock_unpoison(&app.ingest).on_auth_rejected(IngestProtocol::Rtmp);
                        rejected = true;
                        break;
                    }
                }
                IngestEvent::TrackDiscovered(track) => {
                    if authorized {
                        on_track_discovered(&app, &mut tracks, track);
                    }
                }
                IngestEvent::RtpPacket { track_id, packet } => {
                    if authorized {
                        on_rtp_packet(
                            &app,
                            IngestProtocol::Rtmp,
                            &tracks,
                            track_id,
                            &packet,
                            &mut saw_video_packet,
                        );
                    }
                }
                IngestEvent::Closed => {
                    closed = true;
                }
            }
        }

        if rejected {
            // Discard any queued Publish.Start response and send Publish.BadName error.
            while rtmp.poll_transmit().is_some() {}
            let err_chunk = encode_rtmp_publish_rejected();
            let _ = stream.write_all(&err_chunk).await;
            let _ = stream.shutdown().await;
            break 'conn;
        }

        while let Some(out) = rtmp.poll_transmit() {
            if stream.write_all(&out).await.is_err() {
                break 'conn;
            }
        }

        if closed {
            break 'conn;
        }
    }

    if authorized {
        lock_unpoison(&app.ingest).on_session_end(IngestProtocol::Rtmp);
        app.sync_stream_metadata();
        log::info!("RTMP publisher disconnected from {peer_addr}");
    }
}

struct SrtPeerSession {
    ingest: SrtIngest,
    tracks: HashMap<u8, IngestTrack>,
    authorized: bool,
    saw_video_packet: bool,
    last_seen: Instant,
}

/// Runs the SRT + MPEG-TS UDP ingest loop.
pub async fn run_srt_listener(app: AppState, socket: UdpSocket) {
    let mut buf = vec![0u8; 65_536];
    let mut peers: HashMap<SocketAddr, SrtPeerSession> = HashMap::new();
    let mut sweep = tokio::time::interval(Duration::from_secs(5));
    let mut next_socket_id = 0x5352_5401u32;

    loop {
        tokio::select! {
            recv = socket.recv_from(&mut buf) => {
                let Ok((len, peer_addr)) = recv else {
                    continue;
                };
                let now = Instant::now();
                let session = peers.entry(peer_addr).or_insert_with(|| {
                    let id = next_socket_id;
                    next_socket_id = next_socket_id.wrapping_add(1).max(1);
                    SrtPeerSession {
                        ingest: SrtIngest::new().with_socket_id(id),
                        tracks: HashMap::new(),
                        authorized: false,
                        saw_video_packet: false,
                        last_seen: now,
                    }
                });
                session.last_seen = now;

                if let Err(e) = session.ingest.feed_datagram(&buf[..len]) {
                    log::debug!("srt packet error from {peer_addr}: {e}");
                    continue;
                }

                let mut rejected = false;
                let mut closed = false;
                while let Some(ev) = session.ingest.poll_event() {
                    match ev {
                        IngestEvent::StreamPublished { app: srt_app, stream_key } => {
                            if stream_key == app.config.stream_key {
                                if !session.authorized {
                                    session.authorized = true;
                                    lock_unpoison(&app.ingest).on_session_start(IngestProtocol::Srt);
                                    app.sync_stream_metadata();
                                    log::info!("SRT publisher authorized from {peer_addr} (app={srt_app})");
                                }
                            } else {
                                log::warn!(
                                    "SRT publisher rejected from {peer_addr}: invalid stream key '{stream_key}'"
                                );
                                lock_unpoison(&app.ingest).on_auth_rejected(IngestProtocol::Srt);
                                rejected = true;
                                break;
                            }
                        }
                        IngestEvent::TrackDiscovered(track) => {
                            if session.authorized {
                                on_track_discovered(&app, &mut session.tracks, track);
                            }
                        }
                        IngestEvent::RtpPacket { track_id, packet } => {
                            if session.authorized {
                                on_rtp_packet(
                                    &app,
                                    IngestProtocol::Srt,
                                    &session.tracks,
                                    track_id,
                                    &packet,
                                    &mut session.saw_video_packet,
                                );
                            }
                        }
                        IngestEvent::Closed => {
                            closed = true;
                        }
                    }
                }

                // If caller completed handshake without providing a Stream ID, reject unless
                // stream_key is explicitly empty.
                if !rejected
                    && session.ingest.state() == SrtState::Connected
                    && !session.authorized
                {
                    if app.config.stream_key.is_empty() {
                        session.authorized = true;
                        lock_unpoison(&app.ingest).on_session_start(IngestProtocol::Srt);
                        app.sync_stream_metadata();
                    } else {
                        log::warn!("SRT publisher rejected from {peer_addr}: missing SRT Stream ID");
                        lock_unpoison(&app.ingest).on_auth_rejected(IngestProtocol::Srt);
                        rejected = true;
                    }
                }

                if rejected {
                    while session.ingest.poll_transmit().is_some() {}
                    let was_auth = session.authorized;
                    peers.remove(&peer_addr);
                    if was_auth {
                        lock_unpoison(&app.ingest).on_session_end(IngestProtocol::Srt);
                        app.sync_stream_metadata();
                    }
                    continue;
                }

                while let Some(out) = session.ingest.poll_transmit() {
                    let _ = socket.send_to(&out, peer_addr).await;
                }

                if closed || session.ingest.state() == SrtState::Closed {
                    let was_auth = session.authorized;
                    peers.remove(&peer_addr);
                    if was_auth {
                        lock_unpoison(&app.ingest).on_session_end(IngestProtocol::Srt);
                        app.sync_stream_metadata();
                        log::info!("SRT publisher disconnected from {peer_addr}");
                    }
                }
            }
            _ = sweep.tick() => {
                let cutoff = Instant::now() - Duration::from_secs(30);
                let stale: Vec<SocketAddr> = peers
                    .iter()
                    .filter_map(|(addr, s)| (s.last_seen < cutoff).then_some(*addr))
                    .collect();
                for addr in stale {
                    if let Some(s) = peers.remove(&addr)
                        && s.authorized
                    {
                        lock_unpoison(&app.ingest).on_session_end(IngestProtocol::Srt);
                        app.sync_stream_metadata();
                    }
                }
            }
        }
    }
}

fn on_track_discovered(app: &AppState, tracks: &mut HashMap<u8, IngestTrack>, track: IngestTrack) {
    if let Some(vc) = map_ingest_video_codec(track.codec) {
        lock_unpoison(&app.dvr).set_video_codec(vc);
    }
    tracks.insert(track.track_id, track);
}

fn on_rtp_packet(
    app: &AppState,
    proto: IngestProtocol,
    tracks: &HashMap<u8, IngestTrack>,
    track_id: u8,
    packet: &rtci::rtp::packet::Packet,
    saw_video_packet: &mut bool,
) {
    let payload = packet.payload.as_ref();
    if payload.is_empty() {
        return;
    }

    let codec = tracks
        .get(&track_id)
        .map(|t| t.codec)
        .unwrap_or(IngestCodec::H264);

    lock_unpoison(&app.ingest).on_packet(proto);

    let media_kind = if codec.is_audio() {
        // Feed audio frame into DVR (Opus directly; AAC also preserved as audio if needed).
        if codec == IngestCodec::Opus {
            lock_unpoison(&app.dvr).push_audio_rtp(packet.header.timestamp, payload);
        }
        MediaKind::Audio
    } else {
        let is_keyframe = detect_video_keyframe(codec, payload, !*saw_video_packet);
        *saw_video_packet = true;
        lock_unpoison(&app.dvr).push_video_rtp(packet.header.timestamp, is_keyframe, payload);
        MediaKind::Video
    };

    if app
        .emit_and_seed_origin_chunk(payload.to_vec(), media_kind)
        .is_ok()
    {
        lock_unpoison(&app.ingest).on_swarm_chunk();
    }
}

fn map_ingest_video_codec(codec: IngestCodec) -> Option<VideoCodec> {
    match codec {
        IngestCodec::H264 => Some(VideoCodec::H264),
        IngestCodec::H265 => Some(VideoCodec::H265),
        IngestCodec::Vp8 => Some(VideoCodec::Vp8),
        IngestCodec::Vp9 => Some(VideoCodec::Vp9),
        IngestCodec::Av1 => Some(VideoCodec::Av1),
        IngestCodec::Opus | IngestCodec::Aac => None,
    }
}

fn detect_video_keyframe(codec: IngestCodec, payload: &[u8], is_first: bool) -> bool {
    if is_first {
        return true;
    }
    if codec == IngestCodec::H264 && !payload.is_empty() {
        let nal_type = payload[0] & 0x1F;
        if nal_type == NALU_TYPE_IDR || nal_type == NALU_TYPE_SPS {
            return true;
        }
        if nal_type == NALU_TYPE_FU_A && payload.len() >= 2 {
            let start = (payload[1] & 0x80) != 0;
            let inner_type = payload[1] & 0x1F;
            return start && inner_type == NALU_TYPE_IDR;
        }
    }
    false
}

/// Encodes a minimal RTMP FMT 0 chunk carrying AMF0 `onStatus` (`NetStream.Publish.BadName`).
fn encode_rtmp_publish_rejected() -> Vec<u8> {
    let status = Amf0Value::Object(vec![
        ("level".into(), Amf0Value::String("error".into())),
        (
            "code".into(),
            Amf0Value::String("NetStream.Publish.BadName".into()),
        ),
        (
            "description".into(),
            Amf0Value::String("Invalid stream key".into()),
        ),
    ]);
    let mut amf = BytesMut::new();
    encode_amf0(&Amf0Value::String("onStatus".into()), &mut amf);
    encode_amf0(&Amf0Value::Number(0.0), &mut amf);
    encode_amf0(&Amf0Value::Null, &mut amf);
    encode_amf0(&status, &mut amf);

    let msg_len = amf.len() as u32;
    let mut out = BytesMut::with_capacity(12 + amf.len());
    // FMT 0, CSID 5
    out.put_u8(5);
    // Timestamp (3 bytes = 0)
    out.extend_from_slice(&[0, 0, 0]);
    // Message length (3 bytes BE)
    out.put_u8(((msg_len >> 16) & 0xFF) as u8);
    out.put_u8(((msg_len >> 8) & 0xFF) as u8);
    out.put_u8((msg_len & 0xFF) as u8);
    // Message type ID = 20 (AMF0 command)
    out.put_u8(20);
    // Message stream ID = 1 (LE)
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&amf);
    out.to_vec()
}
