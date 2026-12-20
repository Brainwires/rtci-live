//! Low-latency live SFU and batched UDP driver built on `rtci 1.1` + `rtci-sfu 1.1`.
//!
//! Extends `rtci-sfu`'s sans-I/O forwarding model (`layers`, `rewrite`, `UfragMux`) with:
//! - Chrome GCC + low-latency immediate-release pacer + `MulticastDnsMode::Disabled` on all
//!   server peer connections.
//! - External ingest publisher support so authorized RTMP and SRT streams publish directly into
//!   the SFU and serve WHEP viewers without `409 NotLive`.
//! - Real WHIP RTP packet tapping (drained outside the SFU mutex) so WHIP media feeds real
//!   assembled frames into `DvrEngine` and GOP-chunked `SwarmHub` instead of synthetic placeholders.
//! - Lock-free / `RwLock`-cached metrics snapshots and `Notify`-driven batched UDP I/O so HTTP
//!   `/api/metrics` polling never contends with media packet forwarding.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rtci::ice::mdns::MulticastDnsMode;
use rtci::interceptor::Registry;
use rtci::media_stream::{MediaStreamTrack, MediaStreamTrackId};
use rtci::peer_connection::configuration::behaviour_profile::BehaviourProfile;
use rtci::peer_connection::configuration::interceptor_registry::{
    DefaultInterceptorOptions, register_default_interceptors_with_options,
};
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCPeerConnectionEvent, RTCTrackEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
use rtci::rtp;
use rtci::rtp::codec::dependency_descriptor::{
    DEPENDENCY_DESCRIPTOR_URI, DecodeTargetSelector, DependencyDescriptor,
    DependencyDescriptorReader,
};
use rtci::rtp::extension::video_layers_allocation_extension::{
    VIDEO_LAYERS_ALLOCATION_URI, VideoLayersAllocation,
};
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RTCRtpHeaderExtensionCapability,
    RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpReceiverId, RTCRtpSenderId};
use rtci::sansio::Protocol as _;
use rtci::shared::marshal::{MarshalSize, Unmarshal};
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_sfu::layers::{Decision, Layer, LayerRates, SubscriberLayers};
use rtci_sfu::rewrite::StreamRewriter;
use rtci_sfu::sfu::{
    Created, Role, SfuConfig, SfuError, is_keyframe_start, sdp_attribute, svc_target,
};
use rtci_stream_driver::runtime::{self, AsyncUdpSocket, RecvMeta, Runtime};
use rtci_stream_driver::sockets::UfragMux;
use rtci_whip::etag::EntityTag;
use rtci_whip::sdpfrag::SdpFrag;
use tokio::sync::Notify;

use crate::ingest::IngestProtocol;
use crate::media_pipeline::MediaCodec;

const VIDEO_EXTENSIONS: [&str; 4] = [
    "urn:ietf:params:rtp-hdrext:sdes:mid",
    "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id",
    "urn:ietf:params:rtp-hdrext:sdes:repaired-rtp-stream-id",
    VIDEO_LAYERS_ALLOCATION_URI,
];

const MAX_CAPTURED_WHIP_PACKETS: usize = 512;

/// Lock-free / `RwLock`-published telemetry snapshot of SFU state for HTTP `/api/metrics`.
#[derive(Debug, Clone, Default)]
pub struct SfuMetricsSnapshot {
    /// Whether a WHIP publisher is currently active.
    pub whip_live: bool,
    /// Active non-WHIP external ingest protocol (RTMP/SRT) feeding the SFU, if any.
    pub external_ingest: Option<IngestProtocol>,
    /// Number of active WHEP subscribers.
    pub whep_subscribers: usize,
    /// Active simulcast/single-layer video bitrate metrics `(rid, bitrate_kbps)`.
    pub layers: Vec<(String, f64)>,
}

/// Real RTP packet tapped from an active WHIP publisher for off-lock DVR & Swarm processing.
#[derive(Debug, Clone)]
pub struct CapturedWhipPacket {
    /// Decoded media codec.
    pub codec: MediaCodec,
    /// RTP clock rate (e.g. `90_000` for video, `48_000` for Opus).
    pub clock_rate: u32,
    /// Original RTP packet.
    pub packet: rtp::Packet,
}

struct Peer {
    pc: RTCPeerConnection,
    role: Role,
    remote_ufrag: String,
    remote_pwd: String,
    etag: EntityTag,
}

#[derive(Debug, Clone)]
struct PublisherMedia {
    receiver: Option<RTCRtpReceiverId>,
    codec: RTCRtpCodec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PublisherSource {
    Whip(String),
    External(IngestProtocol),
}

struct Publisher {
    source: PublisherSource,
    tracks: HashMap<MediaStreamTrackId, (RTCRtpReceiverId, RtpCodecKind)>,
    video: Option<PublisherMedia>,
    audio: Option<PublisherMedia>,
    rid_ssrc: HashMap<String, u32>,
    rates: LayerRates,
    vla_id: Option<u8>,
    dd_id: Option<u8>,
    vla: Option<VideoLayersAllocation>,
    vla_rid: HashMap<u8, String>,
    dd_reader: DependencyDescriptorReader,
    last_pli: HashMap<u32, Instant>,
    primary_capture_rid: Option<String>,
}

impl Publisher {
    fn new(source: PublisherSource) -> Self {
        Self {
            source,
            tracks: HashMap::new(),
            video: None,
            audio: None,
            rid_ssrc: HashMap::new(),
            rates: LayerRates::default(),
            vla_id: None,
            dd_id: None,
            vla: None,
            vla_rid: HashMap::new(),
            dd_reader: DependencyDescriptorReader::new(),
            last_pli: HashMap::new(),
            primary_capture_rid: None,
        }
    }

    fn whip_id(&self) -> Option<&str> {
        match &self.source {
            PublisherSource::Whip(id) => Some(id.as_str()),
            PublisherSource::External(_) => None,
        }
    }

    fn layers(&mut self, now: Instant, window: Duration) -> Vec<Layer> {
        let mut layers: Vec<Layer> = self
            .rates
            .rates(now, window)
            .into_iter()
            .map(|(rid, measured)| {
                let announced = self.vla.as_ref().and_then(|vla| {
                    let index = self
                        .vla_rid
                        .iter()
                        .find(|(_, r)| **r == rid)
                        .map(|(i, _)| *i)?;
                    vla.stream_bitrate_kbps(index)
                });
                Layer {
                    rid,
                    bitrate_bps: announced.map_or(measured, |kbps| kbps as f64 * 1000.0),
                }
            })
            .collect();
        layers.sort_by(|a, b| {
            a.bitrate_bps
                .total_cmp(&b.bitrate_bps)
                .then_with(|| a.rid.cmp(&b.rid))
        });
        layers
    }
}

struct Leg {
    sender: RTCRtpSenderId,
    ssrc: u32,
    codec: RTCRtpCodec,
    payload_type: Option<u8>,
    dd_id: Option<u8>,
    rewriter: StreamRewriter,
}

impl Leg {
    fn new(sender: RTCRtpSenderId, ssrc: u32, codec: RTCRtpCodec) -> Self {
        let vp8 = codec.mime_type.eq_ignore_ascii_case("video/VP8");
        Self {
            sender,
            ssrc,
            rewriter: StreamRewriter::new(codec.clock_rate, vp8),
            codec,
            payload_type: None,
            dd_id: None,
        }
    }

    fn write(
        &mut self,
        pc: &mut RTCPeerConnection,
        now: Instant,
        mut packet: rtp::Packet,
        dependency_descriptor: Option<Bytes>,
    ) {
        let Some(mut sender) = pc.rtp_sender(self.sender) else {
            return;
        };
        if self.payload_type.is_none() {
            let parameters = sender.get_parameters();
            self.payload_type = parameters
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| {
                    c.rtp_codec
                        .mime_type
                        .eq_ignore_ascii_case(&self.codec.mime_type)
                })
                .map(|c| c.payload_type);
            self.dd_id = parameters
                .rtp_parameters
                .header_extensions
                .iter()
                .find(|e| e.uri == DEPENDENCY_DESCRIPTOR_URI)
                .and_then(|e| u8::try_from(e.id).ok());
        }
        packet.header.ssrc = self.ssrc;
        if let Some(pt) = self.payload_type {
            packet.header.payload_type = pt;
        }
        packet.header.extension = false;
        packet.header.extensions.clear();
        packet.header.extensions_padding = 0;
        if let (Some(id), Some(dd)) = (self.dd_id, dependency_descriptor) {
            let _ = packet.header.set_extension_upgrading(id, dd);
        }
        if let Err(e) = sender.write_rtp(now, packet) {
            log::debug!("forwarding to sender {:?}: {e}", self.sender);
        }
    }
}

struct Subscriber {
    video: Option<Leg>,
    audio: Option<Leg>,
    layers: SubscriberLayers,
    svc: Option<DecodeTargetSelector>,
    manual_svc: Option<(u8, u8)>,
}

/// Sans-I/O live broadcast SFU supporting WHIP, RTMP/SRT external ingest, and WHEP playback.
pub struct LiveSfu {
    config: SfuConfig,
    peers: HashMap<String, Peer>,
    mux: UfragMux<String>,
    sent_to: HashMap<SocketAddr, String>,
    publisher: Option<Publisher>,
    subscribers: HashMap<String, Subscriber>,
    outbox: VecDeque<(SocketAddr, BytesMut)>,
    captured_whip_media: VecDeque<CapturedWhipPacket>,
    next_id: u64,
    next_ssrc: u32,
    next_layer_check: Option<Instant>,
}

impl LiveSfu {
    /// Creates a new [`LiveSfu`] bound to `config.local`.
    pub fn new(config: SfuConfig) -> Self {
        Self {
            config,
            peers: HashMap::new(),
            mux: UfragMux::new(),
            sent_to: HashMap::new(),
            publisher: None,
            subscribers: HashMap::new(),
            outbox: VecDeque::new(),
            captured_whip_media: VecDeque::new(),
            next_id: 1,
            next_ssrc: 0x4100_0001,
            next_layer_check: None,
        }
    }

    /// Returns the role of session `id`.
    pub fn role(&self, id: &str) -> Option<Role> {
        self.peers.get(id).map(|p| p.role)
    }

    /// Returns `(remote_ufrag, remote_pwd, etag)` for session `id`.
    pub fn ice_session(&self, id: &str) -> Option<(&str, &str, &EntityTag)> {
        self.peers
            .get(id)
            .map(|p| (p.remote_ufrag.as_str(), p.remote_pwd.as_str(), &p.etag))
    }

    /// Returns the active WHIP publisher session id, if a WHIP publisher is live.
    pub fn whip_publisher(&self) -> Option<&str> {
        self.publisher.as_ref().and_then(Publisher::whip_id)
    }

    /// Returns the active external ingest protocol (RTMP/SRT), if live on the SFU.
    pub fn external_publisher(&self) -> Option<IngestProtocol> {
        match self.publisher.as_ref().map(|p| &p.source) {
            Some(PublisherSource::External(proto)) => Some(*proto),
            _ => None,
        }
    }

    /// Number of active WHEP subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Produces a snapshot of SFU state for lock-free `/api/metrics` publication.
    pub fn metrics_snapshot(&mut self, now: Instant) -> SfuMetricsSnapshot {
        let window = self.config.policy.window;
        let whip_live = self.whip_publisher().is_some();
        let external_ingest = self.external_publisher();
        let whep_subscribers = self.subscribers.len();
        let layers = self
            .publisher
            .as_mut()
            .map(|p| {
                p.layers(now, window)
                    .into_iter()
                    .map(|l| (l.rid, (l.bitrate_bps / 1000.0).round()))
                    .collect()
            })
            .unwrap_or_default();
        SfuMetricsSnapshot {
            whip_live,
            external_ingest,
            whep_subscribers,
            layers,
        }
    }

    /// Sets manual simulcast RID for WHEP subscriber `id`.
    pub fn set_manual_layer(&mut self, now: Instant, id: &str, rid: Option<String>) -> bool {
        let Some(s) = self.subscribers.get_mut(id) else {
            return false;
        };
        s.layers.set_manual(rid);
        self.next_layer_check = Some(now);
        true
    }

    /// Registers an authorized RTMP or SRT ingest session as the live SFU publisher so WHEP
    /// subscribers can connect immediately without receiving `409 NotLive`.
    pub fn begin_external_publisher(&mut self, proto: IngestProtocol) -> bool {
        if self.publisher.is_some() {
            return false;
        }
        let mut pub_state = Publisher::new(PublisherSource::External(proto));
        // Pre-advertise H.264 video + Opus audio so WHEP subscribers connecting right after
        // RTMP/SRT publish start succeed immediately (updated when exact tracks arrive).
        pub_state.video = Some(PublisherMedia {
            receiver: None,
            codec: default_rtp_codec(MediaCodec::H264),
        });
        pub_state.audio = Some(PublisherMedia {
            receiver: None,
            codec: default_rtp_codec(MediaCodec::Opus),
        });
        self.publisher = Some(pub_state);
        for s in self.subscribers.values_mut() {
            s.layers.reset();
            s.svc = None;
            for leg in [&mut s.video, &mut s.audio].into_iter().flatten() {
                leg.rewriter.reset_source();
            }
        }
        true
    }

    /// Updates the codec advertised for an external RTMP/SRT publisher track.
    pub fn register_external_track(&mut self, codec: MediaCodec) {
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        if !matches!(publisher.source, PublisherSource::External(_)) {
            return;
        }
        let rtp_codec = default_rtp_codec(codec);
        if codec.is_audio() {
            if codec == MediaCodec::Opus {
                publisher.audio = Some(PublisherMedia {
                    receiver: None,
                    codec: rtp_codec,
                });
            }
        } else {
            publisher.video = Some(PublisherMedia {
                receiver: None,
                codec: rtp_codec,
            });
        }
    }

    /// Injects a demuxed RTP packet from RTMP/SRT ingest into all connected WHEP subscribers.
    pub fn inject_external_rtp(&mut self, now: Instant, codec: MediaCodec, packet: rtp::Packet) {
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        if !matches!(publisher.source, PublisherSource::External(_)) {
            return;
        }
        let ssrc = packet.header.ssrc;

        if codec.is_audio() {
            if codec != MediaCodec::Opus {
                return;
            }
            publisher.audio.get_or_insert(PublisherMedia {
                receiver: None,
                codec: default_rtp_codec(codec),
            });
            for (id, s) in &mut self.subscribers {
                let (Some(leg), Some(peer)) = (s.audio.as_mut(), self.peers.get_mut(id)) else {
                    continue;
                };
                let mut out = packet.clone();
                if leg.rewriter.source() != Some(ssrc) {
                    leg.rewriter.switch(now, &mut out);
                } else if !leg.rewriter.rewrite(now, &mut out) {
                    continue;
                }
                leg.write(&mut peer.pc, now, out, None);
            }
            return;
        }

        let mime = codec.mime_type();
        publisher.video.get_or_insert(PublisherMedia {
            receiver: None,
            codec: default_rtp_codec(codec),
        });
        publisher.rid_ssrc.insert(String::new(), ssrc);
        publisher
            .rates
            .record(now, "", packet.header.marshal_size() + packet.payload.len());
        let keyframe = is_keyframe_start(mime, &packet.payload);

        for (id, s) in &mut self.subscribers {
            let (Some(leg), Some(peer)) = (s.video.as_mut(), self.peers.get_mut(id)) else {
                continue;
            };
            let mut out = packet.clone();
            let forwarded = match s.layers.on_packet("", keyframe) {
                Decision::Switch => {
                    leg.rewriter.switch(now, &mut out);
                    true
                }
                Decision::Forward => leg.rewriter.rewrite(now, &mut out),
                _ => false,
            };
            if forwarded {
                leg.write(&mut peer.pc, now, out, None);
            }
        }
    }

    /// Clears the external publisher when an RTMP or SRT session disconnects.
    pub fn end_external_publisher(&mut self, proto: IngestProtocol) {
        if matches!(
            self.publisher.as_ref().map(|p| &p.source),
            Some(PublisherSource::External(active)) if *active == proto
        ) {
            self.publisher = None;
        }
    }

    /// Drains real WHIP RTP packets captured since the last call for off-lock DVR/Swarm ingestion.
    pub fn drain_captured_whip_media(&mut self) -> Vec<CapturedWhipPacket> {
        self.captured_whip_media.drain(..).collect()
    }

    fn alloc_ssrc(&mut self) -> u32 {
        let ssrc = self.next_ssrc;
        self.next_ssrc = self.next_ssrc.wrapping_add(1).max(1);
        ssrc
    }

    fn new_pc(&self, now: Instant) -> Result<RTCPeerConnection, SfuError> {
        let mut media_engine = MediaEngine::for_profile(BehaviourProfile::Chrome);
        media_engine.register_default_codecs()?;
        for uri in VIDEO_EXTENSIONS {
            media_engine.register_header_extension(
                RTCRtpHeaderExtensionCapability {
                    uri: uri.to_owned(),
                },
                RtpCodecKind::Video,
                None,
            )?;
        }
        media_engine.register_header_extension(
            RTCRtpHeaderExtensionCapability {
                uri: VIDEO_EXTENSIONS[0].to_owned(),
            },
            RtpCodecKind::Audio,
            None,
        )?;

        // Chrome GCC + low-latency immediate-release pacer (unpaced audio)
        let mut interceptor_opts = DefaultInterceptorOptions::for_profile(BehaviourProfile::Chrome);
        interceptor_opts.pacer_immediate_release = true;
        interceptor_opts.pacer_audio_in_share = false;
        let (registry, _handles) = register_default_interceptors_with_options(
            Registry::new(),
            &mut media_engine,
            &interceptor_opts,
        )?;

        Ok(RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_behaviour_profile(BehaviourProfile::Chrome)
                    .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                    .mdns(|s| s.with_mode(MulticastDnsMode::Disabled))
                    .ice(|s| {
                        s.with_failed_without_end_of_candidates(true)
                            .with_tcp_candidate_gathering(false)
                    })
                    .build(),
            )
            .with_media_engine(media_engine)
            .with_interceptor_registry(registry)
            .build(now)?)
    }

    fn credentials(offer: &str) -> Result<(String, String), SfuError> {
        match (
            sdp_attribute(offer, "ice-ufrag"),
            sdp_attribute(offer, "ice-pwd"),
        ) {
            (Some(u), Some(p)) => Ok((u.to_owned(), p.to_owned())),
            _ => Err(SfuError::BadOffer("no a=ice-ufrag / a=ice-pwd".to_owned())),
        }
    }

    fn answer(
        &mut self,
        now: Instant,
        mut pc: RTCPeerConnection,
        role: Role,
        (remote_ufrag, remote_pwd): (String, String),
    ) -> Result<Created, SfuError> {
        let local = self.config.local;
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: local.ip().to_string(),
                port: local.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()
        .map_err(rtci::Error::from)?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        pc.add_local_candidate(RTCIceCandidateInit::default())?;
        let answer = pc.create_answer(None)?;
        pc.set_local_description(now, answer)?;
        let answer = pc
            .local_description()
            .map(|d| d.sdp)
            .ok_or_else(|| SfuError::BadOffer("no answer".to_owned()))?;
        let id = format!(
            "{}{}",
            if role == Role::Publisher { "p" } else { "s" },
            self.next_id
        );
        self.next_id += 1;
        for ufrag in pc.ice_username_fragments() {
            self.mux.register(&ufrag, id.clone());
        }
        let etag = EntityTag::new(format!("{id}-1")).expect("an entity-tag");
        self.peers.insert(
            id.clone(),
            Peer {
                pc,
                role,
                remote_ufrag,
                remote_pwd,
                etag: etag.clone(),
            },
        );
        Ok(Created { id, answer, etag })
    }

    /// WHIP: accepts a publisher SDP offer.
    pub fn publish(&mut self, now: Instant, offer: &str) -> Result<Created, SfuError> {
        if self.publisher.is_some() {
            return Err(SfuError::PublisherLive);
        }
        let credentials = Self::credentials(offer)?;
        let description = RTCSessionDescription::offer(offer.to_owned())
            .map_err(|e| SfuError::BadOffer(e.to_string()))?;
        let mut pc = self.new_pc(now)?;
        pc.set_remote_description(now, description)?;
        let created = self.answer(now, pc, Role::Publisher, credentials)?;
        self.publisher = Some(Publisher::new(PublisherSource::Whip(created.id.clone())));
        for s in self.subscribers.values_mut() {
            s.layers.reset();
            s.svc = None;
            for leg in [&mut s.video, &mut s.audio].into_iter().flatten() {
                leg.rewriter.reset_source();
            }
        }
        self.process(now);
        Ok(created)
    }

    /// WHEP: accepts a subscriber SDP offer (works for WHIP, RTMP, and SRT publishers!).
    pub fn subscribe(&mut self, now: Instant, offer: &str) -> Result<Created, SfuError> {
        let Some(publisher) = &self.publisher else {
            return Err(SfuError::NotLive);
        };
        let codecs: Vec<(RtpCodecKind, RTCRtpCodec)> = [
            (RtpCodecKind::Video, &publisher.video),
            (RtpCodecKind::Audio, &publisher.audio),
        ]
        .into_iter()
        .filter_map(|(kind, m)| m.as_ref().map(|m| (kind, m.codec.clone())))
        .collect();
        if codecs.is_empty() {
            return Err(SfuError::NotLive);
        }
        let credentials = Self::credentials(offer)?;
        let description = RTCSessionDescription::offer(offer.to_owned())
            .map_err(|e| SfuError::BadOffer(e.to_string()))?;
        let mut pc = self.new_pc(now)?;
        let mut legs = vec![];
        for (kind, codec) in codecs {
            let ssrc = self.alloc_ssrc();
            let name = if kind == RtpCodecKind::Video {
                "video"
            } else {
                "audio"
            };
            let track = MediaStreamTrack::new(
                "sfu".to_owned(),
                format!("sfu-{name}-{}", self.next_id),
                format!("sfu-{name}"),
                kind,
                vec![RTCRtpEncodingParameters {
                    rtp_coding_parameters: RTCRtpCodingParameters {
                        ssrc: Some(ssrc),
                        ..Default::default()
                    },
                    codec: codec.clone(),
                    ..Default::default()
                }],
            );
            let sender = pc.add_track(track)?;
            legs.push((kind, Leg::new(sender, ssrc, codec)));
        }
        pc.set_remote_description(now, description)?;
        let created = self.answer(now, pc, Role::Subscriber, credentials)?;
        let mut subscriber = Subscriber {
            video: None,
            audio: None,
            layers: SubscriberLayers::default(),
            svc: None,
            manual_svc: None,
        };
        for (kind, leg) in legs {
            match kind {
                RtpCodecKind::Video => subscriber.video = Some(leg),
                _ => subscriber.audio = Some(leg),
            }
        }
        self.subscribers.insert(created.id.clone(), subscriber);
        self.next_layer_check = Some(now);
        self.process(now);
        Ok(created)
    }

    /// Feeds trickle ICE candidates for session `id`.
    pub fn trickle(&mut self, now: Instant, id: &str, fragment: &SdpFrag) -> bool {
        let Some(peer) = self.peers.get_mut(id) else {
            return false;
        };
        for (mid, candidate) in fragment.candidates() {
            let init = RTCIceCandidateInit {
                candidate: candidate.to_owned(),
                sdp_mid: mid.map(str::to_owned),
                ..Default::default()
            };
            if let Err(e) = peer.pc.add_remote_candidate(init) {
                log::debug!("[{id}] candidate discarded: {e}");
            }
        }
        let ended =
            fragment.end_of_candidates || fragment.media.iter().any(|m| m.end_of_candidates);
        if ended {
            let _ = peer.pc.add_remote_candidate(RTCIceCandidateInit::default());
        }
        self.process(now);
        true
    }

    /// Ends session `id` and unregisters it from `UfragMux`.
    pub fn delete(&mut self, now: Instant, id: &str) -> bool {
        let Some(mut peer) = self.peers.remove(id) else {
            return false;
        };
        let _ = peer.pc.close();
        while let Some(m) = peer.pc.poll_write() {
            self.outbox.push_back((m.transport.peer_addr, m.message));
        }
        self.mux.unregister(&id.to_owned());
        self.sent_to.retain(|_, s| s != id);
        self.subscribers.remove(id);
        if self.publisher.as_ref().and_then(Publisher::whip_id) == Some(id) {
            self.publisher = None;
        }
        log::info!("[{id}] ended");
        let _ = now;
        true
    }

    /// Handles an incoming UDP datagram on the shared media port.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let Some(id) = self
            .mux
            .route(from, data)
            .or_else(|| self.sent_to.get(&from).cloned())
        else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let _ = peer.pc.handle_read(TaggedBytesMut {
            now,
            transport: TransportContext {
                local_addr: self.config.local,
                peer_addr: from,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(data),
        });
        self.process(now);
    }

    /// Polls the next outbound UDP datagram.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, BytesMut)> {
        if let Some(t) = self.outbox.pop_front() {
            return Some(t);
        }
        for (id, peer) in &mut self.peers {
            if let Some(m) = peer.pc.poll_write() {
                let to = m.transport.peer_addr;
                self.sent_to.entry(to).or_insert_with(|| id.clone());
                return Some((to, m.message));
            }
        }
        None
    }

    /// Returns the earliest next timeout across all peer connections and layer checks.
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        self.peers
            .values_mut()
            .filter_map(|p| p.pc.poll_timeout())
            .chain(self.next_layer_check)
            .min()
    }

    /// Advances timeouts for all peer connections and runs simulcast/SVC layer selection.
    pub fn handle_timeout(&mut self, now: Instant) {
        for (id, peer) in &mut self.peers {
            if peer.pc.poll_timeout().is_some_and(|t| t <= now)
                && let Err(e) = peer.pc.handle_timeout(now)
            {
                log::debug!("[{id}] {e}");
            }
        }
        if self.next_layer_check.is_some_and(|t| t <= now) {
            self.check_layers(now);
            self.next_layer_check =
                (!self.subscribers.is_empty()).then(|| now + self.config.layer_interval);
        }
        self.process(now);
    }

    fn check_layers(&mut self, now: Instant) {
        let policy = self.config.policy;
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        let layers = publisher.layers(now, policy.window);
        // Track highest-bitrate RID for clean single-layer WHIP DVR/Swarm capture.
        if let Some(top) = layers.last() {
            publisher.primary_capture_rid = Some(top.rid.clone());
        }
        let mut wanted = vec![];
        for (id, s) in &mut self.subscribers {
            let Some(peer) = self.peers.get_mut(id) else {
                continue;
            };
            let estimate = s.video.as_ref().and_then(|leg| {
                let sender = peer.pc.rtp_sender(leg.sender)?;
                let targets = sender.target_bitrates();
                (!targets.is_empty()).then(|| targets.iter().map(|(_, bps)| bps).sum::<f64>())
            });
            s.layers.update(now, &layers, estimate, &policy);
            if let Some(rid) = s.layers.keyframe_wanted(now, &policy)
                && let Some(ssrc) = publisher.rid_ssrc.get(&rid)
            {
                wanted.push(*ssrc);
            }
            if let Some(selector) = &mut s.svc {
                let (sid, tid) = s
                    .manual_svc
                    .or_else(|| svc_target(publisher.vla.as_ref(), estimate, policy.headroom))
                    .unwrap_or((u8::MAX, u8::MAX));
                selector.set_target(sid, tid);
                if selector.switch_pending(&publisher.dd_reader)
                    && let Some(ssrc) = publisher.rid_ssrc.get("")
                {
                    wanted.push(*ssrc);
                }
            }
        }
        for ssrc in wanted {
            self.request_keyframe(now, ssrc);
        }
    }

    fn request_keyframe(&mut self, now: Instant, ssrc: u32) {
        let interval = self.config.policy.keyframe_interval;
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        let Some(pub_id) = publisher.whip_id().map(str::to_owned) else {
            return;
        };
        if publisher
            .last_pli
            .get(&ssrc)
            .is_some_and(|at| now.saturating_duration_since(*at) < interval)
        {
            return;
        }
        let Some(receiver) = publisher.video.as_ref().and_then(|m| m.receiver) else {
            return;
        };
        publisher.last_pli.insert(ssrc, now);
        let Some(peer) = self.peers.get_mut(&pub_id) else {
            return;
        };
        if let Some(mut r) = peer.pc.rtp_receiver(receiver) {
            let _ = r.write_rtcp(
                now,
                vec![Box::new(PictureLossIndication {
                    sender_ssrc: 0,
                    media_ssrc: ssrc,
                })],
            );
        }
    }

    fn process(&mut self, now: Instant) {
        let mut closed = vec![];
        let mut keyframes = vec![];
        let publisher_id = self
            .publisher
            .as_ref()
            .and_then(Publisher::whip_id)
            .map(str::to_owned);
        let mut media: Vec<(MediaStreamTrackId, rtp::Packet)> = vec![];

        for (id, peer) in &mut self.peers {
            while let Some(event) = peer.pc.poll_event() {
                match event {
                    RTCPeerConnectionEvent::OnConnectionStateChangeEvent(state) => {
                        log::info!("[{id}] {state}");
                        if matches!(
                            state,
                            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
                        ) {
                            closed.push(id.clone());
                        }
                    }
                    RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                        if let Some(publisher) = self.publisher.as_mut()
                            && publisher.whip_id() == Some(id.as_str())
                        {
                            let kind = peer
                                .pc
                                .rtp_receiver(init.receiver_id)
                                .map(|r| r.track().kind())
                                .unwrap_or(RtpCodecKind::Unspecified);
                            publisher
                                .tracks
                                .insert(init.track_id, (init.receiver_id, kind));
                        }
                    }
                    RTCPeerConnectionEvent::OnKeyFrameRequest { .. } => {
                        if let Some(s) = self.subscribers.get(id)
                            && let Some(current) = s.layers.current()
                        {
                            keyframes.push(current.to_owned());
                        }
                    }
                    _ => {}
                }
            }
            while let Some(read) = peer.pc.poll_read() {
                if publisher_id.as_deref() == Some(id.as_str())
                    && let RTCMessage::RtpPacket(track, packet) = read.message
                {
                    media.push((track, packet));
                }
            }
        }

        for (track, packet) in media {
            self.forward_whip(now, &track, packet);
        }
        for rid in keyframes {
            if let Some(ssrc) = self.publisher.as_ref().and_then(|p| p.rid_ssrc.get(&rid)) {
                let ssrc = *ssrc;
                self.request_keyframe(now, ssrc);
            }
        }
        for id in closed {
            self.delete(now, &id);
        }
    }

    fn forward_whip(&mut self, now: Instant, track: &MediaStreamTrackId, packet: rtp::Packet) {
        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        let Some(pub_id) = publisher.whip_id().map(str::to_owned) else {
            return;
        };
        let Some(&(receiver, kind)) = publisher.tracks.get(track) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(&pub_id) else {
            return;
        };
        let ssrc = packet.header.ssrc;
        let (rid, codec, extensions) = {
            let Some(mut r) = peer.pc.rtp_receiver(receiver) else {
                return;
            };
            let rid = r.track().rid(ssrc).cloned().unwrap_or_default();
            let parameters = r.get_parameters();
            let codec = parameters
                .rtp_parameters
                .codecs
                .iter()
                .find(|c| c.payload_type == packet.header.payload_type)
                .map(|c| c.rtp_codec.clone());
            let id_of = |uri: &str| {
                parameters
                    .rtp_parameters
                    .header_extensions
                    .iter()
                    .find(|e| e.uri == uri)
                    .and_then(|e| u8::try_from(e.id).ok())
            };
            (
                rid,
                codec,
                (
                    id_of(VIDEO_LAYERS_ALLOCATION_URI),
                    id_of(DEPENDENCY_DESCRIPTOR_URI),
                ),
            )
        };
        let Some(codec) = codec else {
            return;
        };

        if kind == RtpCodecKind::Audio {
            if let Some(mc) = MediaCodec::from_mime(&codec.mime_type) {
                self.capture_whip_packet(mc, codec.clock_rate, &packet);
            }
            let Some(publisher) = self.publisher.as_mut() else {
                return;
            };
            publisher.audio.get_or_insert(PublisherMedia {
                receiver: Some(receiver),
                codec,
            });
            for (id, s) in &mut self.subscribers {
                let (Some(leg), Some(peer)) = (s.audio.as_mut(), self.peers.get_mut(id)) else {
                    continue;
                };
                let mut out = packet.clone();
                if leg.rewriter.source() != Some(ssrc) {
                    leg.rewriter.switch(now, &mut out);
                } else if !leg.rewriter.rewrite(now, &mut out) {
                    continue;
                }
                leg.write(&mut peer.pc, now, out, None);
            }
            return;
        }

        let mime = codec.mime_type.clone();
        let clock_rate = codec.clock_rate;
        let should_capture = {
            let Some(publisher) = self.publisher.as_mut() else {
                return;
            };
            if publisher.video.is_none() {
                (publisher.vla_id, publisher.dd_id) = extensions;
            }
            publisher.video.get_or_insert(PublisherMedia {
                receiver: Some(receiver),
                codec,
            });
            publisher.rid_ssrc.insert(rid.clone(), ssrc);
            publisher.rates.record(
                now,
                &rid,
                packet.header.marshal_size() + packet.payload.len(),
            );
            if let Some(id) = publisher.vla_id
                && let Some(raw) = packet.header.get_extension(id)
                && let Ok(vla) = VideoLayersAllocation::unmarshal(&mut raw.clone())
            {
                publisher.vla_rid.insert(vla.rtp_stream_index, rid.clone());
                publisher.vla = Some(vla);
            }
            let capture_rid = publisher
                .primary_capture_rid
                .get_or_insert_with(|| rid.clone());
            rid.is_empty() || rid == "f" || *capture_rid == rid
        };

        if should_capture && let Some(mc) = MediaCodec::from_mime(&mime) {
            self.capture_whip_packet(mc, clock_rate, &packet);
        }

        let Some(publisher) = self.publisher.as_mut() else {
            return;
        };
        let dd_raw = publisher
            .dd_id
            .filter(|_| rid.is_empty())
            .and_then(|id| packet.header.get_extension(id));
        let descriptor: Option<DependencyDescriptor> = dd_raw
            .as_ref()
            .and_then(|raw| publisher.dd_reader.read(raw).ok().flatten());
        let keyframe = is_keyframe_start(&mime, &packet.payload);

        for (id, s) in &mut self.subscribers {
            let (Some(leg), Some(peer)) = (s.video.as_mut(), self.peers.get_mut(id)) else {
                continue;
            };
            let mut svc_forward = true;
            if let Some(descriptor) = &descriptor {
                if s.svc.is_none() && leg.dd_id.is_some() {
                    s.svc = Some(DecodeTargetSelector::new(u8::MAX, u8::MAX));
                }
                if let Some(selector) = &mut s.svc {
                    svc_forward = selector.forward(descriptor, &publisher.dd_reader);
                }
            }
            let mut out = packet.clone();
            let forwarded = match s.layers.on_packet(&rid, keyframe) {
                Decision::Switch => {
                    leg.rewriter.switch(now, &mut out);
                    true
                }
                Decision::Forward if svc_forward => leg.rewriter.rewrite(now, &mut out),
                Decision::Forward => {
                    leg.rewriter.skip(&packet);
                    false
                }
                _ => false,
            };
            if forwarded {
                leg.write(&mut peer.pc, now, out, dd_raw.clone());
            }
        }
    }

    fn capture_whip_packet(&mut self, codec: MediaCodec, clock_rate: u32, packet: &rtp::Packet) {
        if self.captured_whip_media.len() >= MAX_CAPTURED_WHIP_PACKETS {
            self.captured_whip_media.pop_front();
        }
        self.captured_whip_media.push_back(CapturedWhipPacket {
            codec,
            clock_rate,
            packet: packet.clone(),
        });
    }
}

fn default_rtp_codec(codec: MediaCodec) -> RTCRtpCodec {
    match codec {
        MediaCodec::H264 => RTCRtpCodec {
            mime_type: "video/H264".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
                .to_owned(),
            rtcp_feedback: Vec::new(),
        },
        MediaCodec::H265 => RTCRtpCodec {
            mime_type: "video/H265".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: Vec::new(),
        },
        MediaCodec::Vp8 => RTCRtpCodec {
            mime_type: "video/VP8".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: Vec::new(),
        },
        MediaCodec::Vp9 => RTCRtpCodec {
            mime_type: "video/VP9".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: "profile-id=0".to_owned(),
            rtcp_feedback: Vec::new(),
        },
        MediaCodec::Av1 => RTCRtpCodec {
            mime_type: "video/AV1".to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: String::new(),
            rtcp_feedback: Vec::new(),
        },
        MediaCodec::Opus | MediaCodec::Aac => RTCRtpCodec {
            mime_type: "audio/opus".to_owned(),
            clock_rate: 48_000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: Vec::new(),
        },
    }
}

/// Batched async UDP driver for [`LiveSfu`] with immediate `Notify` wakeups and off-hot-path
/// metrics snapshot publication.
pub struct LiveSfuDriver {
    runtime: Arc<dyn Runtime>,
    socket: Arc<dyn AsyncUdpSocket>,
    sfu: Arc<Mutex<LiveSfu>>,
    notify: Arc<Notify>,
    metrics: Arc<RwLock<SfuMetricsSnapshot>>,
    buf: Vec<u8>,
    last_metrics_refresh: Instant,
}

fn lock_sfu(sfu: &Mutex<LiveSfu>) -> MutexGuard<'_, LiveSfu> {
    sfu.lock().unwrap_or_else(|p| p.into_inner())
}

async fn recv(socket: &dyn AsyncUdpSocket, buf: &mut [u8]) -> io::Result<RecvMeta> {
    std::future::poll_fn(|cx| try_recv(socket, cx, buf)).await
}

fn try_recv(
    socket: &dyn AsyncUdpSocket,
    cx: &mut Context<'_>,
    buf: &mut [u8],
) -> Poll<io::Result<RecvMeta>> {
    let mut meta = [RecvMeta::default()];
    let mut bufs = [IoSliceMut::new(buf)];
    socket
        .poll_recv(cx, &mut bufs, &mut meta)
        .map_ok(|_| meta[0])
}

fn dispatch(sfu: &mut LiveSfu, now: Instant, meta: RecvMeta, buf: &[u8]) {
    let data = &buf[..meta.len.min(buf.len())];
    let stride = if meta.stride == 0 {
        data.len()
    } else {
        meta.stride
    };
    for datagram in data.chunks(stride.max(1)) {
        sfu.handle_datagram(now, meta.addr, datagram);
    }
}

impl LiveSfuDriver {
    /// Creates a new batched [`LiveSfuDriver`].
    pub fn new(
        runtime: Arc<dyn Runtime>,
        socket: Arc<dyn AsyncUdpSocket>,
        sfu: Arc<Mutex<LiveSfu>>,
        notify: Arc<Notify>,
        metrics: Arc<RwLock<SfuMetricsSnapshot>>,
    ) -> Self {
        let now = runtime.now();
        Self {
            runtime,
            socket,
            sfu,
            notify,
            metrics,
            buf: vec![0u8; 65_536],
            last_metrics_refresh: now,
        }
    }

    /// Flushes all queued outbound SFU datagrams without holding `Mutex<LiveSfu>` across `.await`.
    pub async fn flush(&mut self) -> io::Result<()> {
        let out: Vec<_> = {
            let mut sfu = lock_sfu(&self.sfu);
            std::iter::from_fn(|| sfu.poll_transmit()).collect()
        };
        for (to, data) in out {
            if let Err(e) = self.socket.send_to(&data, to).await {
                log::debug!("sfu send to {to}: {e}");
            }
        }
        Ok(())
    }

    /// Executes one batched I/O + timer step and returns any real WHIP RTP packets captured
    /// during this step so callers can feed DVR & Swarm outside `Mutex<LiveSfu>`.
    pub async fn step(&mut self, wait: Duration) -> io::Result<Vec<CapturedWhipPacket>> {
        {
            let now = self.runtime.now();
            lock_sfu(&self.sfu).handle_timeout(now);
        }
        self.flush().await?;

        let deadline = {
            let limit = self.runtime.now() + wait;
            lock_sfu(&self.sfu)
                .poll_timeout()
                .map_or(limit, |t| t.min(limit))
        };

        tokio::select! {
            received = runtime::timeout_at(&*self.runtime, deadline, recv(&*self.socket, &mut self.buf)) => {
                if let Ok(received) = received {
                    let meta = received?;
                    let now = self.runtime.now();
                    let mut sfu = lock_sfu(&self.sfu);
                    dispatch(&mut sfu, now, meta, &self.buf);
                    let mut cx = Context::from_waker(Waker::noop());
                    for _ in 0..64 {
                        match try_recv(&*self.socket, &mut cx, &mut self.buf) {
                            Poll::Ready(Ok(meta)) => dispatch(&mut sfu, now, meta, &self.buf),
                            Poll::Ready(Err(e)) => return Err(e),
                            Poll::Pending => break,
                        }
                    }
                }
            }
            _ = self.notify.notified() => {
                // Woken immediately by HTTP signaling or external RTMP/SRT RTP injection.
            }
        }

        let now = self.runtime.now();
        let (captured, maybe_snap) = {
            let mut sfu = lock_sfu(&self.sfu);
            sfu.handle_timeout(now);
            let captured = sfu.drain_captured_whip_media();
            let snap = if now.saturating_duration_since(self.last_metrics_refresh)
                >= Duration::from_millis(250)
            {
                self.last_metrics_refresh = now;
                Some(sfu.metrics_snapshot(now))
            } else {
                None
            };
            (captured, snap)
        };
        if let Some(snap) = maybe_snap
            && let Ok(mut guard) = self.metrics.write()
        {
            *guard = snap;
        }
        self.flush().await?;
        Ok(captured)
    }
}
