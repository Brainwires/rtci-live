//! Real end-to-end integration tests for `rtci-live-server` over real TCP, UDP, and WebSockets:
//! 1. OBS-style RFC 9725 WHIP ingest + WHEP playback over real UDP with real RTP video/audio
//!    forwarding, `/health` liveness, manual layer switching, and `DELETE` teardown.
//! 2. Swarm WebSocket signaling (`/ws/swarm/live`), Ed25519-signed `SwarmControl::Chunk`
//!    delivery exclusively to Tier-0 `Seed` peers, origin fallback HTTP chunk fetch, WebRTC
//!    SDP/ICE signaling relay between `Seed` and `Mesh`, heartbeat metrics (`p2p_offload_ratio`),
//!    and anti-leech Channel Points accrual.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes as HyperBytes;
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rtci::interceptor::Registry;
use rtci::media_stream::MediaStreamTrack;
use rtci::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::RTCPeerConnectionEvent;
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::rtp;
use rtci::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci::sansio::Protocol as _;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_live_server::{AppState, ServerConfig, build_router};
use rtci_swarm::{ChunkVerifier, StreamId, SwarmControl, SwarmError};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message as WsMessage;

async fn spawn_real_server(max_seed_peers: usize) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let config = ServerConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        udp_addr: "127.0.0.1:0".parse().unwrap(),
        dc_udp_addr: "127.0.0.1:0".parse().unwrap(),
        rtmp_addr: None,
        srt_addr: None,
        channel: "live".to_owned(),
        stream_key: "secret-whip-key".to_owned(),
        admin_token: "secret-admin-token".to_owned(),
        title: "E2E Live Broadcast".to_owned(),
        category: "Testing".to_owned(),
        ice_servers: Vec::new(),
        max_seed_peers,
    };
    let (state, driver, dc_socket) = AppState::initialize(config).await.expect("init state");
    state.spawn_background_tasks(driver, dc_socket);

    let router = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = listener.local_addr().expect("http local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (http_addr, handle)
}

async fn http_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, hyper::HeaderMap, Vec<u8>) {
    let stream = TcpStream::connect(addr).await.expect("connect http");
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io).await.expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, addr.to_string());
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder
        .body(Full::new(HyperBytes::from(body)))
        .expect("build request");
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes()
        .to_vec();
    (status, resp_headers, bytes)
}

fn add_host_candidate(pc: &mut RTCPeerConnection, local_addr: SocketAddr) {
    let host = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: local_addr.ip().to_string(),
            port: local_addr.port(),
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()
    .expect("new_candidate_host");
    let init = RTCIceCandidate::from(&host)
        .to_json()
        .expect("candidate json");
    pc.add_local_candidate(init).expect("add_local_candidate");
    pc.add_local_candidate(RTCIceCandidateInit::default())
        .expect("end-of-candidates");
}

fn make_client_pc(now: Instant) -> RTCPeerConnection {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .expect("register codecs");
    let registry = register_default_interceptors(Registry::new(), &mut media_engine)
        .expect("register interceptors");
    RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .with_interceptor_registry(registry)
        .with_setting_engine(
            SettingEngineBuilder::new()
                .ice(|s| {
                    s.with_failed_without_end_of_candidates(true)
                        .with_tcp_candidate_gathering(false)
                })
                .build(),
        )
        .build(now)
        .expect("build client pc")
}

async fn flush_pc_writes(pc: &mut RTCPeerConnection, sock: &UdpSocket) {
    while let Some(out) = pc.poll_write() {
        let _ = sock.send_to(&out.message, out.transport.peer_addr).await;
    }
}

async fn drain_udp_into_pc(pc: &mut RTCPeerConnection, sock: &UdpSocket, local: SocketAddr) {
    let mut buf = [0u8; 65_536];
    while let Ok((len, from)) = sock.try_recv_from(&mut buf) {
        let _ = pc.handle_read(TaggedBytesMut {
            now: Instant::now(),
            transport: TransportContext {
                local_addr: local,
                peer_addr: from,
                ecn: None,
                transport_protocol: TransportProtocol::UDP,
            },
            message: BytesMut::from(&buf[..len]),
        });
    }
}

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex"))
        .collect()
}

#[tokio::test]
async fn obs_style_whip_ingest_and_whep_playback_over_real_udp() {
    let (http_addr, server_handle) = spawn_real_server(2).await;

    // 1. Build a real OBS-style WHIP publisher RTCPeerConnection with VP8 video + Opus audio
    let pub_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind pub udp");
    let pub_addr = pub_sock.local_addr().unwrap();
    let now = Instant::now();
    let mut pub_pc = make_client_pc(now);

    let video_ssrc = 0x1122_3344u32;
    let audio_ssrc = 0x5566_7788u32;
    let vp8_codec = RTCRtpCodec {
        mime_type: "video/VP8".to_owned(),
        clock_rate: 90_000,
        channels: 0,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: Vec::new(),
    };
    let opus_codec = RTCRtpCodec {
        mime_type: "audio/opus".to_owned(),
        clock_rate: 48_000,
        channels: 2,
        sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
        rtcp_feedback: Vec::new(),
    };

    let video_track = MediaStreamTrack::new(
        "obs-stream".to_owned(),
        "obs-video-0".to_owned(),
        "obs-video".to_owned(),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(video_ssrc),
                ..Default::default()
            },
            codec: vp8_codec,
            ..Default::default()
        }],
    );
    let audio_track = MediaStreamTrack::new(
        "obs-stream".to_owned(),
        "obs-audio-0".to_owned(),
        "obs-audio".to_owned(),
        RtpCodecKind::Audio,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(audio_ssrc),
                ..Default::default()
            },
            codec: opus_codec,
            ..Default::default()
        }],
    );

    let video_sender_id = pub_pc.add_track(video_track).expect("add video track");
    let audio_sender_id = pub_pc.add_track(audio_track).expect("add audio track");
    add_host_candidate(&mut pub_pc, pub_addr);

    let whip_offer = pub_pc.create_offer(None).expect("create whip offer");
    pub_pc
        .set_local_description(Instant::now(), whip_offer)
        .expect("set local whip offer");
    let whip_offer_sdp = pub_pc.local_description().unwrap().sdp;

    // 2. OBS-style RFC 9725 WHIP POST with Bearer auth
    let (status, resp_headers, answer_bytes) = http_request(
        http_addr,
        Method::POST,
        "/whip/secret-whip-key",
        &[
            ("Content-Type", "application/sdp"),
            ("Authorization", "Bearer secret-whip-key"),
        ],
        whip_offer_sdp.into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let whip_location = resp_headers
        .get(header::LOCATION)
        .expect("WHIP Location header")
        .to_str()
        .unwrap()
        .to_owned();
    let whip_answer_sdp = String::from_utf8(answer_bytes).expect("utf8 whip answer");
    pub_pc
        .set_remote_description(
            Instant::now(),
            RTCSessionDescription::answer(whip_answer_sdp).expect("parse whip answer"),
        )
        .expect("set remote whip answer");

    // Verify /health shows is_live = true immediately after WHIP publish
    let (h_status, _, h_bytes) = http_request(http_addr, Method::GET, "/health", &[], vec![]).await;
    assert_eq!(h_status, StatusCode::OK);
    let h_json: Value = serde_json::from_slice(&h_bytes).unwrap();
    assert_eq!(h_json["is_live"], true);

    // 3. Drive publisher UDP until ICE + DTLS + SRTP connects and media arrives at SFU
    let mut pub_connected = false;
    let mut video_pt: Option<u8> = None;
    let mut audio_pt: Option<u8> = None;
    let mut video_seq: u16 = 1;
    let mut audio_seq: u16 = 1;
    let mut video_ts: u32 = 3000;
    let mut audio_ts: u32 = 960;

    let mut sub_pc: Option<RTCPeerConnection> = None;
    let mut sub_sock: Option<UdpSocket> = None;
    let mut sub_addr: Option<SocketAddr> = None;
    let mut whep_session_id: Option<String> = None;
    let mut sub_connected = false;
    let mut sub_rx_video_packets = 0usize;
    let mut sub_rx_audio_packets = 0usize;

    let deadline = Instant::now() + Duration::from_secs(12);
    let mut tick = tokio::time::interval(Duration::from_millis(20));

    while Instant::now() < deadline {
        tick.tick().await;
        let step_now = Instant::now();

        // Drive WHIP publisher
        drain_udp_into_pc(&mut pub_pc, &pub_sock, pub_addr).await;
        let _ = pub_pc.handle_timeout(step_now);
        while let Some(ev) = pub_pc.poll_event() {
            if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                RTCPeerConnectionState::Connected,
            ) = ev
            {
                pub_connected = true;
            }
        }
        while pub_pc.poll_read().is_some() {}

        if pub_connected {
            if video_pt.is_none()
                && let Some(mut sender) = pub_pc.rtp_sender(video_sender_id)
            {
                video_pt = sender
                    .get_parameters()
                    .rtp_parameters
                    .codecs
                    .iter()
                    .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case("video/VP8"))
                    .map(|c| c.payload_type);
            }
            if audio_pt.is_none()
                && let Some(mut sender) = pub_pc.rtp_sender(audio_sender_id)
            {
                audio_pt = sender
                    .get_parameters()
                    .rtp_parameters
                    .codecs
                    .iter()
                    .find(|c| c.rtp_codec.mime_type.eq_ignore_ascii_case("audio/opus"))
                    .map(|c| c.payload_type);
            }

            // Send VP8 keyframe RTP packet (RFC 7741: S=1, PID=0, P=0 -> [0x10, 0x00, ...])
            if let Some(pt) = video_pt
                && let Some(mut sender) = pub_pc.rtp_sender(video_sender_id)
            {
                let mut pkt = rtp::Packet::default();
                pkt.header.version = 2;
                pkt.header.marker = true;
                pkt.header.payload_type = pt;
                pkt.header.sequence_number = video_seq;
                pkt.header.timestamp = video_ts;
                pkt.header.ssrc = video_ssrc;
                pkt.payload = Bytes::from_static(&[
                    0x10, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01, 0xde, 0xad, 0xbe, 0xef,
                ]);
                let _ = sender.write_rtp(step_now, pkt);
                video_seq = video_seq.wrapping_add(1);
                video_ts = video_ts.wrapping_add(3000);
            }

            // Send Opus audio RTP packet
            if let Some(pt) = audio_pt
                && let Some(mut sender) = pub_pc.rtp_sender(audio_sender_id)
            {
                let mut pkt = rtp::Packet::default();
                pkt.header.version = 2;
                pkt.header.payload_type = pt;
                pkt.header.sequence_number = audio_seq;
                pkt.header.timestamp = audio_ts;
                pkt.header.ssrc = audio_ssrc;
                pkt.payload = Bytes::from_static(&[0xf8, 0xff, 0xfe, 0x11, 0x22, 0x33]);
                let _ = sender.write_rtp(step_now, pkt);
                audio_seq = audio_seq.wrapping_add(1);
                audio_ts = audio_ts.wrapping_add(960);
            }
        }
        flush_pc_writes(&mut pub_pc, &pub_sock).await;

        // 4. Once publisher has sent a few frames, connect a real WHEP subscriber
        if pub_connected && video_seq >= 6 && sub_pc.is_none() {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind sub udp");
            let addr = sock.local_addr().unwrap();
            let mut pc = make_client_pc(Instant::now());
            let mut recv_only = RTCRtpTransceiverInit::default();
            recv_only.direction = RTCRtpTransceiverDirection::Recvonly;
            pc.add_transceiver_from_kind(RtpCodecKind::Video, Some(recv_only.clone()))
                .expect("add video recvonly");
            pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(recv_only))
                .expect("add audio recvonly");
            add_host_candidate(&mut pc, addr);

            let whep_offer = pc.create_offer(None).expect("create whep offer");
            pc.set_local_description(Instant::now(), whep_offer)
                .expect("set local whep offer");
            let whep_offer_sdp = pc.local_description().unwrap().sdp;

            let (w_status, w_headers, w_body) = http_request(
                http_addr,
                Method::POST,
                "/whep/live",
                &[("Content-Type", "application/sdp")],
                whep_offer_sdp.into_bytes(),
            )
            .await;

            if w_status == StatusCode::CREATED {
                let loc = w_headers
                    .get(header::LOCATION)
                    .expect("WHEP Location")
                    .to_str()
                    .unwrap()
                    .to_owned();
                whep_session_id = loc.rsplit('/').next().map(str::to_owned);
                let answer = String::from_utf8(w_body).expect("utf8 whep answer");
                pc.set_remote_description(
                    Instant::now(),
                    RTCSessionDescription::answer(answer).expect("parse whep answer"),
                )
                .expect("set remote whep answer");
                sub_pc = Some(pc);
                sub_sock = Some(sock);
                sub_addr = Some(addr);
            }
        }

        // 5. Drive WHEP subscriber UDP and count forwarded RTP video & audio packets
        if let (Some(pc), Some(sock), Some(addr)) = (sub_pc.as_mut(), sub_sock.as_ref(), sub_addr) {
            drain_udp_into_pc(pc, sock, addr).await;
            let _ = pc.handle_timeout(step_now);
            while let Some(ev) = pc.poll_event() {
                if let RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                    RTCPeerConnectionState::Connected,
                ) = ev
                {
                    sub_connected = true;
                }
            }
            while let Some(msg) = pc.poll_read() {
                if let RTCMessage::RtpPacket(_, pkt) = msg.message {
                    if pkt.payload.starts_with(&[0x10, 0x00, 0x9d, 0x01]) {
                        sub_rx_video_packets += 1;
                    } else if pkt.payload.starts_with(&[0xf8, 0xff, 0xfe]) {
                        sub_rx_audio_packets += 1;
                    }
                }
            }
            flush_pc_writes(pc, sock).await;
        }

        if sub_connected && sub_rx_video_packets >= 3 && sub_rx_audio_packets >= 3 {
            break;
        }
    }

    assert!(pub_connected, "WHIP publisher must reach Connected state");
    assert!(sub_connected, "WHEP subscriber must reach Connected state");
    assert!(
        sub_rx_video_packets >= 3,
        "expected >=3 forwarded VP8 video RTP packets on WHEP subscriber, got {sub_rx_video_packets}"
    );
    assert!(
        sub_rx_audio_packets >= 3,
        "expected >=3 forwarded Opus audio RTP packets on WHEP subscriber, got {sub_rx_audio_packets}"
    );

    // 5b. Verify real WHIP video & audio frames were captured into DVR (no synthetic H264 placeholder!)
    let (dvr_status, _, dvr_bytes) =
        http_request(http_addr, Method::GET, "/api/dvr/status", &[], vec![]).await;
    assert_eq!(dvr_status, StatusCode::OK);
    let dvr_json: Value = serde_json::from_slice(&dvr_bytes).unwrap();
    assert_eq!(dvr_json["recording"], true);
    assert_eq!(dvr_json["video_codec"], "VP8");
    assert!(dvr_json["total_video_frames"].as_u64().unwrap() >= 1);
    assert!(dvr_json["total_audio_frames"].as_u64().unwrap() >= 1);

    // 6. Verify layer switching endpoint works on active WHEP session
    let sid = whep_session_id.expect("whep session id");
    let (layer_status, _, _) = http_request(
        http_addr,
        Method::POST,
        &format!("/api/whep/{sid}/layer?rid="),
        &[],
        vec![],
    )
    .await;
    assert_eq!(layer_status, StatusCode::NO_CONTENT);

    // 7. DELETE WHIP resource -> tears down cleanly and /health reports is_live = false
    let (del_status, _, _) = http_request(
        http_addr,
        Method::DELETE,
        &whip_location,
        &[("Authorization", "Bearer secret-whip-key")],
        vec![],
    )
    .await;
    assert_eq!(del_status, StatusCode::OK);

    let (h2_status, _, h2_bytes) =
        http_request(http_addr, Method::GET, "/health", &[], vec![]).await;
    assert_eq!(h2_status, StatusCode::OK);
    let h2_json: Value = serde_json::from_slice(&h2_bytes).unwrap();
    assert_eq!(h2_json["is_live"], false);

    server_handle.abort();
}

#[tokio::test]
async fn swarm_ws_signaling_signed_chunks_and_p2p_offload_e2e() {
    // max_seed_peers = 1 -> first peer is Tier-0 Seed, second peer is Tier-1 Mesh
    let (http_addr, server_handle) = spawn_real_server(1).await;

    // 1. Connect Tier-0 Seed peer to /ws/swarm/live
    let seed_url = format!("ws://{http_addr}/ws/swarm/live?peer_id=seed-peer&user_id=alice");
    let (mut seed_ws, _) = tokio_tungstenite::connect_async(&seed_url)
        .await
        .expect("connect seed ws");

    let first_msg = tokio::time::timeout(Duration::from_secs(3), seed_ws.next())
        .await
        .expect("seed assignment timeout")
        .expect("seed ws item")
        .expect("seed ws ok");
    let seed_assign_json: Value = match first_msg {
        WsMessage::Text(t) => serde_json::from_str(&t).expect("valid assignment json"),
        other => panic!("expected text assignment, got {other:?}"),
    };
    assert_eq!(seed_assign_json["type"], "assignment");
    assert_eq!(seed_assign_json["assignment"]["is_seed"], true);
    assert_eq!(seed_assign_json["assignment"]["tier"], 0);

    let stream_id = StreamId(seed_assign_json["stream_id"].as_u64().unwrap() as u32);
    let pk_hex = seed_assign_json["origin_public_key_hex"].as_str().unwrap();
    assert_eq!(pk_hex.len(), 64);
    let pk_bytes: [u8; 32] = hex_decode(pk_hex).try_into().expect("32-byte pubkey");
    let verifier = ChunkVerifier::from_public_key_bytes(&pk_bytes)
        .expect("valid Ed25519 pubkey")
        .with_expected_stream(stream_id);

    // 2. Connect Tier-1 Mesh peer to /ws/swarm/live
    let mesh_url = format!("ws://{http_addr}/ws/swarm/live?peer_id=mesh-peer&user_id=bob");
    let (mut mesh_ws, _) = tokio_tungstenite::connect_async(&mesh_url)
        .await
        .expect("connect mesh ws");

    let mesh_msg = tokio::time::timeout(Duration::from_secs(3), mesh_ws.next())
        .await
        .expect("mesh assignment timeout")
        .expect("mesh ws item")
        .expect("mesh ws ok");
    let mesh_assign_json: Value = match mesh_msg {
        WsMessage::Text(t) => serde_json::from_str(&t).expect("mesh assignment json"),
        other => panic!("expected mesh assignment text, got {other:?}"),
    };
    assert_eq!(mesh_assign_json["type"], "assignment");
    assert_eq!(mesh_assign_json["assignment"]["is_seed"], false);
    assert_eq!(mesh_assign_json["assignment"]["tier"], 1);
    let mesh_neighbors = mesh_assign_json["assignment"]["neighbors"]
        .as_array()
        .expect("neighbors array");
    assert!(
        mesh_neighbors
            .iter()
            .any(|n| n["peer_id"] == json!("seed-peer")),
        "Mesh peer must be assigned seed-peer as neighbor: {mesh_neighbors:?}"
    );

    // Seed peer also receives updated assignment containing mesh-peer
    let seed_update = tokio::time::timeout(Duration::from_secs(3), seed_ws.next())
        .await
        .expect("seed update timeout")
        .expect("seed update item")
        .expect("seed update ok");
    let seed_update_json: Value = match seed_update {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected text assignment update, got {other:?}"),
    };
    assert_eq!(seed_update_json["type"], "assignment");
    assert!(
        seed_update_json["assignment"]["neighbors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["peer_id"] == json!("mesh-peer"))
    );

    // 3. Emit 2 signed origin chunks -> delivered as binary frames ONLY to Tier-0 Seed peer
    let (emit_status, _, emit_body) = http_request(
        http_addr,
        Method::POST,
        "/api/streams/live/swarm/emit-test-chunk",
        &[("Content-Type", "application/json")],
        json!({ "payload_text": "e2e-signed-video-chunk", "count": 2 })
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(emit_status, StatusCode::OK);
    let emit_json: Value = serde_json::from_slice(&emit_body).unwrap();
    assert_eq!(emit_json["emitted"], 2);
    assert_eq!(emit_json["delivered_to_seeds"], 2);

    for expected_frame in 0..2u16 {
        let frame = tokio::time::timeout(Duration::from_secs(3), seed_ws.next())
            .await
            .expect("seed binary chunk timeout")
            .expect("seed ws stream")
            .expect("seed ws frame ok");
        let bin = match frame {
            WsMessage::Binary(b) => b,
            other => panic!("expected binary SwarmControl::Chunk on Seed, got {other:?}"),
        };
        let ctrl = SwarmControl::decode(&bin).expect("decode SwarmControl");
        let SwarmControl::Chunk(chunk) = ctrl else {
            panic!("expected SwarmControl::Chunk");
        };
        assert_eq!(chunk.header.chunk_id.gop_seq, 1);
        assert_eq!(chunk.header.chunk_id.frame_idx, expected_frame);
        verifier
            .verify(&chunk)
            .expect("Ed25519 signature must verify");

        // Verify fail-closed on a single flipped payload bit
        let mut tampered = chunk.clone();
        tampered.payload[0] ^= 0x01;
        assert_eq!(
            verifier.verify(&tampered),
            Err(SwarmError::InvalidSignature)
        );
    }

    // Mesh peer must NOT receive binary origin chunks over /ws/swarm/live
    let mesh_origin_push = tokio::time::timeout(Duration::from_millis(200), mesh_ws.next()).await;
    assert!(
        mesh_origin_push.is_err(),
        "Tier-1 Mesh peer must not receive server origin chunk pushes"
    );

    // Deadline-based origin fallback HTTP endpoint serves the cached signed chunk
    let (fb_status, _, fb_bytes) = http_request(
        http_addr,
        Method::GET,
        "/api/streams/live/swarm/chunk/1/0",
        &[],
        vec![],
    )
    .await;
    assert_eq!(fb_status, StatusCode::OK);
    let SwarmControl::Chunk(fb_chunk) = SwarmControl::decode(&fb_bytes).expect("decode fallback")
    else {
        panic!("expected SwarmControl::Chunk from origin fallback");
    };
    verifier
        .verify(&fb_chunk)
        .expect("origin fallback chunk must verify");

    // 4. Relay WebRTC SDP offer / answer / ICE candidate JSON signals between Mesh and Seed
    let offer_sig = json!({
        "type": "signal",
        "to": "seed-peer",
        "payload": { "sdp": { "type": "offer", "sdp": "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" } }
    });
    mesh_ws
        .send(WsMessage::Text(offer_sig.to_string().into()))
        .await
        .expect("send offer signal");

    let relayed_offer = tokio::time::timeout(Duration::from_secs(3), seed_ws.next())
        .await
        .expect("relayed offer timeout")
        .unwrap()
        .unwrap();
    let relayed_offer_json: Value = match relayed_offer {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected relayed offer text, got {other:?}"),
    };
    assert_eq!(relayed_offer_json["type"], "signal");
    assert_eq!(relayed_offer_json["from"], "mesh-peer");
    assert_eq!(relayed_offer_json["payload"]["sdp"]["type"], "offer");

    let answer_sig = json!({
        "type": "signal",
        "to": "mesh-peer",
        "payload": { "sdp": { "type": "answer", "sdp": "v=0\r\na=setup:active\r\n" } }
    });
    let ice_sig = json!({
        "type": "signal",
        "to": "mesh-peer",
        "payload": { "candidate": { "candidate": "candidate:1 1 udp 2122260223 127.0.0.1 54321 typ host" } }
    });
    seed_ws
        .send(WsMessage::Text(answer_sig.to_string().into()))
        .await
        .expect("send answer signal");
    seed_ws
        .send(WsMessage::Text(ice_sig.to_string().into()))
        .await
        .expect("send ice signal");

    let relayed_answer = tokio::time::timeout(Duration::from_secs(3), mesh_ws.next())
        .await
        .expect("relayed answer timeout")
        .unwrap()
        .unwrap();
    let relayed_answer_json: Value = match relayed_answer {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected relayed answer text, got {other:?}"),
    };
    assert_eq!(relayed_answer_json["from"], "seed-peer");
    assert_eq!(relayed_answer_json["payload"]["sdp"]["type"], "answer");

    let relayed_ice = tokio::time::timeout(Duration::from_secs(3), mesh_ws.next())
        .await
        .expect("relayed ice timeout")
        .unwrap()
        .unwrap();
    let relayed_ice_json: Value = match relayed_ice {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected relayed ice text, got {other:?}"),
    };
    assert_eq!(relayed_ice_json["from"], "seed-peer");
    assert!(
        relayed_ice_json["payload"]["candidate"]["candidate"]
            .as_str()
            .unwrap()
            .contains("127.0.0.1")
    );

    // 5. Submit heartbeats with real P2P chunk stats & verify /api/metrics + anti-leech points
    let (hb1, _, _) = http_request(
        http_addr,
        Method::POST,
        "/api/streams/live/swarm/heartbeat",
        &[("Content-Type", "application/json")],
        json!({
            "peer_id": "seed-peer",
            "user_id": "alice",
            "rtt_ms": 12,
            "upload_kbps": 25000,
            "stats": {
                "rtt_ms": 12,
                "upload_kbps": 25000,
                "p2p_chunks_rx": 0,
                "origin_chunks_rx": 20,
                "p2p_chunks_tx": 80,
                "dropped_invalid": 0
            }
        })
        .to_string()
        .into_bytes(),
    )
    .await;
    assert_eq!(hb1, StatusCode::OK);

    let (hb2, _, _) = http_request(
        http_addr,
        Method::POST,
        "/api/streams/live/swarm/heartbeat",
        &[("Content-Type", "application/json")],
        json!({
            "peer_id": "mesh-peer",
            "user_id": "bob",
            "rtt_ms": 18,
            "upload_kbps": 12000,
            "stats": {
                "rtt_ms": 18,
                "upload_kbps": 12000,
                "p2p_chunks_rx": 80,
                "origin_chunks_rx": 0,
                "p2p_chunks_tx": 0,
                "dropped_invalid": 0
            }
        })
        .to_string()
        .into_bytes(),
    )
    .await;
    assert_eq!(hb2, StatusCode::OK);

    let (m_status, _, m_bytes) =
        http_request(http_addr, Method::GET, "/api/metrics", &[], vec![]).await;
    assert_eq!(m_status, StatusCode::OK);
    let m_json: Value = serde_json::from_slice(&m_bytes).unwrap();
    assert_eq!(m_json["swarm"]["active_peers"], 2);
    assert_eq!(m_json["swarm"]["seed_peers"], 1);
    assert!(
        (m_json["p2p_offload_ratio"].as_f64().unwrap() - 0.8).abs() < 1e-6,
        "expected 0.8 P2P offload ratio, got {}",
        m_json["p2p_offload_ratio"]
    );

    // Verify anti-leech Channel Points: alice (80 tx -> +10 base + 8 bonus = 18) > bob (0 tx -> +10 base)
    let (mut alice_chat, _) = tokio_tungstenite::connect_async(&format!(
        "ws://{http_addr}/ws/chat/live?user_id=alice&display_name=Alice"
    ))
    .await
    .expect("connect alice chat");
    let alice_snap: Value = match alice_chat.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected room snapshot, got {other:?}"),
    };
    let alice_points = alice_snap["your_points"].as_u64().unwrap();

    let (mut bob_chat, _) = tokio_tungstenite::connect_async(&format!(
        "ws://{http_addr}/ws/chat/live?user_id=bob&display_name=Bob"
    ))
    .await
    .expect("connect bob chat");
    let bob_snap: Value = match bob_chat.next().await.unwrap().unwrap() {
        WsMessage::Text(t) => serde_json::from_str(&t).unwrap(),
        other => panic!("expected room snapshot, got {other:?}"),
    };
    let bob_points = bob_snap["your_points"].as_u64().unwrap();

    assert_eq!(
        alice_points, 18,
        "seeding peer alice should earn 10 base + 8 P2P upload bonus points"
    );
    assert_eq!(
        bob_points, 10,
        "non-uploading peer bob should earn only 10 base watch points"
    );
    assert!(alice_points > bob_points);

    // Verify PointsUpdated from alice's heartbeat is sent ONLY to alice (NOT broadcast to bob!)
    let (hb3, _, _) = http_request(
        http_addr,
        Method::POST,
        "/api/streams/live/swarm/heartbeat",
        &[("Content-Type", "application/json")],
        json!({
            "peer_id": "seed-peer",
            "user_id": "alice",
            "rtt_ms": 12,
            "upload_kbps": 25000,
            "stats": {
                "rtt_ms": 12,
                "upload_kbps": 25000,
                "p2p_chunks_rx": 0,
                "origin_chunks_rx": 25,
                "p2p_chunks_tx": 100,
                "dropped_invalid": 0
            }
        })
        .to_string()
        .into_bytes(),
    )
    .await;
    assert_eq!(hb3, StatusCode::OK);

    let mut alice_got_points = false;
    for _ in 0..5 {
        if let Ok(Some(Ok(WsMessage::Text(t)))) =
            tokio::time::timeout(Duration::from_millis(400), alice_chat.next()).await
        {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == "points_updated" && v["user_id"] == "alice" {
                alice_got_points = true;
                break;
            }
        }
    }
    assert!(
        alice_got_points,
        "alice must receive her own targeted points_updated event"
    );

    let mut bob_leaked_alice_points = false;
    while let Ok(Some(Ok(WsMessage::Text(t)))) =
        tokio::time::timeout(Duration::from_millis(150), bob_chat.next()).await
    {
        let v: Value = serde_json::from_str(&t).unwrap();
        if v["type"] == "points_updated" && v["user_id"] == "alice" {
            bob_leaked_alice_points = true;
            break;
        }
    }
    assert!(
        !bob_leaked_alice_points,
        "bob must NOT receive alice's points_updated event (no O(N^2) broadcast)"
    );

    let _ = seed_ws.close(None).await;
    let _ = mesh_ws.close(None).await;
    server_handle.abort();
}
