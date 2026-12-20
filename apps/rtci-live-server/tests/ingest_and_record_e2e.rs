//! Real end-to-end integration tests for Section D (`rtci-ingest` + `rtci-record`):
//! 1. Real TCP RTMP 1.0 handshake + publish (`connect` -> `createStream` -> `publish` + H.264 FLV
//!    video tags + Enhanced-RTMP Opus audio tags) into `rtci-live-server`, verifying wrong stream
//!    key rejection, `/health` & `/api/channel` live protocol tracking (`RTMP`), DVR buffering,
//!    and Ed25519-signed `rtci-swarm` chunk emission.
//! 2. Real UDP SRT handshake (Induction -> Conclusion with `SRT_CMD_SID`) + 188-byte MPEG-TS
//!    PAT/PMT/PES H.264 ingest into `rtci-live-server`, verifying wrong stream key rejection,
//!    `/health` & `/api/channel` live protocol tracking (`SRT`), and DVR buffering.
//! 3. Real `rtci-record` WebM & fMP4 clip export via `POST /api/clips`, `GET /api/clips`,
//!    `GET /api/dvr/status`, and `GET /api/clips/{id}/download?format=webm|fmp4`, verifying valid
//!    EBML header (`0x1A 0x45 0xDF 0xA3`) and ISO BMFF boxes (`ftyp`, `moov`, `moof`, `mdat`),
//!    as well as chat WebSocket `create_clip` integration and studio UI ingest URLs.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes as HyperBytes;
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode, header};
use hyper_util::rt::TokioIo;
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_ingest::mpegts::{STREAM_TYPE_H264, TS_PACKET_SIZE};
use rtci_ingest::rtmp::{
    Amf0Value, DEFAULT_CHUNK_SIZE, HANDSHAKE_BLOCK_SIZE, RTMP_VERSION, encode_amf0,
};
use rtci_ingest::srt::{
    SRT_CMD_SID, SRT_CTRL_ACK, SRT_CTRL_HANDSHAKE, SRT_CTRL_SHUTDOWN,
    SRT_HANDSHAKE_TYPE_CONCLUSION, SRT_HANDSHAKE_TYPE_INDUCTION, SRT_MAGIC, SrtControlPacket,
    SrtDataPacket, SrtHandshake, SrtHandshakeExtension, SrtPacket, encode_srt_stream_id,
};
use rtci_live_server::{AppState, ServerConfig, build_router};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message as WsMessage;

struct RunningServer {
    http_addr: SocketAddr,
    rtmp_addr: SocketAddr,
    srt_addr: SocketAddr,
    state: AppState,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_ingest_server() -> RunningServer {
    let config = ServerConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        udp_addr: "127.0.0.1:0".parse().unwrap(),
        dc_udp_addr: "127.0.0.1:0".parse().unwrap(),
        rtmp_addr: Some("127.0.0.1:0".parse().unwrap()),
        srt_addr: Some("127.0.0.1:0".parse().unwrap()),
        channel: "live".to_owned(),
        stream_key: "secret-ingest-key".to_owned(),
        admin_token: "secret-admin-token".to_owned(),
        title: "Ingest & DVR E2E Stream".to_owned(),
        category: "Broadcast".to_owned(),
        ice_servers: Vec::new(),
        max_seed_peers: 2,
    };
    let (state, driver, dc_socket) = AppState::initialize(config).await.expect("init state");
    let rtmp_addr = state.rtmp_addr.expect("bound rtmp addr");
    let srt_addr = state.srt_addr.expect("bound srt addr");
    state.spawn_background_tasks(driver, dc_socket);

    let router = build_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let http_addr = listener.local_addr().expect("http local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    RunningServer {
        http_addr,
        rtmp_addr,
        srt_addr,
        state,
        handle,
    }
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

async fn get_json(addr: SocketAddr, path: &str) -> Value {
    let (status, _, body) = http_request(addr, Method::GET, path, &[], Vec::new()).await;
    assert_eq!(status, StatusCode::OK, "GET {path} failed");
    serde_json::from_slice(&body).expect("valid JSON")
}

/// Encodes an RTMP message into FMT 0 + FMT 3 chunks using the default 128-byte chunk size.
fn encode_rtmp_message(
    csid: u8,
    timestamp_ms: u32,
    type_id: u8,
    stream_id: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = BytesMut::new();
    let msg_len = payload.len() as u32;
    let first_chunk_len = payload.len().min(DEFAULT_CHUNK_SIZE);

    // FMT 0 header
    out.put_u8(csid & 0x3F);
    out.put_u8(((timestamp_ms >> 16) & 0xFF) as u8);
    out.put_u8(((timestamp_ms >> 8) & 0xFF) as u8);
    out.put_u8((timestamp_ms & 0xFF) as u8);
    out.put_u8(((msg_len >> 16) & 0xFF) as u8);
    out.put_u8(((msg_len >> 8) & 0xFF) as u8);
    out.put_u8((msg_len & 0xFF) as u8);
    out.put_u8(type_id);
    out.extend_from_slice(&stream_id.to_le_bytes());
    out.extend_from_slice(&payload[..first_chunk_len]);

    let mut offset = first_chunk_len;
    while offset < payload.len() {
        let end = (offset + DEFAULT_CHUNK_SIZE).min(payload.len());
        // FMT 3 continuation header
        out.put_u8(0xC0 | (csid & 0x3F));
        out.extend_from_slice(&payload[offset..end]);
        offset = end;
    }

    out.to_vec()
}

fn encode_amf0_cmd(values: &[Amf0Value]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    for v in values {
        encode_amf0(v, &mut buf);
    }
    buf.to_vec()
}

/// Performs RTMP C0/C1 <-> S0/S1/S2 -> C2 handshake over TCP.
async fn rtmp_client_handshake(stream: &mut TcpStream) {
    let mut c0c1 = vec![0u8; 1 + HANDSHAKE_BLOCK_SIZE];
    c0c1[0] = RTMP_VERSION;
    for (i, b) in c0c1[9..].iter_mut().enumerate() {
        *b = (i & 0xFF) as u8;
    }
    stream.write_all(&c0c1).await.expect("write C0C1");

    let mut s0s1s2 = vec![0u8; 1 + HANDSHAKE_BLOCK_SIZE * 2];
    stream.read_exact(&mut s0s1s2).await.expect("read S0S1S2");
    assert_eq!(s0s1s2[0], RTMP_VERSION);

    // Send C2 echoing S1.
    stream
        .write_all(&s0s1s2[1..1 + HANDSHAKE_BLOCK_SIZE])
        .await
        .expect("write C2");
}

/// Sends `connect`, `createStream`, and `publish` AMF0 commands.
async fn rtmp_client_publish(stream: &mut TcpStream, app: &str, stream_key: &str) {
    let connect_body = encode_amf0_cmd(&[
        Amf0Value::String("connect".into()),
        Amf0Value::Number(1.0),
        Amf0Value::Object(vec![("app".into(), Amf0Value::String(app.into()))]),
    ]);
    stream
        .write_all(&encode_rtmp_message(3, 0, 20, 0, &connect_body))
        .await
        .expect("write connect");

    let create_body = encode_amf0_cmd(&[
        Amf0Value::String("createStream".into()),
        Amf0Value::Number(2.0),
        Amf0Value::Null,
    ]);
    stream
        .write_all(&encode_rtmp_message(3, 0, 20, 0, &create_body))
        .await
        .expect("write createStream");

    let publish_body = encode_amf0_cmd(&[
        Amf0Value::String("publish".into()),
        Amf0Value::Number(3.0),
        Amf0Value::Null,
        Amf0Value::String(stream_key.into()),
        Amf0Value::String("live".into()),
    ]);
    stream
        .write_all(&encode_rtmp_message(4, 0, 20, 1, &publish_body))
        .await
        .expect("write publish");
}

/// Builds a minimal FLV AVC sequence header carrying SPS + PPS (`AVCDecoderConfigurationRecord`).
fn build_flv_avcc_sequence_header() -> Vec<u8> {
    let sps = [0x67, 0x42, 0xC0, 0x1F, 0xDA, 0x05, 0x07, 0xE4];
    let pps = [0x68, 0xCE, 0x3C, 0x80];
    let mut tag = Vec::new();
    // FrameType=1 (keyframe), CodecID=7 (AVC), AVCPacketType=0 (sequence header), CTS=0
    tag.extend_from_slice(&[0x17, 0x00, 0x00, 0x00, 0x00]);
    // AVCDecoderConfigurationRecord
    tag.extend_from_slice(&[
        0x01, // configurationVersion
        sps[1], sps[2], sps[3], // profile/compat/level
        0xFF,   // 4-byte NALU length size
        0xE1,   // 1 SPS
    ]);
    tag.extend_from_slice(&(sps.len() as u16).to_be_bytes());
    tag.extend_from_slice(&sps);
    tag.push(1); // 1 PPS
    tag.extend_from_slice(&(pps.len() as u16).to_be_bytes());
    tag.extend_from_slice(&pps);
    tag
}

/// Builds a FLV AVC NALU tag (keyframe IDR or inter-frame slice).
fn build_flv_avcc_nalu_tag(is_keyframe: bool, nalu: &[u8]) -> Vec<u8> {
    let mut tag = Vec::with_capacity(9 + nalu.len());
    tag.push(if is_keyframe { 0x17 } else { 0x27 });
    tag.push(0x01); // AVCPacketType = NALU
    tag.extend_from_slice(&[0x00, 0x00, 0x00]); // CTS = 0
    tag.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
    tag.extend_from_slice(nalu);
    tag
}

/// Builds an Enhanced-RTMP Opus audio tag (`soundFormat=9`, `packetType=1`, FourCC `"Opus"`).
fn build_flv_enhanced_opus_tag(opus_frame: &[u8]) -> Vec<u8> {
    let mut tag = Vec::with_capacity(5 + opus_frame.len());
    tag.push((9 << 4) | 1); // soundFormat=9 (ExHeader), packetType=1 (CodedFrames)
    tag.extend_from_slice(b"Opus");
    tag.extend_from_slice(opus_frame);
    tag
}

// --- Minimal 188-byte MPEG-TS packet builders for SRT E2E testing ---

fn build_ts_packet(pid: u16, pusi: bool, cc: u8, payload: &[u8]) -> [u8; TS_PACKET_SIZE] {
    let mut pkt = [0xFFu8; TS_PACKET_SIZE];
    pkt[0] = 0x47;
    pkt[1] = (if pusi { 0x40 } else { 0x00 }) | (((pid >> 8) as u8) & 0x1F);
    pkt[2] = (pid & 0xFF) as u8;
    pkt[3] = 0x10 | (cc & 0x0F); // payload only
    let copy_len = payload.len().min(TS_PACKET_SIZE - 4);
    pkt[4..4 + copy_len].copy_from_slice(&payload[..copy_len]);
    pkt
}

fn build_pat_packet(pmt_pid: u16) -> [u8; TS_PACKET_SIZE] {
    let sec = [
        0x00, // pointer_field
        0x00, // table_id = PAT
        0xB0,
        13, // section_length = 13
        0x00,
        0x01,
        0xC1,
        0x00,
        0x00, // tsid, ver, sec, last
        0x00,
        0x01, // program_number = 1
        0xE0 | (((pmt_pid >> 8) as u8) & 0x1F),
        (pmt_pid & 0xFF) as u8,
        0x00,
        0x00,
        0x00,
        0x00, // CRC placeholder
    ];
    build_ts_packet(0x0000, true, 0, &sec)
}

fn build_pmt_packet(pmt_pid: u16, video_pid: u16) -> [u8; TS_PACKET_SIZE] {
    let body = [
        STREAM_TYPE_H264,
        0xE0 | (((video_pid >> 8) as u8) & 0x1F),
        (video_pid & 0xFF) as u8,
        0xF0,
        0x00,
    ];
    let section_len = (9 + body.len() + 4) as u16;
    let mut sec = vec![
        0x00, // pointer_field
        0x02, // table_id = PMT
        0xB0 | (((section_len >> 8) as u8) & 0x0F),
        (section_len & 0xFF) as u8,
    ];
    sec.extend_from_slice(&[0x00, 0x01, 0xC1, 0x00, 0x00]);
    sec.push(0xE0 | (((video_pid >> 8) as u8) & 0x1F));
    sec.push((video_pid & 0xFF) as u8);
    sec.extend_from_slice(&[0xF0, 0x00]);
    sec.extend_from_slice(&body);
    sec.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    build_ts_packet(pmt_pid, true, 0, &sec)
}

fn encode_pes_pts(pts: u64) -> [u8; 5] {
    let mut b = [0u8; 5];
    b[0] = (0b0010 << 4) | ((((pts >> 30) & 0x07) as u8) << 1) | 0x01;
    b[1] = ((pts >> 22) & 0xFF) as u8;
    b[2] = ((((pts >> 15) & 0x7F) as u8) << 1) | 0x01;
    b[3] = ((pts >> 7) & 0xFF) as u8;
    b[4] = (((pts & 0x7F) as u8) << 1) | 0x01;
    b
}

fn build_pes_ts_packets(pid: u16, pts: u64, es_payload: &[u8], cc_start: u8) -> Vec<u8> {
    let mut pes = Vec::new();
    pes.extend_from_slice(&[0x00, 0x00, 0x01, 0xE0]); // video stream_id
    pes.extend_from_slice(&[0x00, 0x00]); // unbounded PES length
    pes.push(0x80);
    pes.push(0x80); // PTS only
    pes.push(5);
    pes.extend_from_slice(&encode_pes_pts(pts));
    pes.extend_from_slice(es_payload);

    let mut out = Vec::new();
    for (idx, chunk) in pes.chunks(TS_PACKET_SIZE - 4).enumerate() {
        let pkt = build_ts_packet(
            pid,
            idx == 0,
            cc_start.wrapping_add(idx as u8) & 0x0F,
            chunk,
        );
        out.extend_from_slice(&pkt);
    }
    out
}

fn assert_valid_webm(bytes: &[u8]) {
    assert!(
        bytes.len() > 64,
        "WebM clip unexpectedly small: {}",
        bytes.len()
    );
    assert_eq!(
        &bytes[0..4],
        &[0x1A, 0x45, 0xDF, 0xA3],
        "missing EBML magic header"
    );
    assert!(
        bytes.windows(4).any(|w| w == b"webm"),
        "missing 'webm' DocType"
    );
    // Cluster ID 0x1F43B675
    assert!(
        bytes.windows(4).any(|w| w == [0x1F, 0x43, 0xB6, 0x75]),
        "missing Matroska Cluster element"
    );
}

fn assert_valid_fmp4(bytes: &[u8]) {
    assert!(
        bytes.len() > 128,
        "fMP4 clip unexpectedly small: {}",
        bytes.len()
    );
    assert_eq!(&bytes[4..8], b"ftyp", "missing leading ftyp box");
    assert!(bytes.windows(4).any(|w| w == b"moov"), "missing moov box");
    assert!(bytes.windows(4).any(|w| w == b"moof"), "missing moof box");
    assert!(bytes.windows(4).any(|w| w == b"mdat"), "missing mdat box");
}

fn make_whep_offer_sdp() -> String {
    let now = std::time::Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(now)
        .unwrap();
    let mut recv_only = RTCRtpTransceiverInit::default();
    recv_only.direction = RTCRtpTransceiverDirection::Recvonly;
    pc.add_transceiver_from_kind(RtpCodecKind::Video, Some(recv_only.clone()))
        .unwrap();
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(recv_only))
        .unwrap();
    let offer = pc.create_offer(None).unwrap();
    pc.set_local_description(now, offer).unwrap();
    pc.local_description().unwrap().sdp
}

#[tokio::test]
async fn rtmp_ingest_auth_media_dvr_and_clip_download_e2e() {
    let server = spawn_ingest_server().await;

    // 1. Wrong RTMP stream key must be rejected cleanly and NOT go live or touch DVR.
    {
        let mut bad_conn = TcpStream::connect(server.rtmp_addr)
            .await
            .expect("connect rtmp");
        rtmp_client_handshake(&mut bad_conn).await;
        rtmp_client_publish(&mut bad_conn, "live", "wrong-stream-key").await;

        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), bad_conn.read_to_end(&mut resp)).await;
        assert!(
            resp.windows(b"NetStream.Publish.BadName".len())
                .any(|w| w == b"NetStream.Publish.BadName"),
            "expected NetStream.Publish.BadName rejection"
        );
        assert!(
            !resp
                .windows(b"NetStream.Publish.Start".len())
                .any(|w| w == b"NetStream.Publish.Start"),
            "invalid key must never receive Publish.Start"
        );
    }

    let health_after_bad = get_json(server.http_addr, "/health").await;
    assert_eq!(health_after_bad["is_live"], false);
    assert!(health_after_bad["ingest_protocol"].is_null());

    let ch_after_bad = get_json(server.http_addr, "/api/channel").await;
    assert_eq!(ch_after_bad["ingest_stats"]["rtmp_rejected_auth"], 1);
    assert_eq!(ch_after_bad["dvr"]["total_video_frames"], 0);

    // 2. Valid RTMP stream key publishes live H.264 + Opus media into DVR and swarm.
    let mut conn = TcpStream::connect(server.rtmp_addr)
        .await
        .expect("connect rtmp");
    rtmp_client_handshake(&mut conn).await;
    rtmp_client_publish(&mut conn, "live", "secret-ingest-key").await;

    // Wait for NetStream.Publish.Start response.
    let mut server_reply = Vec::new();
    let mut tmp = [0u8; 4096];
    for _ in 0..10 {
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(500), conn.read(&mut tmp)).await
        {
            if n == 0 {
                break;
            }
            server_reply.extend_from_slice(&tmp[..n]);
            if server_reply
                .windows(b"NetStream.Publish.Start".len())
                .any(|w| w == b"NetStream.Publish.Start")
            {
                break;
            }
        }
    }
    assert!(
        server_reply
            .windows(b"NetStream.Publish.Start".len())
            .any(|w| w == b"NetStream.Publish.Start"),
        "expected NetStream.Publish.Start for valid stream key"
    );

    // Send FLV AVC sequence header + IDR keyframe + 2 delta frames + Opus audio frames.
    let seq_hdr = build_flv_avcc_sequence_header();
    conn.write_all(&encode_rtmp_message(6, 0, 9, 1, &seq_hdr))
        .await
        .expect("write seq hdr");

    let idr = [0x65, 0x88, 0x84, 0x21, 0xAA, 0xBB, 0xCC, 0xDD];
    let delta1 = [0x41, 0x9A, 0x01, 0x11, 0x22, 0x33];
    let delta2 = [0x41, 0x9A, 0x02, 0x44, 0x55, 0x66];
    let opus = [0xF8, 0xFF, 0xFE, 0x01, 0x02, 0x03];

    conn.write_all(&encode_rtmp_message(
        6,
        100,
        9,
        1,
        &build_flv_avcc_nalu_tag(true, &idr),
    ))
    .await
    .expect("write idr");
    conn.write_all(&encode_rtmp_message(
        7,
        100,
        8,
        1,
        &build_flv_enhanced_opus_tag(&opus),
    ))
    .await
    .expect("write opus 1");
    conn.write_all(&encode_rtmp_message(
        6,
        133,
        9,
        1,
        &build_flv_avcc_nalu_tag(false, &delta1),
    ))
    .await
    .expect("write delta1");
    conn.write_all(&encode_rtmp_message(
        7,
        120,
        8,
        1,
        &build_flv_enhanced_opus_tag(&opus),
    ))
    .await
    .expect("write opus 2");
    conn.write_all(&encode_rtmp_message(
        6,
        166,
        9,
        1,
        &build_flv_avcc_nalu_tag(false, &delta2),
    ))
    .await
    .expect("write delta2");

    // Poll until DVR records the ingested RTMP video + audio frames.
    let mut dvr_status = Value::Null;
    for _ in 0..30 {
        dvr_status = get_json(server.http_addr, "/api/dvr/status").await;
        if dvr_status["total_video_frames"].as_u64().unwrap_or(0) >= 3
            && dvr_status["total_audio_frames"].as_u64().unwrap_or(0) >= 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(dvr_status["recording"], true);
    assert!(
        dvr_status["total_video_frames"].as_u64().unwrap() >= 3,
        "expected >= 3 RTMP video packets in DVR: {dvr_status}"
    );
    assert!(
        dvr_status["total_audio_frames"].as_u64().unwrap() >= 2,
        "expected >= 2 RTMP audio packets in DVR: {dvr_status}"
    );
    assert_eq!(dvr_status["video_codec"], "H264");
    assert_eq!(dvr_status["audio_codec"], "Opus");

    // Verify /health and /api/channel reflect live RTMP ingest & swarm chunk emission.
    let health = get_json(server.http_addr, "/health").await;
    assert_eq!(health["is_live"], true);
    assert_eq!(health["ingest_protocol"], "RTMP");
    assert!(health["dvr_buffered_frames"].as_u64().unwrap() >= 5);

    let channel = get_json(server.http_addr, "/api/channel").await;
    assert_eq!(channel["ingest_protocol"], "RTMP");
    assert_eq!(channel["rtmp_addr"], server.rtmp_addr.to_string());
    assert_eq!(channel["srt_addr"], server.srt_addr.to_string());
    let rtmp_pkts = channel["ingest_stats"]["rtmp_packets_received"]
        .as_u64()
        .unwrap();
    let swarm_chunks = channel["ingest_stats"]["swarm_chunks_emitted"]
        .as_u64()
        .unwrap();
    assert!(
        swarm_chunks >= 1 && swarm_chunks < rtmp_pkts,
        "expected GOP/chunk-batched signing (1 <= chunks < packets), got chunks={swarm_chunks}, pkts={rtmp_pkts}"
    );

    // WHEP viewers must be able to subscribe to an active RTMP stream without getting 409 NotLive!
    let (whep_status, _, whep_answer) = http_request(
        server.http_addr,
        Method::POST,
        "/whep/live",
        &[("content-type", "application/sdp")],
        make_whep_offer_sdp().into_bytes(),
    )
    .await;
    assert_eq!(
        whep_status,
        StatusCode::CREATED,
        "WHEP subscribe during RTMP ingest must return 201 Created, not 409 NotLive"
    );
    assert!(
        std::str::from_utf8(&whep_answer)
            .unwrap()
            .starts_with("v=0")
    );

    // 3. Create a clip via POST /api/clips and verify real WebM & fMP4 downloads!
    let (clip_status, _, clip_body) = http_request(
        server.http_addr,
        Method::POST,
        "/api/clips",
        &[("content-type", "application/json")],
        serde_json::json!({
            "title": "RTMP Clutch Moment",
            "duration_secs": 30,
            "user_id": "viewer-rtmp"
        })
        .to_string()
        .into_bytes(),
    )
    .await;
    assert_eq!(clip_status, StatusCode::CREATED);
    let clip_json: Value = serde_json::from_slice(&clip_body).unwrap();
    let clip_id = clip_json["id"].as_u64().unwrap();
    assert_eq!(clip_json["format"], "webm");
    assert!(clip_json["size_bytes"].as_u64().unwrap() > 64);
    assert!(clip_json["fmp4_size_bytes"].as_u64().unwrap() > 128);
    assert_eq!(
        clip_json["download_url"],
        format!("/api/clips/{clip_id}/download?format=webm")
    );

    // Verify GET /api/clips lists our clip.
    let clips_list = get_json(server.http_addr, "/api/clips").await;
    assert_eq!(clips_list["count"], 1);
    assert_eq!(clips_list["clips"][0]["id"], clip_id);

    // Download WebM clip and verify valid EBML magic + headers.
    let (webm_status, webm_headers, webm_bytes) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=webm"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(webm_status, StatusCode::OK);
    assert_eq!(
        webm_headers.get(header::CONTENT_TYPE).unwrap(),
        "video/webm"
    );
    assert!(
        webm_headers
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_valid_webm(&webm_bytes);

    // Download fMP4 clip and verify ftyp + moov + moof + mdat boxes + headers.
    let (mp4_status, mp4_headers, mp4_bytes) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=fmp4"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(mp4_status, StatusCode::OK);
    assert_eq!(mp4_headers.get(header::CONTENT_TYPE).unwrap(), "video/mp4");
    assert!(
        mp4_headers
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_valid_fmp4(&mp4_bytes);

    // Disconnect RTMP publisher -> stream goes offline.
    drop(conn);
    let mut offline = false;
    for _ in 0..30 {
        let h = get_json(server.http_addr, "/health").await;
        if h["is_live"] == false && h["ingest_protocol"].is_null() {
            offline = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        offline,
        "expected /health to transition offline after RTMP disconnect"
    );
}

#[tokio::test]
async fn srt_mpegts_ingest_and_clip_export_e2e() {
    let server = spawn_ingest_server().await;

    // 1. Wrong SRT stream key is rejected during Conclusion handshake.
    {
        let bad_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind bad udp");
        let caller_id = 0x1010_2020;
        let ind = SrtPacket::Control(SrtControlPacket {
            control_type: SRT_CTRL_HANDSHAKE,
            subtype: 0,
            type_specific_info: 0,
            timestamp: 10,
            dest_socket_id: 0,
            cif: SrtHandshake {
                version: 4,
                encryption_field: 0,
                extension_field: 0x0002,
                initial_packet_seq_num: 100,
                max_transmission_unit: 1500,
                max_flow_window_size: 8192,
                handshake_type: SRT_HANDSHAKE_TYPE_INDUCTION,
                srt_socket_id: caller_id,
                syn_cookie: 0,
                peer_ip: [0; 16],
                extensions: Vec::new(),
            }
            .serialize(),
        });
        bad_sock
            .send_to(&ind.serialize(), server.srt_addr)
            .await
            .expect("send induction");

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), bad_sock.recv_from(&mut buf))
            .await
            .expect("induction timeout")
            .expect("recv induction resp");
        let SrtPacket::Control(ind_resp) = SrtPacket::parse(&buf[..n]).unwrap() else {
            panic!("expected control induction resp");
        };
        let ind_hs = SrtHandshake::parse(&ind_resp.cif).unwrap();
        assert_eq!(ind_hs.extension_field, SRT_MAGIC);

        let bad_conc = SrtPacket::Control(SrtControlPacket {
            control_type: SRT_CTRL_HANDSHAKE,
            subtype: 0,
            type_specific_info: 0,
            timestamp: 20,
            dest_socket_id: ind_hs.srt_socket_id,
            cif: SrtHandshake {
                version: 5,
                encryption_field: 0,
                extension_field: 0x0005,
                initial_packet_seq_num: 100,
                max_transmission_unit: 1500,
                max_flow_window_size: 8192,
                handshake_type: SRT_HANDSHAKE_TYPE_CONCLUSION,
                srt_socket_id: caller_id,
                syn_cookie: ind_hs.syn_cookie,
                peer_ip: [0; 16],
                extensions: vec![SrtHandshakeExtension {
                    ext_type: SRT_CMD_SID,
                    data: encode_srt_stream_id("#!::r=live/bad-srt-key,m=publish"),
                }],
            }
            .serialize(),
        });
        bad_sock
            .send_to(&bad_conc.serialize(), server.srt_addr)
            .await
            .expect("send bad conclusion");

        // No Conclusion response should arrive for invalid key.
        assert!(
            tokio::time::timeout(Duration::from_millis(150), bad_sock.recv_from(&mut buf))
                .await
                .is_err(),
            "rejected SRT caller must not receive Conclusion response"
        );
    }

    let ch_bad = get_json(server.http_addr, "/api/channel").await;
    assert_eq!(ch_bad["ingest_stats"]["srt_rejected_auth"], 1);
    assert_eq!(
        get_json(server.http_addr, "/health").await["is_live"],
        false
    );

    // 2. Valid SRT handshake + 188-byte MPEG-TS PAT/PMT/PES H.264 stream.
    let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind srt udp");
    let caller_id = 0xAABB_CCDD;
    let initial_seq = 500u32;

    let induction = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_HANDSHAKE,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 100,
        dest_socket_id: 0,
        cif: SrtHandshake {
            version: 4,
            encryption_field: 0,
            extension_field: 0x0002,
            initial_packet_seq_num: initial_seq,
            max_transmission_unit: 1500,
            max_flow_window_size: 8192,
            handshake_type: SRT_HANDSHAKE_TYPE_INDUCTION,
            srt_socket_id: caller_id,
            syn_cookie: 0,
            peer_ip: [0; 16],
            extensions: Vec::new(),
        }
        .serialize(),
    });
    sock.send_to(&induction.serialize(), server.srt_addr)
        .await
        .expect("send induction");

    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("ind resp timeout")
        .expect("recv ind resp");
    let SrtPacket::Control(ind_ctrl) = SrtPacket::parse(&buf[..n]).unwrap() else {
        panic!("expected control");
    };
    let ind_hs = SrtHandshake::parse(&ind_ctrl.cif).unwrap();
    let listener_socket_id = ind_hs.srt_socket_id;

    let sid = "#!::r=live/secret-ingest-key,m=publish";
    let conclusion = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_HANDSHAKE,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 200,
        dest_socket_id: listener_socket_id,
        cif: SrtHandshake {
            version: 5,
            encryption_field: 0,
            extension_field: 0x0005,
            initial_packet_seq_num: initial_seq,
            max_transmission_unit: 1500,
            max_flow_window_size: 8192,
            handshake_type: SRT_HANDSHAKE_TYPE_CONCLUSION,
            srt_socket_id: caller_id,
            syn_cookie: ind_hs.syn_cookie,
            peer_ip: [0; 16],
            extensions: vec![SrtHandshakeExtension {
                ext_type: SRT_CMD_SID,
                data: encode_srt_stream_id(sid),
            }],
        }
        .serialize(),
    });
    sock.send_to(&conclusion.serialize(), server.srt_addr)
        .await
        .expect("send conclusion");

    let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("conc resp timeout")
        .expect("recv conc resp");
    let SrtPacket::Control(conc_ctrl) = SrtPacket::parse(&buf[..n]).unwrap() else {
        panic!("expected conclusion control");
    };
    let conc_hs = SrtHandshake::parse(&conc_ctrl.cif).unwrap();
    assert_eq!(conc_hs.handshake_type, SRT_HANDSHAKE_TYPE_CONCLUSION);

    // Send 188-byte MPEG-TS PAT + PMT + 2 H.264 PES frames (so frame 1 flushes immediately).
    let pmt_pid = 0x0100;
    let video_pid = 0x0101;
    let mut ts_init = Vec::new();
    ts_init.extend_from_slice(&build_pat_packet(pmt_pid));
    ts_init.extend_from_slice(&build_pmt_packet(pmt_pid, video_pid));

    let annex_b_idr = [
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F, // SPS
        0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21, 0x99, // IDR
    ];
    let annex_b_p = [0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x01, 0x22, 0x33];

    let ts_frame1 = build_pes_ts_packets(video_pid, 90_000, &annex_b_idr, 0);
    let ts_frame2 = build_pes_ts_packets(video_pid, 93_000, &annex_b_p, 1);

    for (idx, payload) in [ts_init, ts_frame1, ts_frame2].into_iter().enumerate() {
        let data_pkt = SrtPacket::Data(SrtDataPacket {
            sequence_number: initial_seq + idx as u32,
            position: 0b11,
            order: true,
            encryption: 0,
            retransmitted: false,
            message_number: (idx + 1) as u32,
            timestamp: 300 + idx as u32 * 33,
            dest_socket_id: listener_socket_id,
            payload: Bytes::from(payload),
        });
        sock.send_to(&data_pkt.serialize(), server.srt_addr)
            .await
            .expect("send srt data");

        // Receive ACK from listener.
        let (an, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("ack timeout")
            .expect("recv ack");
        let SrtPacket::Control(ack) = SrtPacket::parse(&buf[..an]).unwrap() else {
            panic!("expected ACK");
        };
        assert_eq!(ack.control_type, SRT_CTRL_ACK);
    }

    // Verify /health reports live SRT and DVR buffered real MPEG-TS H.264 packets!
    let health = get_json(server.http_addr, "/health").await;
    assert_eq!(health["is_live"], true);
    assert_eq!(health["ingest_protocol"], "SRT");

    let mut dvr = Value::Null;
    for _ in 0..30 {
        dvr = get_json(server.http_addr, "/api/dvr/status").await;
        if dvr["total_video_frames"].as_u64().unwrap_or(0) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(dvr["recording"], true);
    assert!(
        dvr["total_video_frames"].as_u64().unwrap() >= 1,
        "expected >= 1 reassembled H.264 Access Unit (SPS+PPS+IDR) from SRT MPEG-TS: {dvr}"
    );
    let srt_ch = get_json(server.http_addr, "/api/channel").await;
    assert!(
        srt_ch["ingest_stats"]["srt_packets_received"]
            .as_u64()
            .unwrap()
            >= 3,
        "expected >= 3 raw SRT H.264 RTP packets reassembled into Access Units"
    );

    // WHEP viewers must be able to subscribe to an active SRT stream without getting 409 NotLive!
    let (whep_status, _, whep_answer) = http_request(
        server.http_addr,
        Method::POST,
        "/whep/live",
        &[("content-type", "application/sdp")],
        make_whep_offer_sdp().into_bytes(),
    )
    .await;
    assert_eq!(
        whep_status,
        StatusCode::CREATED,
        "WHEP subscribe during SRT ingest must return 201 Created, not 409 NotLive"
    );
    assert!(
        std::str::from_utf8(&whep_answer)
            .unwrap()
            .starts_with("v=0")
    );

    // Export clip from the SRT DVR buffer and validate both WebM and fMP4.
    let (status, _, body) = http_request(
        server.http_addr,
        Method::POST,
        "/api/clips",
        &[("content-type", "application/json")],
        serde_json::json!({ "title": "SRT Highlight", "duration_secs": 15 })
            .to_string()
            .into_bytes(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let clip: Value = serde_json::from_slice(&body).unwrap();
    let clip_id = clip["id"].as_u64().unwrap();

    let (ws, _, wb) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=webm"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(ws, StatusCode::OK);
    assert_valid_webm(&wb);

    let (ms, _, mb) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=fmp4"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(ms, StatusCode::OK);
    assert_valid_fmp4(&mb);

    // Send SRT Shutdown -> session closes cleanly and flushes final frame.
    let shutdown = SrtPacket::Control(SrtControlPacket {
        control_type: SRT_CTRL_SHUTDOWN,
        subtype: 0,
        type_specific_info: 0,
        timestamp: 500,
        dest_socket_id: listener_socket_id,
        cif: Bytes::new(),
    });
    sock.send_to(&shutdown.serialize(), server.srt_addr)
        .await
        .expect("send shutdown");

    let mut went_offline = false;
    for _ in 0..30 {
        let h = get_json(server.http_addr, "/health").await;
        if h["is_live"] == false && h["ingest_protocol"].is_null() {
            went_offline = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(went_offline, "SRT Shutdown must transition stream offline");
}

#[tokio::test]
async fn chat_ws_clip_export_dvr_errors_and_studio_ui_ingest_urls() {
    let server = spawn_ingest_server().await;

    // Seed synthetic GOP into DVR to simulate live media in demo/test mode.
    {
        let mut dvr = server.state.dvr.lock().unwrap();
        dvr.inject_synthetic_gop(12);
    }

    let dvr_status = get_json(server.http_addr, "/api/dvr/status").await;
    assert_eq!(dvr_status["recording"], true);
    assert_eq!(dvr_status["total_video_frames"], 12);
    assert_eq!(dvr_status["total_audio_frames"], 12);

    // Connect a viewer over Chat WebSocket and send `create_clip` -> server exports real clip!
    let ws_url = format!("ws://{}/ws/chat/live?user_id=clipper", server.http_addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .expect("connect chat ws");

    // Read initial room_snapshot.
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.next())
        .await
        .expect("snapshot timeout");

    ws.send(WsMessage::Text(
        serde_json::json!({
            "type": "create_clip",
            "title": "Chat Clip Export",
            "stream_pts_ms": 396,
            "duration_secs": 20
        })
        .to_string()
        .into(),
    ))
    .await
    .expect("send create_clip");

    let mut created_clip_id = None;
    for _ in 0..10 {
        if let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(2), ws.next()).await
        {
            let v: Value = serde_json::from_str(&txt).unwrap();
            if v["type"] == "clip_created" {
                created_clip_id = v["id"].as_u64();
                break;
            }
        }
    }
    let clip_id = created_clip_id.expect("expected clip_created event over chat WS");

    let (ws_status, _, webm_bytes) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=webm"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(ws_status, StatusCode::OK);
    assert_valid_webm(&webm_bytes);

    let (mp4_status, _, mp4_bytes) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=fmp4"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(mp4_status, StatusCode::OK);
    assert_valid_fmp4(&mp4_bytes);

    // Invalid format -> 400 Bad Request; unknown clip -> 404 Not Found.
    let (bad_fmt, _, _) = http_request(
        server.http_addr,
        Method::GET,
        &format!("/api/clips/{clip_id}/download?format=avi"),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(bad_fmt, StatusCode::BAD_REQUEST);

    let (missing, _, _) = http_request(
        server.http_addr,
        Method::GET,
        "/api/clips/99999/download?format=webm",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(missing, StatusCode::NOT_FOUND);

    // Embedded studio UI exposes WHIP, RTMP, SRT ingest fields and clip download links.
    let (ui_status, _, html) =
        http_request(server.http_addr, Method::GET, "/", &[], Vec::new()).await;
    assert_eq!(ui_status, StatusCode::OK);
    let html_str = std::str::from_utf8(&html).unwrap();
    assert!(html_str.contains("obsWhipUrl"));
    assert!(html_str.contains("obsRtmpUrl"));
    assert!(html_str.contains("obsSrtUrl"));
    assert!(html_str.contains("Download (.webm)"));
    assert!(html_str.contains("Download (.mp4)"));
}
