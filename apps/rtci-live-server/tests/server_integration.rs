//! Integration tests for `rtci-live-server` HTTP, WHIP/WHEP, Swarm Tracker, Mod REST, and
//! WebRTC DataChannel signaling endpoints.

use std::time::Instant;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use rtci::peer_connection::RTCPeerConnectionBuilder;
use rtci::peer_connection::configuration::media_engine::MediaEngine;
use rtci::rtp_transceiver::rtp_sender::RtpCodecKind;
use rtci::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use rtci_live_server::{AppState, ServerConfig, build_router};
use serde_json::Value;
use tower::ServiceExt;

async fn test_app() -> axum::Router {
    let config = ServerConfig {
        http_addr: "127.0.0.1:0".parse().unwrap(),
        udp_addr: "127.0.0.1:0".parse().unwrap(),
        dc_udp_addr: "127.0.0.1:0".parse().unwrap(),
        rtmp_addr: None,
        srt_addr: None,
        channel: "live".to_owned(),
        stream_key: "secret-whip-key".to_owned(),
        admin_token: "secret-admin-token".to_owned(),
        title: "Integration Test Stream".to_owned(),
        category: "Testing".to_owned(),
        ice_servers: vec!["stun:stun.l.google.com:19302".to_owned()],
        max_seed_peers: 2,
    };
    let (state, _driver, _dc_socket) = AppState::initialize(config).await.expect("init");
    build_router(state)
}

fn make_whip_offer_sdp() -> String {
    let now = Instant::now();
    let mut media_engine = MediaEngine::default();
    media_engine.register_default_codecs().unwrap();
    let mut pc = RTCPeerConnectionBuilder::new()
        .with_media_engine(media_engine)
        .build(now)
        .unwrap();
    let mut send_only = RTCRtpTransceiverInit::default();
    send_only.direction = RTCRtpTransceiverDirection::Sendonly;
    pc.add_transceiver_from_kind(RtpCodecKind::Video, Some(send_only.clone()))
        .unwrap();
    pc.add_transceiver_from_kind(RtpCodecKind::Audio, Some(send_only))
        .unwrap();
    let offer = pc.create_offer(None).unwrap();
    pc.set_local_description(now, offer).unwrap();
    pc.local_description().unwrap().sdp
}

fn make_dc_offer_sdp() -> String {
    let now = Instant::now();
    let mut pc = RTCPeerConnectionBuilder::new().build(now).unwrap();
    pc.create_data_channel("chat", None).unwrap();
    let offer = pc.create_offer(None).unwrap();
    pc.set_local_description(now, offer).unwrap();
    pc.local_description().unwrap().sdp
}

#[tokio::test]
async fn embedded_ui_health_and_metrics_work() {
    let app = test_app().await;

    let res = app
        .clone()
        .oneshot(Request::get("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let html = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    let html_str = std::str::from_utf8(&html).unwrap();
    assert!(html_str.contains("rtci-live"));
    assert!(html_str.contains("Watch (WHEP)"));

    let res = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(res.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["channel"], "live");
    assert_eq!(body["is_live"], false);

    let res = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let prom = axum::body::to_bytes(res.into_body(), 1 << 16)
        .await
        .unwrap();
    assert!(
        std::str::from_utf8(&prom)
            .unwrap()
            .contains("rtci_live_swarm_offload_ratio")
    );
}

#[tokio::test]
async fn whip_auth_publish_delete_and_whep_discovery() {
    let app = test_app().await;
    let offer = make_whip_offer_sdp();

    // Missing bearer token -> 401 Unauthorized
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/whip/secret-whip-key")
                .header(header::CONTENT_TYPE, "application/sdp")
                .body(Body::from(offer.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Wrong stream key -> 404 Not Found
    let wrong_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/whip/wrong-key")
                .header(header::CONTENT_TYPE, "application/sdp")
                .header(header::AUTHORIZATION, "Bearer secret-whip-key")
                .body(Body::from(offer.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_key.status(), StatusCode::NOT_FOUND);

    // WHEP HEAD discovery -> 200 OK with Link profile
    let head = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::HEAD)
                .uri("/whep/live")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(head.status(), StatusCode::OK);
    assert!(head.headers().contains_key(header::LINK));

    // WHEP POST while offline -> 409 Conflict with Retry-After
    let offline = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/whep/live")
                .header(header::CONTENT_TYPE, "application/sdp")
                .body(Body::from(offer.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(offline.status(), StatusCode::CONFLICT);
    assert!(offline.headers().contains_key(header::RETRY_AFTER));

    // Authenticated WHIP POST -> 201 Created + Location + SDP answer
    let created = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/whip/secret-whip-key")
                .header(header::CONTENT_TYPE, "application/sdp")
                .header(header::AUTHORIZATION, "Bearer secret-whip-key")
                .body(Body::from(offer))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
    let location = created
        .headers()
        .get(header::LOCATION)
        .expect("Location header")
        .to_str()
        .unwrap()
        .to_owned();
    assert!(location.starts_with("/whip/"));
    let answer_bytes = axum::body::to_bytes(created.into_body(), 1 << 20)
        .await
        .unwrap();
    let answer = std::str::from_utf8(&answer_bytes).unwrap();
    assert!(answer.starts_with("v=0"));

    // Health now reports is_live = true
    let health_live = app
        .clone()
        .oneshot(Request::get("/health").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let health_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(health_live.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(health_json["is_live"], true);

    // DELETE WHIP resource -> 200 OK, stream goes offline
    let deleted = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(&location)
                .header(header::AUTHORIZATION, "Bearer secret-whip-key")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
}

#[tokio::test]
async fn swarm_signaling_mod_rest_and_dc_offer_work() {
    let app = test_app().await;

    // 1. Swarm info advertises Ed25519 origin public key
    let swarm_info = app
        .clone()
        .oneshot(
            Request::get("/api/streams/live/swarm")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(swarm_info.status(), StatusCode::OK);
    let info_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(swarm_info.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        info_json["origin_public_key_hex"].as_str().unwrap().len(),
        64
    );

    // Register 2 peers & send heartbeat reporting 80% P2P offload
    for peer in ["seed-a", "viewer-b"] {
        let reg = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/streams/live/swarm/register")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "peer_id": peer,
                            "capabilities": { "rtt_ms": 20, "upload_kbps": 15000 }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reg.status(), StatusCode::OK);
    }

    let hb = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/swarm/heartbeat")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "peer_id": "viewer-b",
                        "rtt_ms": 18,
                        "upload_kbps": 15000,
                        "stats": {
                            "rtt_ms": 18,
                            "upload_kbps": 15000,
                            "p2p_chunks_rx": 80,
                            "origin_chunks_rx": 20,
                            "p2p_chunks_tx": 50,
                            "dropped_invalid": 0
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hb.status(), StatusCode::OK);

    let metrics = app
        .clone()
        .oneshot(Request::get("/api/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let m_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(metrics.into_body(), 1 << 16)
            .await
            .unwrap(),
    )
    .unwrap();
    assert!((m_json["p2p_offload_ratio"].as_f64().unwrap() - 0.8).abs() < 1e-6);

    // 2. Mod REST API rejects unauthorized callers & executes admin actions
    let unauth_mod = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/mod/action")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "action": "set_allowlist_only", "enabled": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_mod.status(), StatusCode::UNAUTHORIZED);

    let ok_mod = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/mod/action")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer secret-admin-token")
                .body(Body::from(
                    serde_json::json!({ "action": "set_allowlist_only", "enabled": true })
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_mod.status(), StatusCode::OK);

    // 3. WebRTC DataChannel signaling endpoint accepts SDP offer & returns answer
    let dc_offer = make_dc_offer_sdp();
    let dc_res = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/streams/live/dc?user_id=alice&display_name=Alice")
                .header(header::CONTENT_TYPE, "application/sdp")
                .body(Body::from(dc_offer))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dc_res.status(), StatusCode::CREATED);
    let dc_answer = axum::body::to_bytes(dc_res.into_body(), 1 << 20)
        .await
        .unwrap();
    assert!(std::str::from_utf8(&dc_answer).unwrap().starts_with("v=0"));
}

#[tokio::test]
async fn channel_info_mod_polls_and_predictions_rest_endpoints() {
    let app = test_app().await;

    let ch = app
        .clone()
        .oneshot(Request::get("/api/channel").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ch.status(), StatusCode::OK);
    let ch_json: Value =
        serde_json::from_slice(&axum::body::to_bytes(ch.into_body(), 1 << 16).await.unwrap())
            .unwrap();
    assert_eq!(ch_json["channel"], "live");
    assert_eq!(ch_json["whep_path"], "/whep/live");

    let poll = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/mod/poll")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer secret-admin-token")
                .body(Body::from(
                    serde_json::json!({
                        "op": "create",
                        "question": "Favorite transport?",
                        "options": ["WebRTC", "QUIC"],
                        "duration_secs": 90
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(poll.status(), StatusCode::OK);

    let pred = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/mod/prediction")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, "Bearer secret-admin-token")
                .body(Body::from(
                    serde_json::json!({
                        "op": "create",
                        "title": "Zero warnings?",
                        "outcomes": ["Yes", "No"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pred.status(), StatusCode::OK);
}
