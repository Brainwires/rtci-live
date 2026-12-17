//! Axum HTTP, WHIP/WHEP, WebRTC DataChannel signaling, Swarm tracker, Mod REST, and WebSocket routes.

use std::sync::atomic::Ordering;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{any, get, post};
use futures_util::{SinkExt, StreamExt};
use rtci_live_chat::{ClientMsg, ModAction, Role, ServerEvent};
use rtci_sfu::http::RETRY_AFTER_SECONDS;
use rtci_sfu::sfu::{Role as SfuRole, SfuError};
use rtci_swarm::{MediaKind, PeerCapabilities, PeerId, PeerStats, SwarmControl};
use rtci_whip::server::{Endpoint, PatchKind, ServerRequest};
use serde::{Deserialize, Serialize};

use crate::dvr::{ClipFormat, ClipSummary, DvrStatus};
use crate::ingest::IngestStatsSnapshot;
use crate::state::{AppState, lock_unpoison, now_unix_ms};
use crate::swarm_hub::SwarmWsOutbound;

const INDEX_HTML: &str = include_str!("../static/index.html");

/// Builds the complete Axum router for `rtci-live-server`.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/", get(|| async { Html(INDEX_HTML) }))
        // RFC 9725 WHIP ingest & WHEP playback
        .route("/whip/{param}", any(handle_whip))
        .route("/whep/{param}", any(handle_whep))
        .route("/api/whep/{id}/layer", post(set_whep_layer))
        // WebRTC DataChannel chat/mod signaling (rtci)
        .route("/api/streams/{channel}/dc", post(handle_dc_offer))
        // P2P Swarm tracker signaling & origin chunk endpoints (rtci-swarm)
        .route("/api/streams/{channel}/swarm", get(get_swarm_info))
        .route(
            "/api/streams/{channel}/swarm/register",
            post(register_swarm_peer),
        )
        .route(
            "/api/streams/{channel}/swarm/heartbeat",
            post(swarm_heartbeat),
        )
        .route(
            "/api/streams/{channel}/swarm/emit-test-chunk",
            post(emit_swarm_test_chunk),
        )
        .route(
            "/api/streams/{channel}/swarm/chunk/{gop}/{frame}",
            get(get_swarm_origin_chunk),
        )
        .route("/ws/swarm/{channel}", get(ws_swarm_upgrade))
        // Authoritative chat WebSocket fallback
        .route("/ws/chat/{channel}", get(ws_chat_upgrade))
        // Streamer admin / moderation REST API
        .route("/api/channel", get(get_channel_info))
        .route("/api/clips", get(list_clips).post(create_clip_rest))
        .route("/api/clips/{id}/download", get(download_clip))
        .route("/api/dvr/status", get(get_dvr_status))
        .route("/api/mod/action", post(post_mod_action))
        .route("/api/mod/poll", post(post_mod_poll))
        .route("/api/mod/prediction", post(post_mod_prediction))
        // Health & metrics (JSON + Prometheus)
        .route("/health", get(health))
        .route("/api/metrics", get(get_metrics_json))
        .route("/metrics", get(get_metrics_prometheus))
        .with_state(state)
}

async fn handle_whip(
    State(app): State<AppState>,
    Path(param): Path<String>,
    request: Request,
) -> Response {
    let method = request.method().clone();
    // Explicit stream-key check for POST so a wrong key gets 401/404 instead of 405
    if method == Method::POST && param != app.config.stream_key {
        return (StatusCode::NOT_FOUND, "unknown stream key").into_response();
    }
    dispatch_sfu_signal(app, SfuRole::Publisher, request).await
}

async fn handle_whep(
    State(app): State<AppState>,
    Path(param): Path<String>,
    request: Request,
) -> Response {
    let method = request.method().clone();
    if matches!(method, Method::POST | Method::HEAD) && param != app.config.channel {
        return (StatusCode::NOT_FOUND, "unknown channel").into_response();
    }
    dispatch_sfu_signal(app, SfuRole::Subscriber, request).await
}

async fn dispatch_sfu_signal(app: AppState, role: SfuRole, request: Request) -> Response {
    let endpoint: &Endpoint = match role {
        SfuRole::Publisher => &app.whip_endpoint,
        SfuRole::Subscriber => &app.whep_endpoint,
    };

    let (parts, body) = request.into_parts();
    let body = axum::body::to_bytes(body, 1 << 20)
        .await
        .unwrap_or_default();
    let req = http::Request::from_parts(parts, body);
    let now = app.runtime.now();

    let response = match endpoint.parse(&req) {
        Err(resp) => resp,
        Ok(ServerRequest::Offer { offer }) => {
            let created = {
                let mut sfu = lock_unpoison(&app.sfu);
                match role {
                    SfuRole::Publisher => sfu.publish(now, &offer),
                    SfuRole::Subscriber => sfu.subscribe(now, &offer),
                }
            };
            match created {
                Ok(c) => {
                    app.sync_stream_metadata();
                    endpoint.created(&c.id, &c.answer, Some(&c.etag))
                }
                Err(SfuError::NotLive) => endpoint.not_live(RETRY_AFTER_SECONDS),
                Err(SfuError::PublisherLive) => endpoint.status(StatusCode::CONFLICT),
                Err(e @ SfuError::BadOffer(_)) => endpoint.bad_request(&e.to_string()),
                Err(e) => endpoint.unprocessable(&e.to_string()),
            }
        }
        Ok(ServerRequest::Patch {
            session,
            if_match,
            fragment,
        }) => {
            let mut sfu = lock_unpoison(&app.sfu);
            if sfu.role(&session) != Some(role) {
                endpoint.not_found()
            } else if let Some((ufrag, pwd, etag)) = sfu.ice_session(&session) {
                let etag = etag.clone();
                let (ufrag, pwd) = (ufrag.to_owned(), pwd.to_owned());
                match endpoint.patch_kind(&fragment, &if_match, &ufrag, &pwd, &etag) {
                    Err(resp) => resp,
                    Ok(PatchKind::Trickle) => {
                        sfu.trickle(now, &session, &fragment);
                        endpoint.trickled()
                    }
                    Ok(PatchKind::Restart) => {
                        endpoint.unprocessable("this SFU takes trickle ICE, not ICE restarts")
                    }
                    Ok(_) => endpoint.unprocessable("unsupported PATCH kind"),
                }
            } else {
                endpoint.not_found()
            }
        }
        Ok(ServerRequest::Answer { .. }) => {
            endpoint.unprocessable("this SFU sends no counter-offers")
        }
        Ok(ServerRequest::Delete { session }) => {
            let deleted = {
                let mut sfu = lock_unpoison(&app.sfu);
                sfu.role(&session) == Some(role) && sfu.delete(now, &session)
            };
            if deleted {
                app.sync_stream_metadata();
                endpoint.deleted()
            } else {
                endpoint.not_found()
            }
        }
        Ok(_) => endpoint.unprocessable("unsupported request"),
    };

    response.map(axum::body::Body::from)
}

#[derive(Deserialize)]
struct LayerQuery {
    rid: Option<String>,
}

async fn set_whep_layer(
    State(app): State<AppState>,
    Path(id): Path<String>,
    Query(query): Query<LayerQuery>,
) -> StatusCode {
    let rid = query.rid.filter(|r| !r.is_empty());
    let now = app.runtime.now();
    let found = lock_unpoison(&app.sfu).set_manual_layer(now, &id, rid);
    if found {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

#[derive(Deserialize)]
struct DcOfferQuery {
    user_id: Option<String>,
    display_name: Option<String>,
}

/// Accepts an SDP offer for a WebRTC DataChannel peer carrying `chat` / `mod` channels.
async fn handle_dc_offer(
    State(app): State<AppState>,
    Path(channel): Path<String>,
    Query(query): Query<DcOfferQuery>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if channel != app.config.channel {
        return (StatusCode::NOT_FOUND, "unknown channel").into_response();
    }
    let is_admin = is_admin_bearer(&headers, &app.config.admin_token);
    let user_id = if is_admin {
        "owner".to_owned()
    } else {
        query
            .user_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("dc-viewer-{}", now_unix_ms() % 1_000_000))
    };
    let display_name = query
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if is_admin {
                "Streamer".to_owned()
            } else {
                user_id.clone()
            }
        });
    {
        let mut chat = lock_unpoison(&app.chat);
        let default_role = if is_admin { Role::Owner } else { Role::Viewer };
        chat.ensure_user(&user_id, &display_name, default_role);
        if chat.user(&user_id).is_some_and(|u| u.channel_points == 0) {
            let _ = chat.accrue_channel_points(&user_id, 500, 0);
        }
    }

    let now = app.runtime.now();
    match lock_unpoison(&app.dc_hub).accept_offer(now, user_id, &body) {
        Ok((session_id, answer_sdp)) => (
            StatusCode::CREATED,
            [
                (header::CONTENT_TYPE, "application/sdp".to_owned()),
                (
                    header::LOCATION,
                    format!("/api/streams/{channel}/dc/{session_id}"),
                ),
            ],
            answer_sdp,
        )
            .into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err).into_response(),
    }
}

#[derive(Serialize)]
struct SwarmInfoResponse {
    channel: String,
    stream_id: u32,
    origin_public_key_hex: String,
    active_peers: Vec<rtci_swarm::PeerDescriptor>,
    metrics: rtci_swarm::SwarmMetricsSnapshot,
    config: rtci_swarm::TrackerConfig,
}

async fn get_swarm_info(
    State(app): State<AppState>,
    Path(channel): Path<String>,
) -> Result<Json<SwarmInfoResponse>, StatusCode> {
    if channel != app.config.channel {
        return Err(StatusCode::NOT_FOUND);
    }
    let pk_hex = app.origin_public_key_hex();
    let swarm = lock_unpoison(&app.swarm);
    Ok(Json(SwarmInfoResponse {
        channel,
        stream_id: app.stream_id.0,
        origin_public_key_hex: pk_hex,
        active_peers: swarm.active_peers(app.stream_id),
        metrics: swarm.metrics(app.stream_id),
        config: swarm.config().clone(),
    }))
}

#[derive(Deserialize)]
struct SwarmRegisterReq {
    peer_id: String,
    #[serde(default)]
    capabilities: PeerCapabilities,
}

async fn register_swarm_peer(
    State(app): State<AppState>,
    Path(channel): Path<String>,
    Json(req): Json<SwarmRegisterReq>,
) -> Result<Json<rtci_swarm::SwarmAssignment>, StatusCode> {
    if channel != app.config.channel {
        return Err(StatusCode::NOT_FOUND);
    }
    if req.peer_id.trim().is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let assignment = lock_unpoison(&app.swarm).register_peer(
        app.stream_id,
        PeerId::new(req.peer_id),
        req.capabilities,
        now_unix_ms(),
    );
    app.sync_stream_metadata();
    Ok(Json(assignment))
}

#[derive(Deserialize)]
struct SwarmHeartbeatReq {
    peer_id: String,
    user_id: Option<String>,
    rtt_ms: u16,
    upload_kbps: u32,
    stats: PeerStats,
}

async fn swarm_heartbeat(
    State(app): State<AppState>,
    Path(channel): Path<String>,
    Json(req): Json<SwarmHeartbeatReq>,
) -> Result<Json<rtci_swarm::SwarmAssignment>, StatusCode> {
    if channel != app.config.channel {
        return Err(StatusCode::NOT_FOUND);
    }
    let peer_id = PeerId::new(req.peer_id);
    let Some(assignment) = lock_unpoison(&app.swarm).heartbeat(
        app.stream_id,
        &peer_id,
        req.rtt_ms,
        req.upload_kbps,
        req.stats,
        now_unix_ms(),
    ) else {
        return Err(StatusCode::NOT_FOUND);
    };

    // Award natural anti-leech Channel Points bonus for viewers uploading chunks to peers!
    if let Some(uid) = req.user_id.filter(|s| !s.trim().is_empty()) {
        let bonus = (req.stats.p2p_chunks_tx / 10).min(100);
        let ev = {
            let mut chat = lock_unpoison(&app.chat);
            chat.ensure_user(&uid, &uid, Role::Viewer);
            chat.accrue_channel_points(&uid, 10, bonus)
        };
        if let Some(ev) = ev {
            app.broadcast_event(&ev);
        }
    }

    Ok(Json(assignment))
}

#[derive(Deserialize, Default)]
struct EmitTestChunkReq {
    payload_text: Option<String>,
    count: Option<usize>,
}

#[derive(Serialize)]
struct EmitTestChunkResp {
    emitted: usize,
    delivered_to_seeds: usize,
    seed_peers: Vec<String>,
    latest_gop: u32,
    latest_frame: u16,
    stream_id: u32,
}

async fn emit_swarm_test_chunk(
    State(app): State<AppState>,
    Path(channel): Path<String>,
    body: axum::body::Bytes,
) -> Result<Json<EmitTestChunkResp>, StatusCode> {
    if channel != app.config.channel {
        return Err(StatusCode::NOT_FOUND);
    }
    let req: EmitTestChunkReq = serde_json::from_slice(&body).unwrap_or_default();
    let count = req.count.unwrap_or(1).clamp(1, 30);
    let base_text = req
        .payload_text
        .unwrap_or_else(|| format!("rtci-live-test-chunk-{}", now_unix_ms()));

    let mut total_delivered = 0usize;
    let mut latest_gop = 0u32;
    let mut latest_frame = 0u16;
    let mut last_seeds = Vec::new();

    for i in 0..count {
        let payload = if count == 1 {
            base_text.clone().into_bytes()
        } else {
            format!("{base_text}#{i}").into_bytes()
        };
        let (chunk, delivered, seeds) = app
            .emit_and_seed_origin_chunk(payload, MediaKind::Video)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        total_delivered += delivered;
        latest_gop = chunk.header.chunk_id.gop_seq;
        latest_frame = chunk.header.chunk_id.frame_idx;
        last_seeds = seeds;
    }

    Ok(Json(EmitTestChunkResp {
        emitted: count,
        delivered_to_seeds: total_delivered,
        seed_peers: last_seeds,
        latest_gop,
        latest_frame,
        stream_id: app.stream_id.0,
    }))
}

async fn get_swarm_origin_chunk(
    State(app): State<AppState>,
    Path((channel, gop, frame)): Path<(String, u32, u16)>,
) -> Response {
    if channel != app.config.channel {
        return StatusCode::NOT_FOUND.into_response();
    }
    let chunk = lock_unpoison(&app.swarm_hub).get_cached_chunk(gop, frame);
    let Some(chunk) = chunk else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match SwarmControl::Chunk(chunk).encode() {
        Ok(wire) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            wire,
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
struct WsSwarmQuery {
    peer_id: Option<String>,
    user_id: Option<String>,
    rtt_ms: Option<u16>,
    upload_kbps: Option<u32>,
    metered: Option<bool>,
    layer_id: Option<u8>,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WsSwarmInbound {
    Signal {
        to: String,
        payload: serde_json::Value,
    },
    ReportBadChunk {
        suspect: String,
    },
    Ping,
}

async fn ws_swarm_upgrade(
    State(app): State<AppState>,
    Path(channel): Path<String>,
    Query(query): Query<WsSwarmQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if channel != app.config.channel {
        return (StatusCode::NOT_FOUND, "unknown channel").into_response();
    }
    let peer_id = query
        .peer_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("peer-{}", now_unix_ms() % 1_000_000));
    let user_id = query.user_id.filter(|s| !s.trim().is_empty());
    let caps = PeerCapabilities {
        rtt_ms: query.rtt_ms.unwrap_or(25),
        upload_kbps: query.upload_kbps.unwrap_or(15_000),
        metered: query.metered.unwrap_or(false),
        layer_id: query.layer_id.unwrap_or(1),
        ..PeerCapabilities::default()
    };

    ws.on_upgrade(move |socket| handle_ws_swarm_connection(app, socket, peer_id, user_id, caps))
}

async fn handle_ws_swarm_connection(
    app: AppState,
    socket: WebSocket,
    peer_id: String,
    user_id: Option<String>,
    caps: PeerCapabilities,
) {
    if let Some(ref uid) = user_id {
        lock_unpoison(&app.chat).ensure_user(uid, uid, Role::Viewer);
    }

    let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<SwarmWsOutbound>();
    {
        let mut swarm = lock_unpoison(&app.swarm);
        swarm.register_peer(
            app.stream_id,
            PeerId::new(peer_id.clone()),
            caps,
            now_unix_ms(),
        );
        let mut hub = lock_unpoison(&app.swarm_hub);
        hub.register_ws(peer_id.clone(), out_tx.clone());
    }
    app.broadcast_swarm_assignments();
    app.sync_stream_metadata();

    let (mut ws_tx, mut ws_rx) = socket.split();
    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let ws_msg = match msg {
                SwarmWsOutbound::Text(text) => Message::Text(text.into()),
                SwarmWsOutbound::Binary(bin) => Message::Binary(bin.into()),
            };
            if ws_tx.send(ws_msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(text) => {
                if let Ok(inbound) = serde_json::from_str::<WsSwarmInbound>(&text) {
                    match inbound {
                        WsSwarmInbound::Signal { to, payload } => {
                            lock_unpoison(&app.swarm_hub).relay_signal(&peer_id, &to, payload);
                        }
                        WsSwarmInbound::ReportBadChunk { suspect } => {
                            let quarantined = lock_unpoison(&app.swarm).report_bad_chunk(
                                app.stream_id,
                                &PeerId::new(peer_id.clone()),
                                &PeerId::new(suspect),
                            );
                            if quarantined {
                                app.broadcast_swarm_assignments();
                            }
                        }
                        WsSwarmInbound::Ping => {
                            let _ =
                                out_tx.send(SwarmWsOutbound::Text(r#"{"type":"pong"}"#.to_owned()));
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    {
        let mut swarm = lock_unpoison(&app.swarm);
        swarm.remove_peer(app.stream_id, &PeerId::new(peer_id.clone()));
        let mut hub = lock_unpoison(&app.swarm_hub);
        hub.unregister_ws(&peer_id);
    }
    app.broadcast_swarm_assignments();
    app.sync_stream_metadata();
}

#[derive(Deserialize)]
struct WsChatQuery {
    user_id: Option<String>,
    display_name: Option<String>,
    token: Option<String>,
}

async fn ws_chat_upgrade(
    State(app): State<AppState>,
    Path(channel): Path<String>,
    Query(query): Query<WsChatQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if channel != app.config.channel {
        return (StatusCode::NOT_FOUND, "unknown channel").into_response();
    }
    let is_admin = query
        .token
        .as_deref()
        .is_some_and(|t| t == app.config.admin_token);
    let user_id = if is_admin {
        "owner".to_owned()
    } else {
        query
            .user_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("viewer-{}", now_unix_ms() % 1_000_000))
    };
    let display_name = query
        .display_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if is_admin {
                "Streamer".to_owned()
            } else {
                user_id.clone()
            }
        });
    let default_role = if is_admin { Role::Owner } else { Role::Viewer };

    ws.on_upgrade(move |socket| {
        handle_ws_connection(app, socket, user_id, display_name, default_role)
    })
}

async fn handle_ws_connection(
    app: AppState,
    socket: WebSocket,
    user_id: String,
    display_name: String,
    default_role: Role,
) {
    app.active_ws_viewers.fetch_add(1, Ordering::Relaxed);
    {
        let mut chat = lock_unpoison(&app.chat);
        chat.ensure_user(&user_id, &display_name, default_role);
        // Grant starter points so viewers can try polls/predictions/redemptions right away
        if chat.user(&user_id).is_some_and(|u| u.channel_points == 0) {
            let _ = chat.accrue_channel_points(&user_id, 500, 0);
        }
    }
    app.sync_stream_metadata();

    let (mut ws_tx, mut ws_rx) = socket.split();
    let mut rx = app.chat_tx.subscribe();

    // Send initial authoritative room snapshot
    let snap = lock_unpoison(&app.chat).snapshot_for(&user_id);
    if let Ok(json) = serde_json::to_string(&snap) {
        let _ = ws_tx.send(Message::Text(json.into())).await;
    }

    let (direct_tx, mut direct_rx) = tokio::sync::mpsc::unbounded_channel::<String>();

    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    match msg {
                        Ok(text) => {
                            if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                direct = direct_rx.recv() => {
                    match direct {
                        Some(text) => {
                            if ws_tx.send(Message::Text(text.into())).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Text(text) => {
                let parsed: Result<ClientMsg, _> = serde_json::from_str(&text);
                match parsed {
                    Ok(client_msg) => {
                        let outcome = lock_unpoison(&app.chat).handle_client_msg(
                            &user_id,
                            client_msg,
                            now_unix_ms(),
                        );
                        for ev in outcome.broadcast {
                            app.broadcast_event(&ev);
                        }
                        for ev in outcome.direct {
                            if let Ok(json) = serde_json::to_string(&ev) {
                                let _ = direct_tx.send(json);
                            }
                        }
                    }
                    Err(e) => {
                        let rej = ServerEvent::Rejected {
                            code: rtci_live_chat::RejectCode::InvalidRequest,
                            reason: format!("malformed message JSON: {e}"),
                            retry_after_ms: None,
                        };
                        if let Ok(json) = serde_json::to_string(&rej) {
                            let _ = direct_tx.send(json);
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    app.active_ws_viewers.fetch_sub(1, Ordering::Relaxed);
    app.sync_stream_metadata();
}

#[derive(Serialize)]
struct ChannelInfoResponse {
    channel: String,
    whip_path: String,
    whep_path: String,
    ws_chat_path: String,
    dc_signaling_path: String,
    swarm_path: String,
    ws_swarm_path: String,
    media_udp_addr: String,
    dc_udp_addr: String,
    rtmp_addr: Option<String>,
    srt_addr: Option<String>,
    ingest_protocol: Option<&'static str>,
    ingest_stats: IngestStatsSnapshot,
    dvr: DvrStatus,
    snapshot: ServerEvent,
    automod_words: Vec<String>,
    clips: Vec<rtci_live_chat::ClipMarker>,
    exported_clips: Vec<ClipSummary>,
}

async fn get_channel_info(State(app): State<AppState>) -> Json<ChannelInfoResponse> {
    let ch = &app.config.channel;
    let ingest_protocol = app.active_ingest_protocol().map(|p| p.as_str());
    let ingest_stats = lock_unpoison(&app.ingest).snapshot();
    let (dvr_status, exported_clips) = {
        let dvr = lock_unpoison(&app.dvr);
        (dvr.status(), dvr.list_clips())
    };
    let chat = lock_unpoison(&app.chat);
    Json(ChannelInfoResponse {
        channel: ch.clone(),
        whip_path: format!("/whip/{}", app.config.stream_key),
        whep_path: format!("/whep/{ch}"),
        ws_chat_path: format!("/ws/chat/{ch}"),
        dc_signaling_path: format!("/api/streams/{ch}/dc"),
        swarm_path: format!("/api/streams/{ch}/swarm"),
        ws_swarm_path: format!("/ws/swarm/{ch}"),
        media_udp_addr: app.media_udp_addr.to_string(),
        dc_udp_addr: app.dc_udp_addr.to_string(),
        rtmp_addr: app.rtmp_addr.map(|a| a.to_string()),
        srt_addr: app.srt_addr.map(|a| a.to_string()),
        ingest_protocol,
        ingest_stats,
        dvr: dvr_status,
        snapshot: chat.snapshot_for("owner"),
        automod_words: chat.automod_words(),
        clips: chat.clips().to_vec(),
        exported_clips,
    })
}

#[derive(Serialize)]
struct ClipsListResponse {
    clips: Vec<ClipSummary>,
    count: usize,
}

async fn list_clips(State(app): State<AppState>) -> Json<ClipsListResponse> {
    let clips = lock_unpoison(&app.dvr).list_clips();
    let count = clips.len();
    Json(ClipsListResponse { clips, count })
}

#[derive(Deserialize, Default)]
struct CreateClipReq {
    title: Option<String>,
    duration_secs: Option<u16>,
    stream_pts_ms: Option<u64>,
    user_id: Option<String>,
}

async fn create_clip_rest(
    State(app): State<AppState>,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<ClipSummary>), (StatusCode, String)> {
    let req: CreateClipReq = serde_json::from_slice(&body).unwrap_or_default();
    let user_id = req
        .user_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "owner".to_owned());
    let title = req
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Live Highlight".to_owned());
    let duration_secs = req.duration_secs.unwrap_or(30).clamp(5, 60);
    let stream_pts_ms = req
        .stream_pts_ms
        .unwrap_or_else(|| lock_unpoison(&app.dvr).status().buffered_duration_ms);

    let outcome = {
        let mut chat = lock_unpoison(&app.chat);
        let role = if user_id == "owner" {
            Role::Owner
        } else {
            Role::Viewer
        };
        chat.ensure_user(&user_id, &user_id, role);
        chat.handle_client_msg(
            &user_id,
            ClientMsg::CreateClip {
                title,
                stream_pts_ms,
                duration_secs,
            },
            now_unix_ms(),
        )
    };

    let mut created_id = None;
    for ev in &outcome.broadcast {
        if let ServerEvent::ClipCreated(marker) = ev {
            created_id = Some(marker.id);
        }
        app.broadcast_event(ev);
    }

    let Some(clip_id) = created_id else {
        let reason = outcome
            .direct
            .into_iter()
            .find_map(|ev| match ev {
                ServerEvent::Rejected { reason, .. } => Some(reason),
                _ => None,
            })
            .unwrap_or_else(|| "failed to create clip".to_owned());
        return Err((StatusCode::BAD_REQUEST, reason));
    };

    let summary = lock_unpoison(&app.dvr)
        .get_clip_bytes(clip_id, ClipFormat::Webm)
        .map(|(s, _)| s.clone())
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "exported clip missing from DVR store".to_owned(),
            )
        })?;

    Ok((StatusCode::CREATED, Json(summary)))
}

#[derive(Deserialize, Default)]
struct ClipDownloadQuery {
    format: Option<String>,
}

async fn download_clip(
    State(app): State<AppState>,
    Path(id): Path<u64>,
    Query(query): Query<ClipDownloadQuery>,
) -> Response {
    let format = match query.format.as_deref() {
        None => ClipFormat::Webm,
        Some(raw) => match ClipFormat::parse_query(raw) {
            Some(f) => f,
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    "unsupported clip format (expected 'webm' or 'fmp4')",
                )
                    .into_response();
            }
        },
    };

    let payload = {
        let dvr = lock_unpoison(&app.dvr);
        dvr.get_clip_bytes(id, format)
            .map(|(_, bytes)| bytes.to_vec())
    };

    let Some(bytes) = payload else {
        return (StatusCode::NOT_FOUND, "clip not found").into_response();
    };

    let filename = format!("clip-{id}.{}", format.extension());
    let disposition = format!("attachment; filename=\"{filename}\"");
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, format.content_type().to_owned()),
            (header::CONTENT_DISPOSITION, disposition),
            (header::CACHE_CONTROL, "no-store".to_owned()),
        ],
        bytes,
    )
        .into_response()
}

async fn get_dvr_status(State(app): State<AppState>) -> Json<DvrStatus> {
    Json(lock_unpoison(&app.dvr).status())
}

async fn post_mod_action(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(action): Json<ModAction>,
) -> Result<Json<Vec<ServerEvent>>, StatusCode> {
    if !is_admin_bearer(&headers, &app.config.admin_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let outcome = lock_unpoison(&app.chat).handle_mod_action("owner", action, now_unix_ms());
    for ev in &outcome.broadcast {
        app.broadcast_event(ev);
    }
    if !outcome.direct.is_empty() && outcome.broadcast.is_empty() {
        return Ok(Json(outcome.direct));
    }
    Ok(Json(outcome.broadcast))
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ModPollReq {
    Create {
        question: String,
        options: Vec<String>,
        #[serde(default = "default_poll_duration")]
        duration_secs: u64,
    },
    Close {
        poll_id: u64,
    },
}

fn default_poll_duration() -> u64 {
    120
}

async fn post_mod_poll(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ModPollReq>,
) -> Result<Json<Vec<ServerEvent>>, StatusCode> {
    if !is_admin_bearer(&headers, &app.config.admin_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let msg = match req {
        ModPollReq::Create {
            question,
            options,
            duration_secs,
        } => ClientMsg::CreatePoll {
            question,
            options,
            duration_secs,
        },
        ModPollReq::Close { poll_id } => ClientMsg::ClosePoll { poll_id },
    };
    let outcome = lock_unpoison(&app.chat).handle_client_msg("owner", msg, now_unix_ms());
    for ev in &outcome.broadcast {
        app.broadcast_event(ev);
    }
    if outcome.broadcast.is_empty() {
        Ok(Json(outcome.direct))
    } else {
        Ok(Json(outcome.broadcast))
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum ModPredictionReq {
    Create {
        title: String,
        outcomes: Vec<String>,
    },
    Resolve {
        prediction_id: u64,
        winning_outcome: usize,
    },
    Refund {
        prediction_id: u64,
    },
}

async fn post_mod_prediction(
    State(app): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ModPredictionReq>,
) -> Result<Json<Vec<ServerEvent>>, StatusCode> {
    if !is_admin_bearer(&headers, &app.config.admin_token) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let msg = match req {
        ModPredictionReq::Create { title, outcomes } => {
            ClientMsg::CreatePrediction { title, outcomes }
        }
        ModPredictionReq::Resolve {
            prediction_id,
            winning_outcome,
        } => ClientMsg::ResolvePrediction {
            prediction_id,
            winning_outcome,
        },
        ModPredictionReq::Refund { prediction_id } => ClientMsg::RefundPrediction { prediction_id },
    };
    let outcome = lock_unpoison(&app.chat).handle_client_msg("owner", msg, now_unix_ms());
    for ev in &outcome.broadcast {
        app.broadcast_event(ev);
    }
    if outcome.broadcast.is_empty() {
        Ok(Json(outcome.direct))
    } else {
        Ok(Json(outcome.broadcast))
    }
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    channel: String,
    is_live: bool,
    viewer_count: u64,
    ingest_protocol: Option<&'static str>,
    dvr_buffered_frames: usize,
    dvr_clips_count: usize,
}

async fn health(State(app): State<AppState>) -> Json<HealthResponse> {
    let meta = lock_unpoison(&app.chat).metadata().clone();
    let ingest_protocol = app.active_ingest_protocol().map(|p| p.as_str());
    let dvr = lock_unpoison(&app.dvr).status();
    Json(HealthResponse {
        status: "ok",
        channel: meta.channel,
        is_live: meta.is_live,
        viewer_count: meta.viewer_count,
        ingest_protocol,
        dvr_buffered_frames: dvr.buffered_frames,
        dvr_clips_count: dvr.clips_count,
    })
}

#[derive(Serialize)]
struct LayerMetric {
    rid: String,
    bitrate_kbps: f64,
}

#[derive(Serialize)]
struct MetricsResponse {
    channel: String,
    is_live: bool,
    ingest_protocol: Option<&'static str>,
    active_publishers: usize,
    whep_subscribers: usize,
    ws_viewers: u64,
    dc_viewers: usize,
    viewer_count: u64,
    layers: Vec<LayerMetric>,
    swarm: rtci_swarm::SwarmMetricsSnapshot,
    ingest_stats: IngestStatsSnapshot,
    dvr: DvrStatus,
    origin_egress_ratio: f64,
    p2p_offload_ratio: f64,
}

async fn get_metrics_json(State(app): State<AppState>) -> Json<MetricsResponse> {
    let now = app.runtime.now();
    let (whip_publishers, whep_subscribers, layers) = {
        let mut sfu = lock_unpoison(&app.sfu);
        let pubs = usize::from(sfu.publisher().is_some());
        let subs = sfu.subscriber_list().len();
        let ls = sfu
            .layers(now)
            .into_iter()
            .map(|l| LayerMetric {
                rid: l.rid,
                bitrate_kbps: (l.bitrate_bps / 1000.0).round(),
            })
            .collect();
        (pubs, subs, ls)
    };
    let ingest_protocol = app.active_ingest_protocol().map(|p| p.as_str());
    let ingest_stats = lock_unpoison(&app.ingest).snapshot();
    let active_publishers =
        whip_publishers + ingest_stats.active_rtmp_sessions + ingest_stats.active_srt_sessions;
    let dvr = lock_unpoison(&app.dvr).status();
    let swarm = lock_unpoison(&app.swarm).metrics(app.stream_id);
    let meta = lock_unpoison(&app.chat).metadata().clone();
    let dc_viewers = lock_unpoison(&app.dc_hub).peer_count();
    let ws_viewers = app.active_ws_viewers.load(Ordering::Relaxed);
    let p2p_offload_ratio = swarm.origin_offload_ratio;
    let origin_egress_ratio = if swarm.total_p2p_chunks_rx + swarm.total_origin_chunks_rx == 0 {
        1.0
    } else {
        1.0 - p2p_offload_ratio
    };

    Json(MetricsResponse {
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
    })
}

async fn get_metrics_prometheus(State(app): State<AppState>) -> Response {
    let m = get_metrics_json(State(app)).await.0;
    let body = format!(
        "# HELP rtci_live_publishers_active Active WHIP publishers\n\
         # TYPE rtci_live_publishers_active gauge\n\
         rtci_live_publishers_active {}\n\
         # HELP rtci_live_viewers Concurrent viewers\n\
         # TYPE rtci_live_viewers gauge\n\
         rtci_live_viewers {}\n\
         # HELP rtci_live_whep_subscribers Active WHEP media subscribers\n\
         # TYPE rtci_live_whep_subscribers gauge\n\
         rtci_live_whep_subscribers {}\n\
         # HELP rtci_live_swarm_peers_active Active P2P swarm peers\n\
         # TYPE rtci_live_swarm_peers_active gauge\n\
         rtci_live_swarm_peers_active {}\n\
         # HELP rtci_live_swarm_seed_peers Active Tier-0 origin seed peers\n\
         # TYPE rtci_live_swarm_seed_peers gauge\n\
         rtci_live_swarm_seed_peers {}\n\
         # HELP rtci_live_swarm_offload_ratio Fraction of chunks served via P2P (0..1)\n\
         # TYPE rtci_live_swarm_offload_ratio gauge\n\
         rtci_live_swarm_offload_ratio {:.4}\n\
         # HELP rtci_live_swarm_p2p_chunks_rx_total Total verified chunks received P2P\n\
         # TYPE rtci_live_swarm_p2p_chunks_rx_total counter\n\
         rtci_live_swarm_p2p_chunks_rx_total {}\n\
         # HELP rtci_live_swarm_origin_chunks_rx_total Total verified chunks received from Origin\n\
         # TYPE rtci_live_swarm_origin_chunks_rx_total counter\n\
         rtci_live_swarm_origin_chunks_rx_total {}\n",
        m.active_publishers,
        m.viewer_count,
        m.whep_subscribers,
        m.swarm.active_peers,
        m.swarm.seed_peers,
        m.p2p_offload_ratio,
        m.swarm.total_p2p_chunks_rx,
        m.swarm.total_origin_chunks_rx,
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        body,
    )
        .into_response()
}

fn is_admin_bearer(headers: &HeaderMap, expected_token: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| token == expected_token)
}
