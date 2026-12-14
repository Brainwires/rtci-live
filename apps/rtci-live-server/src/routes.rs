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
use rtci_swarm::{PeerCapabilities, PeerId, PeerStats};
use rtci_whip::server::{Endpoint, PatchKind, ServerRequest};
use serde::{Deserialize, Serialize};

use crate::state::{AppState, lock_unpoison, now_unix_ms};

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
        // P2P Swarm tracker signaling (rtci-swarm)
        .route("/api/streams/{channel}/swarm", get(get_swarm_info))
        .route(
            "/api/streams/{channel}/swarm/register",
            post(register_swarm_peer),
        )
        .route(
            "/api/streams/{channel}/swarm/heartbeat",
            post(swarm_heartbeat),
        )
        // Authoritative chat WebSocket fallback
        .route("/ws/chat/{channel}", get(ws_chat_upgrade))
        // Streamer admin / moderation REST API
        .route("/api/channel", get(get_channel_info))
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
    let pk = app.origin_signer.public_key_bytes();
    let pk_hex = hex_encode(&pk);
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
    if let Some(uid) = req.user_id {
        let bonus = (req.stats.p2p_chunks_tx / 10).min(100);
        let ev = lock_unpoison(&app.chat).accrue_channel_points(&uid, 10, bonus);
        if let Some(ev) = ev {
            app.broadcast_event(&ev);
        }
    }

    Ok(Json(assignment))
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
    media_udp_addr: String,
    dc_udp_addr: String,
    snapshot: ServerEvent,
    automod_words: Vec<String>,
    clips: Vec<rtci_live_chat::ClipMarker>,
}

async fn get_channel_info(State(app): State<AppState>) -> Json<ChannelInfoResponse> {
    let ch = &app.config.channel;
    let chat = lock_unpoison(&app.chat);
    Json(ChannelInfoResponse {
        channel: ch.clone(),
        whip_path: format!("/whip/{}", app.config.stream_key),
        whep_path: format!("/whep/{ch}"),
        ws_chat_path: format!("/ws/chat/{ch}"),
        dc_signaling_path: format!("/api/streams/{ch}/dc"),
        swarm_path: format!("/api/streams/{ch}/swarm"),
        media_udp_addr: app.media_udp_addr.to_string(),
        dc_udp_addr: app.dc_udp_addr.to_string(),
        snapshot: chat.snapshot_for("owner"),
        automod_words: chat.automod_words(),
        clips: chat.clips().to_vec(),
    })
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
}

async fn health(State(app): State<AppState>) -> Json<HealthResponse> {
    let meta = lock_unpoison(&app.chat).metadata().clone();
    Json(HealthResponse {
        status: "ok",
        channel: meta.channel,
        is_live: meta.is_live,
        viewer_count: meta.viewer_count,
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
    active_publishers: usize,
    whep_subscribers: usize,
    ws_viewers: u64,
    dc_viewers: usize,
    viewer_count: u64,
    layers: Vec<LayerMetric>,
    swarm: rtci_swarm::SwarmMetricsSnapshot,
    origin_egress_ratio: f64,
    p2p_offload_ratio: f64,
}

async fn get_metrics_json(State(app): State<AppState>) -> Json<MetricsResponse> {
    let now = app.runtime.now();
    let (active_publishers, whep_subscribers, layers) = {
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
        active_publishers,
        whep_subscribers,
        ws_viewers,
        dc_viewers,
        viewer_count: meta.viewer_count,
        layers,
        swarm,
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

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
