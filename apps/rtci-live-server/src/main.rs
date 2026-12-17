#![forbid(unsafe_code)]

use std::net::SocketAddr;

use clap::Parser;
use rtci_live_server::{AppState, ServerConfig, build_router};

#[derive(Parser, Debug)]
#[command(
    name = "rtci-live-server",
    about = "Sub-second WebRTC live broadcast server on rtci 1.1 (WHIP ingest, WHEP/SFU playback, P2P swarm tracker, authoritative moderated chat)"
)]
struct Cli {
    /// HTTP & WebSocket listen address.
    #[arg(long, env = "RTCI_LIVE_HTTP", default_value = "127.0.0.1:8080")]
    http: SocketAddr,
    /// Shared UDP media port for WHIP/WHEP (must be reachable by clients).
    #[arg(long, env = "RTCI_LIVE_UDP", default_value = "127.0.0.1:5000")]
    udp: SocketAddr,
    /// Shared UDP port for WebRTC chat/mod DataChannels (0 = ephemeral).
    #[arg(long, env = "RTCI_LIVE_DC_UDP", default_value = "127.0.0.1:0")]
    dc_udp: SocketAddr,
    /// Optional RTMP 1.0 TCP ingest listen address (e.g. 127.0.0.1:1935).
    #[arg(long, env = "RTCI_LIVE_RTMP", default_value = "127.0.0.1:1935")]
    rtmp_addr: Option<SocketAddr>,
    /// Optional SRT UDP ingest listen address (e.g. 127.0.0.1:9000).
    #[arg(long, env = "RTCI_LIVE_SRT", default_value = "127.0.0.1:9000")]
    srt_addr: Option<SocketAddr>,
    /// Public channel slug (used in /whep/<channel>, /ws/chat/<channel>, /api/streams/<channel>/swarm).
    #[arg(long, env = "RTCI_LIVE_CHANNEL", default_value = "live")]
    channel: String,
    /// Streamer WHIP stream key & bearer token.
    #[arg(long, env = "RTCI_LIVE_STREAM_KEY", default_value = "dev-stream-key")]
    stream_key: String,
    /// Streamer Owner/Moderator bearer token for /api/mod/* and Owner chat privileges.
    #[arg(long, env = "RTCI_LIVE_ADMIN_TOKEN", default_value = "dev-admin-token")]
    admin_token: String,
    /// Initial stream title.
    #[arg(long, env = "RTCI_LIVE_TITLE", default_value = "rtci-live Broadcast")]
    title: String,
    /// Initial stream category.
    #[arg(long, env = "RTCI_LIVE_CATEGORY", default_value = "Technology")]
    category: String,
    /// STUN/TURN server URL advertised in WHIP/WHEP Link headers (repeatable).
    #[arg(long, env = "RTCI_LIVE_ICE_SERVER")]
    ice_server: Vec<String>,
    /// Maximum Tier-0 origin seed peers per stream.
    #[arg(long, env = "RTCI_LIVE_MAX_SEEDS", default_value_t = 4)]
    max_seed_peers: usize,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();

    let config = ServerConfig {
        http_addr: cli.http,
        udp_addr: cli.udp,
        dc_udp_addr: cli.dc_udp,
        rtmp_addr: cli.rtmp_addr,
        srt_addr: cli.srt_addr,
        channel: cli.channel,
        stream_key: cli.stream_key,
        admin_token: cli.admin_token,
        title: cli.title,
        category: cli.category,
        ice_servers: cli.ice_server,
        max_seed_peers: cli.max_seed_peers,
    };

    let (state, driver, dc_socket) = AppState::initialize(config.clone()).await?;
    state.spawn_background_tasks(driver, dc_socket);

    let router = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind(config.http_addr).await?;
    let bound_http = listener.local_addr()?;

    log::info!("rtci-live-server listening on http://{bound_http}");
    log::info!(
        "  WHIP ingest : http://{bound_http}/whip/{} (Authorization: Bearer {})",
        config.stream_key,
        config.stream_key
    );
    if let Some(rtmp) = state.rtmp_addr {
        log::info!(
            "  RTMP ingest : rtmp://{rtmp}/{} (Stream Key: {})",
            config.channel,
            config.stream_key
        );
    }
    if let Some(srt) = state.srt_addr {
        log::info!(
            "  SRT ingest  : srt://{srt}?streamid=#!::r={}/{},m=publish",
            config.channel,
            config.stream_key
        );
    }
    log::info!(
        "  WHEP player : http://{bound_http}/whep/{}",
        config.channel
    );
    log::info!(
        "  Chat WS     : ws://{bound_http}/ws/chat/{}",
        config.channel
    );
    log::info!(
        "  Swarm API   : http://{bound_http}/api/streams/{}/swarm",
        config.channel
    );
    log::info!(
        "  Swarm WS    : ws://{bound_http}/ws/swarm/{}",
        config.channel
    );
    log::info!(
        "  Media UDP   : {} | DataChannel UDP: {}",
        state.media_udp_addr,
        state.dc_udp_addr
    );

    axum::serve(listener, router).await?;
    Ok(())
}
