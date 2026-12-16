# `rtci-live`

**Sub-second P2P-assisted live broadcast server & reusable WebRTC swarm CDN overlay built on [`rtci 1.1`](https://crates.io/crates/rtci).**

`rtci-live` splits live streaming cleanly into two planes:

1. **Media Plane (P2P-Assisted Offload)**: Ingest via **RFC 9725 WHIP** (OBS Studio, FFmpeg, browser), serve direct low-latency **WHEP** via `rtci-sfu`, and offload 75–90% of egress onto viewer-to-viewer WebRTC DataChannels using **`rtci-swarm`** — where every media chunk is **Ed25519-signed by the origin** so untrusted peers can never forge or tamper with video/audio frames.
2. **Chat, Moderation & Interactive Plane (100% Streamer-Server-Authoritative)**: Every chat message, timeout, ban, message deletion, allowlist speaker grant, poll, prediction, reaction burst, clip marker, and raid flows strictly through the streamer's server (`rtci-live-chat`) over WebRTC `chat`/`mod` DataChannels and WebSocket fallback — viewers **never** send chat P2P.

```text
                    OBS / FFmpeg / Browser
                              │
                   RFC 9725 WHIP (Bearer)
                              ▼
          ┌───────────────────────────────────────┐
          │           rtci-live-server            │
          │  • rtci-sfu Origin (WHIP / WHEP)      │
          │  • rtci-live-chat (Auth / Mod / Polls)│
          │  • rtci-swarm Tracker & Ed25519 Signer│
          │  • Embedded Dark Studio Web UI        │
          └──────────┬─────────────────┬──────────┘
         Direct RTP / Seed Chunks      │ 100% Authoritative Chat,
         + chat & mod DataChannels     │ Moderation & Events
                     ▼                 │
               [Seed Peers]            │
               /    │     \            │
     P2P DataChannels (Ed25519-signed  │
     HAVE / WANT / CHUNK, K = 4..6)    │
             ▼      ▼      ▼           ▼
          [Viewer] [Viewer] [Viewer] ... (Instant Origin Fallback on Stall)
```

---

## Workspace Crates

| Crate | Purpose |
|---|---|
| [`crates/rtci-swarm`](crates/rtci-swarm) | Standalone, pure sans-I/O P2P WebRTC CDN core (`#![forbid(unsafe_code)]`): deterministic binary `Chunk` framing, Ed25519 `OriginSigner`/`ChunkVerifier`, GOP/keyframe-indexed `RingBuffer`, bounded-degree (`K = 4..=6`) `SwarmTracker`, `SwarmControl` (`HAVE`/`WANT`/`CHUNK`/`BACKPRESSURE`/`STATS`), and `PeerSession` with stall-triggered origin fallback. |
| [`crates/rtci-live-chat`](crates/rtci-live-chat) | Pure deterministic server-authoritative chat, moderation, and Twitch-inspired interactive engine (`Owner`/`Moderator`/`Vip`/`Subscriber`/`Viewer`/`Guest`, strict hierarchy, Ban/Timeout/Delete/Clear/Slow/Followers/Sub/Emote/Allowlist-Only speaker control, AutoMod word filter, Pinned messages, Polls, Predictions, Channel Points & Redemptions, Reactions, Clips, Raids, Hosts). |
| [`apps/rtci-live-server`](apps/rtci-live-server) | Single-binary broadcast server on `rtci 1.1.0`, `rtci-sfu 1.1.0`, `rtci-whip 1.1.0`, `rtci-stream-driver 1.1.0`, and `axum 0.8` with embedded Twitch/YouTube-style dark studio UI. |

---

## Quickstart

### 1. Run the Broadcast Server

```bash
CARGO_BUILD_JOBS=2 cargo run -p rtci-live-server -- \
  --http 127.0.0.1:8080 \
  --udp 127.0.0.1:5000 \
  --channel live \
  --stream-key my-secret-stream-key \
  --admin-token my-secret-admin-token \
  --title "Rust Live Coding" \
  --category "Software & Game Development"
```

Open **`http://127.0.0.1:8080/`** in your browser:
- Click **Go Live Studio** to publish straight from your webcam/screen via browser WHIP, or copy the OBS WHIP URL.
- Paste `my-secret-admin-token` into the chat sidebar's **Admin token** field and click **Join** to unlock Owner moderation controls (`Timeout`, `Ban`, `Delete`, `Pin`, `Allow Speak`, `Slow Mode`, `Allowlist Only`, `Create Poll`).

### 2. Stream from OBS Studio (RFC 9725 WHIP)

1. Open **OBS Studio → Settings → Stream**
2. **Service**: `WHIP`
3. **Server**: `http://127.0.0.1:8080/whip/my-secret-stream-key`
4. **Bearer Token**: `my-secret-stream-key`
5. Click **Start Streaming** — viewers clicking **Watch (WHEP)** receive sub-second video & audio!

### 3. CLI / `curl` API Examples

```bash
# Health check
curl -s http://127.0.0.1:8080/health | jq

# Live JSON metrics (viewers, active publishers, P2P offload ratio vs origin egress)
curl -s http://127.0.0.1:8080/api/metrics | jq

# Prometheus scrape endpoint
curl -s http://127.0.0.1:8080/metrics

# Inspect P2P swarm tracker & Ed25519 origin public key
curl -s http://127.0.0.1:8080/api/streams/live/swarm | jq

# Enable Allowlist-Only speaker mode (Owner controls exactly who can speak)
curl -s -X POST http://127.0.0.1:8080/api/mod/action \
  -H "Authorization: Bearer my-secret-admin-token" \
  -H "Content-Type: application/json" \
  -d '{"action":"set_allowlist_only","enabled":true}' | jq

# Explicitly grant speaking permission to a viewer
curl -s -X POST http://127.0.0.1:8080/api/mod/action \
  -H "Authorization: Bearer my-secret-admin-token" \
  -H "Content-Type: application/json" \
  -d '{"action":"grant_speak","target":"alice"}' | jq

# Create a live viewer poll
curl -s -X POST http://127.0.0.1:8080/api/mod/poll \
  -H "Authorization: Bearer my-secret-admin-token" \
  -H "Content-Type: application/json" \
  -d '{"op":"create","question":"Next topic?","options":["AV1 SVC","eBPF TURN","WASM Player"],"duration_secs":120}' | jq
```

---

## Using `rtci-swarm` Standalone

`crates/rtci-swarm` is designed for standalone reuse in any `rtci` or WebRTC DataChannel application:

```rust
use rtci_swarm::{
    ChunkFlags, ChunkId, MediaKind, OriginSigner, RingBuffer, StreamId,
};

let stream_id = StreamId::from_name("live");
let signer = OriginSigner::generate();
let verifier = signer.verifier_for_stream(stream_id);

let chunk = signer.sign_chunk(
    stream_id,
    1,
    ChunkId::new(1, 0, 0),
    MediaKind::Video,
    33_333,
    ChunkFlags::KEYFRAME.union(ChunkFlags::END_OF_FRAME),
    1,
    b"encoded-video-frame".to_vec(),
)?;

let wire_bytes = chunk.encode()?;
let decoded = rtci_swarm::Chunk::decode(&wire_bytes)?;
verifier.verify(&decoded)?; // Fails closed on any 1-bit tamper!

let mut cache = RingBuffer::default_live();
cache.insert(decoded);
```

---

## Development & Verification

```bash
CARGO_BUILD_JOBS=2 cargo fmt --all --check
CARGO_BUILD_JOBS=2 cargo clippy --workspace --all-targets -- -D warnings
CARGO_BUILD_JOBS=2 cargo test --workspace
```

## License

Dual-licensed under either **MIT** ([LICENSE-MIT](LICENSE-MIT)) or **Apache-2.0** ([LICENSE-APACHE](LICENSE-APACHE)) at your option.
