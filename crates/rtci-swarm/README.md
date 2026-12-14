# `rtci-swarm`

Pure sans-I/O P2P-assisted WebRTC CDN overlay crate for [`rtci`](https://crates.io/crates/rtci) live streaming.

## Features
- **Cryptographically signed media chunks (`OriginSigner` / `ChunkVerifier`)**: Ed25519 signatures over `(stream_id, layer_id, chunk_id, kind, pts_us, flags, frag_count, sha256(payload))` so viewers can never forge or tamper with relayed chunks.
- **Zero-panic deterministic binary framing**: Strict payload bounds and length validation on every wire frame.
- **GOP/keyframe-indexed `RingBuffer`**: Sliding chunk cache with instant `ChunkId` lookup and keyframe-aligned catch-up.
- **Pure sans-I/O `SwarmTracker`**: Bounded-degree (`K = 4..=6`) locality/RTT/upload-aware peer selection, rogue peer quarantine, and origin-fallback triggers.
- **`PeerSession` & `SwarmControl` protocol**: `HAVE`, `WANT`, `CHUNK`, `BACKPRESSURE`, and `STATS` wire messages over WebRTC DataChannels with automatic stall fallback to origin.
