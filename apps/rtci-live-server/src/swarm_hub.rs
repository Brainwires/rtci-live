//! Live WebSocket signaling & origin-seed chunk hub for `rtci-swarm`.
//!
//! Tracks active browser/native swarm signaling WebSockets, relays WebRTC SDP/ICE offers and
//! answers between peers, pushes fresh [`SwarmAssignment`] snapshots whenever mesh membership
//! changes, and delivers Ed25519-signed [`SwarmControl::Chunk`] binary frames exclusively to
//! Tier-0 `Seed` peers while retaining a bounded [`RingBuffer`] for deadline-based origin fallback.

use std::collections::HashMap;

use rtci_swarm::{
    Chunk, ChunkFlags, ChunkId, MediaKind, OriginSigner, PeerId, RingBuffer, StreamId,
    SwarmControl, SwarmError, SwarmTracker,
};
use serde_json::json;
use tokio::sync::mpsc;

/// Outbound WebSocket frame queued for a connected swarm signaling peer.
#[derive(Debug, Clone)]
pub enum SwarmWsOutbound {
    /// JSON control message (`assignment`, `signal`, `pong`).
    Text(String),
    /// Binary `SwarmControl::Chunk` frame pushed to Tier-0 origin `Seed` peers.
    Binary(Vec<u8>),
}

/// Manages live swarm signaling connections and signed origin chunk generation/caching.
pub struct SwarmHub {
    peers: HashMap<String, mpsc::UnboundedSender<SwarmWsOutbound>>,
    origin_cache: RingBuffer,
    next_gop: u32,
    next_frame: u16,
    frames_emitted: u64,
}

impl Default for SwarmHub {
    fn default() -> Self {
        Self::new()
    }
}

impl SwarmHub {
    /// Creates an empty [`SwarmHub`] with a default live ring buffer.
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
            origin_cache: RingBuffer::default_live(),
            next_gop: 1,
            next_frame: 0,
            frames_emitted: 0,
        }
    }

    /// Registers a peer's live WebSocket outbound sender.
    pub fn register_ws(&mut self, peer_id: String, tx: mpsc::UnboundedSender<SwarmWsOutbound>) {
        self.peers.insert(peer_id, tx);
    }

    /// Removes a peer's WebSocket outbound sender.
    pub fn unregister_ws(&mut self, peer_id: &str) {
        self.peers.remove(peer_id);
    }

    /// Number of peers currently connected on `/ws/swarm/{channel}`.
    pub fn connected_peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Relays a WebRTC signaling payload (SDP offer/answer, ICE candidate, or peer hello)
    /// from `from` to `to`. Returns `true` if `to` was connected and queued.
    pub fn relay_signal(&self, from: &str, to: &str, payload: serde_json::Value) -> bool {
        let Some(tx) = self.peers.get(to) else {
            return false;
        };
        let msg = json!({
            "type": "signal",
            "from": from,
            "payload": payload,
        });
        tx.send(SwarmWsOutbound::Text(msg.to_string())).is_ok()
    }

    /// Sends a JSON `assignment` message to every connected swarm WebSocket peer using the
    /// tracker's latest topology snapshot.
    pub fn broadcast_assignments(
        &self,
        tracker: &SwarmTracker,
        stream_id: StreamId,
        origin_public_key_hex: &str,
    ) {
        for (peer_id, tx) in &self.peers {
            if let Some(assignment) =
                tracker.assignment_for(stream_id, &PeerId::new(peer_id.clone()))
            {
                let msg = json!({
                    "type": "assignment",
                    "assignment": assignment,
                    "stream_id": stream_id.0,
                    "origin_public_key_hex": origin_public_key_hex,
                });
                let _ = tx.send(SwarmWsOutbound::Text(msg.to_string()));
            }
        }
    }

    /// Signs a new monotonically ordered [`Chunk`] with `signer`, stores it in the bounded
    /// origin fallback cache, and returns `(chunk, SwarmControl::Chunk wire bytes)`.
    pub fn emit_origin_chunk(
        &mut self,
        signer: &OriginSigner,
        stream_id: StreamId,
        payload: Vec<u8>,
        kind: MediaKind,
    ) -> Result<(Chunk, Vec<u8>), SwarmError> {
        let gop_seq = self.next_gop;
        let frame_idx = self.next_frame;
        self.next_frame += 1;
        if self.next_frame >= 30 {
            self.next_frame = 0;
            self.next_gop = self.next_gop.wrapping_add(1).max(1);
        }

        let pts_us = self.frames_emitted.saturating_mul(33_333);
        self.frames_emitted = self.frames_emitted.saturating_add(1);

        let flags = if frame_idx == 0 {
            ChunkFlags::KEYFRAME.union(ChunkFlags::END_OF_FRAME)
        } else if frame_idx == 29 {
            ChunkFlags::END_OF_FRAME.union(ChunkFlags::END_OF_GOP)
        } else {
            ChunkFlags::END_OF_FRAME
        };

        let chunk = signer.sign_chunk(
            stream_id,
            1,
            ChunkId::new(gop_seq, frame_idx, 0),
            kind,
            pts_us,
            flags,
            1,
            payload,
        )?;
        self.origin_cache.insert(chunk.clone());
        let wire = SwarmControl::Chunk(chunk.clone()).encode()?;
        Ok((chunk, wire))
    }

    /// Pushes an encoded `SwarmControl::Chunk` binary frame exclusively to Tier-0 `Seed` peers.
    ///
    /// Tier-1+ `Mesh` and `Leaf` peers never receive origin pushes here; they fetch chunks over
    /// browser-to-browser P2P `RTCDataChannel("swarm")` (falling back to HTTP origin chunk fetch
    /// only if a playout deadline expires).
    pub fn push_chunk_to_seeds(&self, seed_peers: &[PeerId], wire: &[u8]) -> usize {
        let mut sent = 0;
        for seed in seed_peers {
            if let Some(tx) = self.peers.get(seed.as_str())
                && tx.send(SwarmWsOutbound::Binary(wire.to_vec())).is_ok()
            {
                sent += 1;
            }
        }
        sent
    }

    /// Looks up a previously emitted signed chunk in the origin fallback ring buffer.
    pub fn get_cached_chunk(&self, gop: u32, frame: u16) -> Option<Chunk> {
        self.origin_cache.get(ChunkId::new(gop, frame, 0)).cloned()
    }
}

/// Lowercase hex encoder for raw cryptographic keys.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}
