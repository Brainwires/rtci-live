//! Live WebSocket signaling & origin-seed chunk hub for `rtci-swarm`.
//!
//! Tracks active browser/native swarm signaling WebSockets over bounded outbound channels,
//! relays WebRTC SDP/ICE offers and answers between peers, pushes incremental
//! [`SwarmAssignment`] updates only to affected peers, and delivers Ed25519-signed
//! [`SwarmControl::Chunk`] binary frames exclusively to Tier-0 `Seed` peers while retaining
//! a bounded [`RingBuffer`] for deadline-based origin fallback.

use std::collections::HashMap;

use rtci_swarm::{
    Chunk, ChunkFlags, ChunkId, MAX_CHUNK_PAYLOAD_BYTES, MediaKind, OriginSigner, PeerId,
    RingBuffer, StreamId, SwarmAssignment, SwarmControl, SwarmError, SwarmTracker,
};
use serde_json::json;
use tokio::sync::mpsc;

/// Bounded per-peer outbound WebSocket queue depth for `/ws/swarm/{channel}`.
pub const SWARM_WS_QUEUE_CAPACITY: usize = 128;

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
    peers: HashMap<String, mpsc::Sender<SwarmWsOutbound>>,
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

    /// Registers a peer's bounded live WebSocket outbound sender.
    pub fn register_ws(&mut self, peer_id: String, tx: mpsc::Sender<SwarmWsOutbound>) {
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
    /// from `from` to `to`. Returns `true` if `to` was connected and had queue capacity.
    pub fn relay_signal(&self, from: &str, to: &str, payload: serde_json::Value) -> bool {
        let Some(tx) = self.peers.get(to) else {
            return false;
        };
        let msg = json!({
            "type": "signal",
            "from": from,
            "payload": payload,
        });
        tx.try_send(SwarmWsOutbound::Text(msg.to_string())).is_ok()
    }

    /// Pushes incremental JSON `assignment` updates ONLY to the affected peers in `assignments`.
    /// Drops updates cleanly on slow peers via `try_send` rather than growing unbounded queues.
    pub fn push_assignments(
        &self,
        assignments: &[SwarmAssignment],
        stream_id: StreamId,
        origin_public_key_hex: &str,
    ) -> usize {
        let mut sent = 0;
        for assignment in assignments {
            if let Some(tx) = self.peers.get(assignment.peer_id.as_str()) {
                let msg = json!({
                    "type": "assignment",
                    "assignment": assignment,
                    "stream_id": stream_id.0,
                    "origin_public_key_hex": origin_public_key_hex,
                });
                if tx.try_send(SwarmWsOutbound::Text(msg.to_string())).is_ok() {
                    sent += 1;
                }
            }
        }
        sent
    }

    /// Pushes current JSON `assignment` snapshots only to the specified peer IDs.
    pub fn push_assignments_for_peers(
        &self,
        tracker: &SwarmTracker,
        stream_id: StreamId,
        peer_ids: &[PeerId],
        origin_public_key_hex: &str,
    ) -> usize {
        let mut sent = 0;
        for peer_id in peer_ids {
            if let Some(tx) = self.peers.get(peer_id.as_str())
                && let Some(assignment) = tracker.assignment_for(stream_id, peer_id)
            {
                let msg = json!({
                    "type": "assignment",
                    "assignment": assignment,
                    "stream_id": stream_id.0,
                    "origin_public_key_hex": origin_public_key_hex,
                });
                if tx.try_send(SwarmWsOutbound::Text(msg.to_string())).is_ok() {
                    sent += 1;
                }
            }
        }
        sent
    }

    /// Signs a new monotonically ordered [`Chunk`] (splitting into fragments if `payload`
    /// exceeds [`MAX_CHUNK_PAYLOAD_BYTES`]) using real media `pts_us` and GOP keyframe
    /// boundaries, stores it in the origin fallback ring buffer, and returns every
    /// `(chunk, SwarmControl::Chunk wire bytes)` produced.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_origin_chunk_with_meta(
        &mut self,
        signer: &OriginSigner,
        stream_id: StreamId,
        payload: Vec<u8>,
        kind: MediaKind,
        pts_us: u64,
        is_keyframe: bool,
        end_of_gop: bool,
    ) -> Result<Vec<(Chunk, Vec<u8>)>, SwarmError> {
        if is_keyframe && self.frames_emitted > 0 && self.next_frame > 0 {
            self.next_gop = self.next_gop.wrapping_add(1).max(1);
            self.next_frame = 0;
        }

        let gop_seq = self.next_gop;
        let frame_idx = self.next_frame;
        self.next_frame = self.next_frame.saturating_add(1);
        if end_of_gop || self.next_frame == u16::MAX {
            self.next_frame = 0;
            self.next_gop = self.next_gop.wrapping_add(1).max(1);
        }
        self.frames_emitted = self.frames_emitted.saturating_add(1);

        let slices: Vec<&[u8]> = if payload.len() <= MAX_CHUNK_PAYLOAD_BYTES {
            vec![payload.as_slice()]
        } else {
            payload.chunks(MAX_CHUNK_PAYLOAD_BYTES).collect()
        };
        let frag_count = u16::try_from(slices.len()).unwrap_or(u16::MAX);
        let mut results = Vec::with_capacity(slices.len());

        for (idx, slice) in slices.into_iter().take(usize::from(u16::MAX)).enumerate() {
            let frag_idx = idx as u16;
            let mut flags = ChunkFlags::NONE;
            if is_keyframe && frag_idx == 0 {
                flags = flags.union(ChunkFlags::KEYFRAME);
            }
            if frag_idx + 1 == frag_count {
                flags = flags.union(ChunkFlags::END_OF_FRAME);
                if end_of_gop {
                    flags = flags.union(ChunkFlags::END_OF_GOP);
                }
            }
            let chunk = signer.sign_chunk(
                stream_id,
                1,
                ChunkId::new(gop_seq, frame_idx, frag_idx),
                kind,
                pts_us,
                flags,
                frag_count,
                slice.to_vec(),
            )?;
            self.origin_cache.insert(chunk.clone());
            let wire = SwarmControl::Chunk(chunk.clone()).encode()?;
            results.push((chunk, wire));
        }

        Ok(results)
    }

    /// Convenience helper for synthetic/test chunk emission (e.g., `/swarm/emit-test-chunk`).
    pub fn emit_origin_chunk(
        &mut self,
        signer: &OriginSigner,
        stream_id: StreamId,
        payload: Vec<u8>,
        kind: MediaKind,
    ) -> Result<(Chunk, Vec<u8>), SwarmError> {
        let is_keyframe = self.next_frame == 0;
        let end_of_gop = self.next_frame >= 29;
        let pts_us = self.frames_emitted.saturating_mul(33_333);
        let mut emitted = self.emit_origin_chunk_with_meta(
            signer,
            stream_id,
            payload,
            kind,
            pts_us,
            is_keyframe,
            end_of_gop,
        )?;
        Ok(emitted.remove(0))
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
                && tx.try_send(SwarmWsOutbound::Binary(wire.to_vec())).is_ok()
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
