//! Pure sans-I/O peer DataChannel session state machine (`PeerSession`).
//!
//! Coordinates cryptographic verification (`ChunkVerifier`), local GOP caching (`RingBuffer`),
//! `HAVE` / `WANT` / `CHUNK` / `BACKPRESSURE` / `STATS` message exchange, and automatic origin
//! fallback when a requested chunk stalls past the configured deadline.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::chunk::{Chunk, ChunkId, ChunkVerifier, StreamId};
use crate::error::SwarmError;
use crate::protocol::{MAX_HAVE_IDS, MAX_WANT_IDS, PeerStats, SwarmControl};
use crate::ring_buffer::RingBuffer;
use crate::tracker::PeerId;

/// Destination for an outbound [`SwarmControl`] message produced by [`PeerSession`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PeerTarget {
    /// Send over a WebRTC DataChannel to a P2P neighbor.
    Peer(PeerId),
    /// Fetch directly from the streamer's Origin fallback channel.
    Origin,
}

/// High-level event emitted by [`PeerSession::handle_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// No notable state transition (e.g., duplicate chunk or stats update).
    None,
    /// A brand-new verified media chunk was accepted into the local ring buffer.
    ChunkReceived {
        /// Accepted chunk identifier.
        chunk_id: ChunkId,
        /// Whether this chunk came from a P2P neighbor (`true`) or Origin (`false`).
        from_peer: bool,
    },
    /// A neighbor delivered a forged/corrupted chunk that failed signature verification.
    BadChunkFromPeer {
        /// Malicious or buggy neighbor peer ID.
        peer_id: PeerId,
        /// Verification error encountered.
        error: SwarmError,
    },
    /// Neighbor sent updated stats.
    PeerStatsUpdated {
        /// Neighbor peer ID.
        peer_id: PeerId,
        /// Reported stats.
        stats: PeerStats,
    },
}

#[derive(Debug, Default)]
struct NeighborState {
    known_chunks: BTreeSet<ChunkId>,
    paused_by_remote: bool,
    last_stats: PeerStats,
}

#[derive(Debug, Clone)]
struct PendingWant {
    requested_at_ms: u64,
    from_peer: PeerId,
    escalated_to_origin: bool,
}

/// Sans-I/O P2P swarm session for a single viewer or seed peer.
#[derive(Debug)]
pub struct PeerSession {
    peer_id: PeerId,
    stream_id: StreamId,
    layer_id: u8,
    is_seed: bool,
    verifier: ChunkVerifier,
    buffer: RingBuffer,
    neighbors: BTreeMap<PeerId, NeighborState>,
    pending_wants: BTreeMap<ChunkId, PendingWant>,
    outbox: VecDeque<(PeerTarget, SwarmControl)>,
    stall_fallback_ms: u64,
    stats: PeerStats,
}

impl PeerSession {
    /// Creates a new peer session.
    pub fn new(
        peer_id: PeerId,
        stream_id: StreamId,
        layer_id: u8,
        is_seed: bool,
        verifier: ChunkVerifier,
        buffer: RingBuffer,
        stall_fallback_ms: u64,
    ) -> Self {
        Self {
            peer_id,
            stream_id,
            layer_id,
            is_seed,
            verifier: verifier.with_expected_stream(stream_id),
            buffer,
            neighbors: BTreeMap::new(),
            pending_wants: BTreeMap::new(),
            outbox: VecDeque::new(),
            stall_fallback_ms,
            stats: PeerStats::default(),
        }
    }

    /// Returns this session's peer ID.
    pub fn peer_id(&self) -> &PeerId {
        &self.peer_id
    }

    /// Returns whether this session is a Tier-0 seed peer.
    pub fn is_seed(&self) -> bool {
        self.is_seed
    }

    /// Returns a reference to the verified chunk ring buffer.
    pub fn buffer(&self) -> &RingBuffer {
        &self.buffer
    }

    /// Returns current peer telemetry counters.
    pub fn stats(&self) -> PeerStats {
        self.stats
    }

    /// Updates local RTT and upload capacity hints included in `STATS` messages.
    pub fn update_network_hints(&mut self, rtt_ms: u16, upload_kbps: u32) {
        self.stats.rtt_ms = rtt_ms;
        self.stats.upload_kbps = upload_kbps;
    }

    /// Returns the peer's local P2P offload ratio in `[0.0, 1.0]`.
    pub fn offload_ratio(&self) -> f64 {
        let total = self.stats.p2p_chunks_rx + self.stats.origin_chunks_rx;
        if total == 0 {
            0.0
        } else {
            self.stats.p2p_chunks_rx as f64 / total as f64
        }
    }

    /// Adds a connected P2P DataChannel neighbor and immediately advertises local chunks if any.
    pub fn add_neighbor(&mut self, peer_id: PeerId) {
        if peer_id == self.peer_id {
            return;
        }
        let is_new = !self.neighbors.contains_key(&peer_id);
        self.neighbors.entry(peer_id.clone()).or_default();
        if is_new && let Some(latest) = self.buffer.latest_id() {
            let available = self.buffer.recent_ids(MAX_HAVE_IDS);
            self.outbox.push_back((
                PeerTarget::Peer(peer_id),
                SwarmControl::Have {
                    stream_id: self.stream_id,
                    layer_id: self.layer_id,
                    latest,
                    available,
                },
            ));
        }
    }

    /// Removes a disconnected or quarantined neighbor.
    pub fn remove_neighbor(&mut self, peer_id: &PeerId) {
        self.neighbors.remove(peer_id);
        self.pending_wants.retain(|_, w| w.from_peer != *peer_id);
    }

    /// Returns the number of active connected neighbors.
    pub fn neighbor_count(&self) -> usize {
        self.neighbors.len()
    }

    /// Ingests a chunk delivered directly from Origin (seed push or fallback repair).
    ///
    /// Verifies the Ed25519 signature, caches in [`RingBuffer`], and gossips `HAVE` to all
    /// connected neighbors.
    pub fn ingest_from_origin(&mut self, chunk: Chunk) -> Result<bool, SwarmError> {
        self.verifier.verify(&chunk)?;
        let id = chunk.header.chunk_id;
        self.pending_wants.remove(&id);
        if !self.buffer.insert(chunk) {
            return Ok(false);
        }
        self.stats.origin_chunks_rx += 1;
        self.announce_have_to_neighbors(id);
        Ok(true)
    }

    /// Handles an incoming [`SwarmControl`] message from neighbor `from`.
    pub fn handle_message(
        &mut self,
        from: &PeerId,
        msg: SwarmControl,
        now_ms: u64,
    ) -> SessionEvent {
        if !self.neighbors.contains_key(from) {
            self.neighbors
                .insert(from.clone(), NeighborState::default());
        }

        match msg {
            SwarmControl::Have {
                stream_id,
                layer_id,
                latest,
                available,
            } => {
                if stream_id != self.stream_id || layer_id != self.layer_id {
                    return SessionEvent::None;
                }
                let mut to_request = Vec::new();
                if let Some(neighbor) = self.neighbors.get_mut(from) {
                    neighbor.known_chunks.insert(latest);
                    for id in &available {
                        neighbor.known_chunks.insert(*id);
                    }
                }
                for id in available.into_iter().chain(std::iter::once(latest)) {
                    if !self.buffer.contains(id)
                        && !self.pending_wants.contains_key(&id)
                        && to_request.len() < MAX_WANT_IDS
                        && !to_request.contains(&id)
                    {
                        to_request.push(id);
                    }
                }
                if !to_request.is_empty() {
                    for &id in &to_request {
                        self.pending_wants.insert(
                            id,
                            PendingWant {
                                requested_at_ms: now_ms,
                                from_peer: from.clone(),
                                escalated_to_origin: false,
                            },
                        );
                    }
                    self.outbox.push_back((
                        PeerTarget::Peer(from.clone()),
                        SwarmControl::Want {
                            stream_id: self.stream_id,
                            layer_id: self.layer_id,
                            chunks: to_request,
                            deadline_ms: self.stall_fallback_ms.min(u16::MAX as u64) as u16,
                        },
                    ));
                }
                SessionEvent::None
            }
            SwarmControl::Want {
                stream_id,
                layer_id,
                chunks,
                ..
            } => {
                if stream_id != self.stream_id || layer_id != self.layer_id {
                    return SessionEvent::None;
                }
                let paused = self.neighbors.get(from).is_some_and(|n| n.paused_by_remote);
                if paused {
                    return SessionEvent::None;
                }
                for id in chunks.into_iter().take(MAX_WANT_IDS) {
                    if let Some(chunk) = self.buffer.get(id).cloned() {
                        self.stats.p2p_chunks_tx += 1;
                        self.outbox.push_back((
                            PeerTarget::Peer(from.clone()),
                            SwarmControl::Chunk(chunk),
                        ));
                    }
                }
                SessionEvent::None
            }
            SwarmControl::Chunk(chunk) => {
                if let Err(err) = self.verifier.verify(&chunk) {
                    self.stats.dropped_invalid += 1;
                    return SessionEvent::BadChunkFromPeer {
                        peer_id: from.clone(),
                        error: err,
                    };
                }
                let id = chunk.header.chunk_id;
                self.pending_wants.remove(&id);
                if !self.buffer.insert(chunk) {
                    return SessionEvent::None;
                }
                self.stats.p2p_chunks_rx += 1;
                self.announce_have_to_neighbors_except(id, Some(from));
                SessionEvent::ChunkReceived {
                    chunk_id: id,
                    from_peer: true,
                }
            }
            SwarmControl::Backpressure { paused, .. } => {
                if let Some(neighbor) = self.neighbors.get_mut(from) {
                    neighbor.paused_by_remote = paused;
                }
                SessionEvent::None
            }
            SwarmControl::Stats(stats) => {
                if let Some(neighbor) = self.neighbors.get_mut(from) {
                    neighbor.last_stats = stats;
                }
                SessionEvent::PeerStatsUpdated {
                    peer_id: from.clone(),
                    stats,
                }
            }
        }
    }

    /// Advances timers and triggers origin fallback for any pending `WANT` stalled past
    /// `stall_fallback_ms`.
    pub fn tick(&mut self, now_ms: u64) {
        let mut fallback_ids = Vec::new();
        for (&chunk_id, pending) in &mut self.pending_wants {
            if !pending.escalated_to_origin
                && now_ms.saturating_sub(pending.requested_at_ms) >= self.stall_fallback_ms
            {
                pending.escalated_to_origin = true;
                fallback_ids.push(chunk_id);
                if fallback_ids.len() >= MAX_WANT_IDS {
                    break;
                }
            }
        }
        if !fallback_ids.is_empty() {
            self.outbox.push_back((
                PeerTarget::Origin,
                SwarmControl::Want {
                    stream_id: self.stream_id,
                    layer_id: self.layer_id,
                    chunks: fallback_ids,
                    deadline_ms: 0,
                },
            ));
        }
    }

    /// Sends a backpressure signal to a neighbor.
    pub fn send_backpressure(
        &mut self,
        peer_id: PeerId,
        paused: bool,
        suggested_rate_kbps: u32,
        queue_depth: u16,
    ) {
        self.outbox.push_back((
            PeerTarget::Peer(peer_id),
            SwarmControl::Backpressure {
                paused,
                suggested_rate_kbps,
                queue_depth,
            },
        ));
    }

    /// Queues a `STATS` message to all connected neighbors.
    pub fn broadcast_stats(&mut self) {
        let stats = self.stats;
        let targets: Vec<PeerId> = self.neighbors.keys().cloned().collect();
        for peer in targets {
            self.outbox
                .push_back((PeerTarget::Peer(peer), SwarmControl::Stats(stats)));
        }
    }

    /// Pops the next outbound message queued for transmission.
    pub fn poll_outbound(&mut self) -> Option<(PeerTarget, SwarmControl)> {
        self.outbox.pop_front()
    }

    fn announce_have_to_neighbors(&mut self, latest: ChunkId) {
        self.announce_have_to_neighbors_except(latest, None);
    }

    fn announce_have_to_neighbors_except(&mut self, latest: ChunkId, skip: Option<&PeerId>) {
        let targets: Vec<PeerId> = self
            .neighbors
            .iter()
            .filter(|(id, state)| {
                skip != Some(*id)
                    && !state.paused_by_remote
                    && !state.known_chunks.contains(&latest)
            })
            .map(|(id, _)| id.clone())
            .collect();

        for target in targets {
            self.outbox.push_back((
                PeerTarget::Peer(target),
                SwarmControl::Have {
                    stream_id: self.stream_id,
                    layer_id: self.layer_id,
                    latest,
                    available: vec![latest],
                },
            ));
        }
    }
}
