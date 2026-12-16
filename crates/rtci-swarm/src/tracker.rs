//! Pure sans-I/O P2P swarm peer-mesh coordinator (`SwarmTracker`).
//!
//! Tracks active peers per stream, selects bounded-degree (`K = 4..=6`) mesh neighbors using
//! deterministic RTT/ASN/NAT/upload-capacity scoring, quarantines peers reported for forged chunks,
//! evicts stale peers, and signals origin fallback when peer stalls exceed threshold.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::chunk::StreamId;
use crate::protocol::PeerStats;

/// Unique identifier for a viewer or seed peer in the swarm.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PeerId(pub String);

impl PeerId {
    /// Creates a new [`PeerId`].
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Returns the string slice of this peer identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for PeerId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for PeerId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// NAT traversal classification hint supplied by a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    /// Directly reachable public IP.
    Public,
    /// Endpoint-independent / full-cone NAT (hole-punches reliably).
    #[default]
    FullCone,
    /// Endpoint-dependent / symmetric NAT (harder direct P2P).
    Symmetric,
    /// Privacy or firewall mode: never accepts direct P2P peers (uses origin/TURN).
    RelayOnly,
}

/// Network and upload capability hints reported by a peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilities {
    /// Measured RTT to origin in milliseconds.
    pub rtt_ms: u16,
    /// Estimated sustainable upload bandwidth in kbps.
    pub upload_kbps: u32,
    /// NAT traversal classification.
    #[serde(default)]
    pub nat: NatKind,
    /// Optional ISP Autonomous System Number for locality-aware matching.
    #[serde(default)]
    pub asn: Option<u32>,
    /// Optional geographic/metro region tag (e.g. `"us-east"`, `"eu-central"`).
    #[serde(default)]
    pub region: Option<String>,
    /// Whether the peer is on a metered/cellular connection (kept leech-only / leaf).
    #[serde(default)]
    pub metered: bool,
    /// Subscribed simulcast/SVC quality layer (`0` = base/audio, `1..=255` = video layers).
    #[serde(default = "default_layer_id")]
    pub layer_id: u8,
}

fn default_layer_id() -> u8 {
    1
}

impl Default for PeerCapabilities {
    fn default() -> Self {
        Self {
            rtt_ms: 40,
            upload_kbps: 10_000,
            nat: NatKind::FullCone,
            asn: None,
            region: None,
            metered: false,
            layer_id: 1,
        }
    }
}

/// Configuration for [`SwarmTracker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackerConfig {
    /// Minimum desired mesh degree per peer (default: 4).
    pub min_mesh_degree: usize,
    /// Maximum allowed mesh degree per peer (default: 6).
    pub max_mesh_degree: usize,
    /// Maximum number of Tier-0 seed peers fed directly by Origin per stream (default: 4).
    pub max_seed_peers: usize,
    /// Peer inactivity timeout in milliseconds before eviction (default: 15_000).
    pub peer_timeout_ms: u64,
    /// Independent bad-signature reports required to quarantine a peer (default: 2).
    pub max_bad_reports: u32,
    /// Stall duration threshold in milliseconds after which origin fallback triggers (default: 250).
    pub stall_fallback_ms: u64,
}

impl Default for TrackerConfig {
    fn default() -> Self {
        Self {
            min_mesh_degree: 4,
            max_mesh_degree: 6,
            max_seed_peers: 4,
            peer_timeout_ms: 15_000,
            max_bad_reports: 2,
            stall_fallback_ms: 250,
        }
    }
}

/// Summary descriptor returned to a peer for establishing WebRTC DataChannel neighbors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerDescriptor {
    /// Neighbor peer identifier.
    pub peer_id: PeerId,
    /// Mesh tier (`0` = origin seed, `1..` = viewer relay/leaf).
    pub tier: u8,
    /// Reported RTT in milliseconds.
    pub rtt_ms: u16,
    /// Reported upload capacity in kbps.
    pub upload_kbps: u32,
    /// NAT classification hint.
    pub nat: NatKind,
    /// Optional region hint.
    pub region: Option<String>,
}

/// Assignment returned by [`SwarmTracker::register_peer`] and [`SwarmTracker::heartbeat`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmAssignment {
    /// Assigned peer identifier.
    pub peer_id: PeerId,
    /// Stream identifier.
    pub stream_id: StreamId,
    /// `true` if this peer is a Tier-0 seed fed directly by Origin.
    pub is_seed: bool,
    /// Mesh tier (`0` = seed, `1..=4` = mesh).
    pub tier: u8,
    /// Recommended P2P neighbors (bounded by `max_mesh_degree`).
    pub neighbors: Vec<PeerDescriptor>,
    /// `true` if this peer should pull directly from origin (seed, relay-only, or no neighbors).
    pub origin_fallback: bool,
    /// Configured stall threshold (ms) before triggering origin fallback.
    pub stall_fallback_ms: u64,
}

/// Aggregate swarm telemetry for a stream or the whole server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct SwarmMetricsSnapshot {
    /// Currently active (non-quarantined) peers.
    pub active_peers: usize,
    /// Currently active Tier-0 seed peers.
    pub seed_peers: usize,
    /// Quarantined malicious peers.
    pub quarantined_peers: usize,
    /// Total verified chunks received over P2P DataChannels across active peers.
    pub total_p2p_chunks_rx: u64,
    /// Total verified chunks received directly from origin across active peers.
    pub total_origin_chunks_rx: u64,
    /// Total chunks uploaded to peers across active peers.
    pub total_p2p_chunks_tx: u64,
    /// Origin egress offload ratio in `[0.0, 1.0]`: `p2p_rx / (p2p_rx + origin_rx)`.
    pub origin_offload_ratio: f64,
}

#[derive(Debug, Clone)]
struct PeerRecord {
    peer_id: PeerId,
    caps: PeerCapabilities,
    is_seed: bool,
    tier: u8,
    last_seen_ms: u64,
    stats: PeerStats,
    reporters: BTreeSet<PeerId>,
    quarantined: bool,
}

impl PeerRecord {
    fn descriptor(&self) -> PeerDescriptor {
        PeerDescriptor {
            peer_id: self.peer_id.clone(),
            tier: self.tier,
            rtt_ms: self.caps.rtt_ms,
            upload_kbps: self.caps.upload_kbps,
            nat: self.caps.nat,
            region: self.caps.region.clone(),
        }
    }

    fn is_seed_eligible(&self) -> bool {
        !self.quarantined
            && !self.caps.metered
            && self.caps.nat != NatKind::RelayOnly
            && self.caps.upload_kbps >= 2_000
    }
}

#[derive(Debug, Default)]
struct StreamSwarm {
    peers: BTreeMap<PeerId, PeerRecord>,
}

/// Pure sans-I/O peer-mesh coordinator for P2P-assisted WebRTC live broadcasts.
#[derive(Debug)]
pub struct SwarmTracker {
    config: TrackerConfig,
    streams: BTreeMap<StreamId, StreamSwarm>,
}

impl SwarmTracker {
    /// Creates a new tracker with the given configuration.
    pub fn new(config: TrackerConfig) -> Self {
        Self {
            config,
            streams: BTreeMap::new(),
        }
    }

    /// Returns the tracker configuration.
    pub fn config(&self) -> &TrackerConfig {
        &self.config
    }

    /// Registers or refreshes a peer in `stream_id` and returns its deterministic mesh assignment.
    pub fn register_peer(
        &mut self,
        stream_id: StreamId,
        peer_id: PeerId,
        caps: PeerCapabilities,
        now_ms: u64,
    ) -> SwarmAssignment {
        let swarm = self.streams.entry(stream_id).or_default();

        let existing_seed = swarm.peers.get(&peer_id).is_some_and(|p| p.is_seed);
        let active_seeds = swarm
            .peers
            .values()
            .filter(|p| p.is_seed && !p.quarantined && p.peer_id != peer_id)
            .count();

        let can_be_seed =
            !caps.metered && caps.nat != NatKind::RelayOnly && caps.upload_kbps >= 2_000;
        let is_seed = existing_seed || (can_be_seed && active_seeds < self.config.max_seed_peers);
        let tier = if is_seed {
            0
        } else if caps.metered || caps.nat == NatKind::RelayOnly {
            3
        } else {
            1
        };

        let entry = swarm
            .peers
            .entry(peer_id.clone())
            .or_insert_with(|| PeerRecord {
                peer_id: peer_id.clone(),
                caps: caps.clone(),
                is_seed,
                tier,
                last_seen_ms: now_ms,
                stats: PeerStats::default(),
                reporters: BTreeSet::new(),
                quarantined: false,
            });
        entry.caps = caps;
        entry.is_seed = is_seed && !entry.quarantined;
        entry.tier = if entry.is_seed { 0 } else { tier };
        entry.last_seen_ms = now_ms;

        self.build_assignment(stream_id, &peer_id)
    }

    /// Updates a peer's heartbeat timestamp, network hints, and chunk telemetry counters.
    pub fn heartbeat(
        &mut self,
        stream_id: StreamId,
        peer_id: &PeerId,
        rtt_ms: u16,
        upload_kbps: u32,
        stats: PeerStats,
        now_ms: u64,
    ) -> Option<SwarmAssignment> {
        let swarm = self.streams.get_mut(&stream_id)?;
        let peer = swarm.peers.get_mut(peer_id)?;
        peer.caps.rtt_ms = rtt_ms;
        peer.caps.upload_kbps = upload_kbps;
        peer.stats = stats;
        peer.last_seen_ms = now_ms;
        Some(self.build_assignment(stream_id, peer_id))
    }

    /// Removes a peer from `stream_id` and promotes an eligible replacement seed if needed.
    pub fn remove_peer(&mut self, stream_id: StreamId, peer_id: &PeerId) -> bool {
        let Some(swarm) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        let removed = swarm.peers.remove(peer_id).is_some();
        if removed {
            self.rebalance_seeds(stream_id);
        }
        removed
    }

    /// Evicts all peers whose `last_seen_ms` is older than `peer_timeout_ms`.
    pub fn evict_stale(&mut self, now_ms: u64) -> Vec<(StreamId, PeerId)> {
        let timeout = self.config.peer_timeout_ms;
        let mut evicted = Vec::new();
        let stream_ids: Vec<StreamId> = self.streams.keys().copied().collect();

        for sid in stream_ids {
            let mut removed_any = false;
            if let Some(swarm) = self.streams.get_mut(&sid) {
                let stale: Vec<PeerId> = swarm
                    .peers
                    .iter()
                    .filter(|(_, p)| now_ms.saturating_sub(p.last_seen_ms) > timeout)
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in stale {
                    swarm.peers.remove(&id);
                    evicted.push((sid, id));
                    removed_any = true;
                }
            }
            if removed_any {
                self.rebalance_seeds(sid);
            }
        }
        evicted
    }

    /// Records a bad-signature chunk report against `suspect` from `reporter`.
    ///
    /// Returns `true` if `suspect` is now quarantined (demoted from seed and excluded from
    /// peer selection).
    pub fn report_bad_chunk(
        &mut self,
        stream_id: StreamId,
        reporter: &PeerId,
        suspect: &PeerId,
    ) -> bool {
        if reporter == suspect {
            return false;
        }
        let Some(swarm) = self.streams.get_mut(&stream_id) else {
            return false;
        };
        let Some(peer) = swarm.peers.get_mut(suspect) else {
            return false;
        };
        peer.reporters.insert(reporter.clone());
        let should_quarantine = peer.reporters.len() as u32 >= self.config.max_bad_reports;
        if should_quarantine {
            peer.quarantined = true;
            peer.is_seed = false;
            peer.tier = 4;
        }
        let is_quarantined = peer.quarantined;
        if should_quarantine {
            self.rebalance_seeds(stream_id);
        }
        is_quarantined
    }

    /// Returns whether `peer_id` is currently quarantined in `stream_id`.
    pub fn is_quarantined(&self, stream_id: StreamId, peer_id: &PeerId) -> bool {
        self.streams
            .get(&stream_id)
            .and_then(|s| s.peers.get(peer_id))
            .is_some_and(|p| p.quarantined)
    }

    /// Deterministically selects up to `max_count` neighbors for `requester` in `stream_id`.
    ///
    /// Neighbors are scored by:
    /// - Same quality layer (`layer_id`)
    /// - Tier preference (upstream seeds and low-tier relays first)
    /// - Locality bonus (same ASN, same region)
    /// - Upload capacity & NAT friendliness (non-metered, non-symmetric preferred)
    /// - Low RTT
    /// - Deterministic spread tie-breaker based on `(requester, candidate)` so peers distribute
    ///   load evenly across all seeds and relays instead of all piling onto one peer.
    pub fn select_peers(
        &self,
        stream_id: StreamId,
        requester: &PeerId,
        max_count: usize,
    ) -> Vec<PeerDescriptor> {
        let Some(swarm) = self.streams.get(&stream_id) else {
            return Vec::new();
        };
        let Some(req) = swarm.peers.get(requester) else {
            return Vec::new();
        };
        if req.quarantined || req.caps.nat == NatKind::RelayOnly || max_count == 0 {
            return Vec::new();
        }

        let cap = max_count.min(self.config.max_mesh_degree);
        let mut candidates: Vec<(i64, u64, &PeerRecord)> = swarm
            .peers
            .values()
            .filter(|c| {
                c.peer_id != *requester
                    && !c.quarantined
                    && c.caps.nat != NatKind::RelayOnly
                    && c.caps.layer_id == req.caps.layer_id
            })
            .map(|c| {
                let score = score_candidate(req, c);
                let spread = deterministic_spread(requester.as_str(), c.peer_id.as_str());
                (score, spread, c)
            })
            .collect();

        // Sort descending by score, then ascending by deterministic spread hash for even load
        candidates.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.peer_id.cmp(&b.2.peer_id))
        });

        candidates
            .into_iter()
            .take(cap)
            .map(|(_, _, c)| c.descriptor())
            .collect()
    }

    /// Returns `true` when a peer stall duration exceeds the configured origin fallback threshold.
    pub fn should_fallback_to_origin(&self, stall_duration_ms: u64) -> bool {
        stall_duration_ms >= self.config.stall_fallback_ms
    }

    /// Lists all active (non-quarantined) peers currently tracked for `stream_id`.
    pub fn active_peers(&self, stream_id: StreamId) -> Vec<PeerDescriptor> {
        let Some(swarm) = self.streams.get(&stream_id) else {
            return Vec::new();
        };
        swarm
            .peers
            .values()
            .filter(|p| !p.quarantined)
            .map(PeerRecord::descriptor)
            .collect()
    }

    /// Returns the current [`SwarmAssignment`] for `peer_id` in `stream_id`, if registered.
    pub fn assignment_for(&self, stream_id: StreamId, peer_id: &PeerId) -> Option<SwarmAssignment> {
        let swarm = self.streams.get(&stream_id)?;
        if !swarm.peers.contains_key(peer_id) {
            return None;
        }
        Some(self.build_assignment(stream_id, peer_id))
    }

    /// Returns all active (non-quarantined) Tier-0 origin seed peer IDs for `stream_id`.
    pub fn seed_peer_ids(&self, stream_id: StreamId) -> Vec<PeerId> {
        let Some(swarm) = self.streams.get(&stream_id) else {
            return Vec::new();
        };
        swarm
            .peers
            .values()
            .filter(|p| p.is_seed && !p.quarantined)
            .map(|p| p.peer_id.clone())
            .collect()
    }

    /// Returns aggregated telemetry metrics for `stream_id`.
    pub fn metrics(&self, stream_id: StreamId) -> SwarmMetricsSnapshot {
        let Some(swarm) = self.streams.get(&stream_id) else {
            return SwarmMetricsSnapshot::default();
        };
        aggregate_metrics(swarm.peers.values())
    }

    /// Returns aggregated telemetry metrics across all tracked streams.
    pub fn global_metrics(&self) -> SwarmMetricsSnapshot {
        let iter = self.streams.values().flat_map(|s| s.peers.values());
        aggregate_metrics(iter)
    }

    fn build_assignment(&self, stream_id: StreamId, peer_id: &PeerId) -> SwarmAssignment {
        let peer = &self.streams[&stream_id].peers[peer_id];
        let neighbors = self.select_peers(stream_id, peer_id, self.config.max_mesh_degree);
        let origin_fallback =
            peer.is_seed || peer.caps.nat == NatKind::RelayOnly || neighbors.is_empty();
        SwarmAssignment {
            peer_id: peer_id.clone(),
            stream_id,
            is_seed: peer.is_seed,
            tier: peer.tier,
            neighbors,
            origin_fallback,
            stall_fallback_ms: self.config.stall_fallback_ms,
        }
    }

    fn rebalance_seeds(&mut self, stream_id: StreamId) {
        let Some(swarm) = self.streams.get_mut(&stream_id) else {
            return;
        };
        let current_seeds = swarm
            .peers
            .values()
            .filter(|p| p.is_seed && !p.quarantined)
            .count();
        if current_seeds >= self.config.max_seed_peers {
            return;
        }
        let needed = self.config.max_seed_peers - current_seeds;
        let mut eligible: Vec<(u32, u16, PeerId)> = swarm
            .peers
            .values()
            .filter(|p| !p.is_seed && p.is_seed_eligible())
            .map(|p| (p.caps.upload_kbps, p.caps.rtt_ms, p.peer_id.clone()))
            .collect();
        // Highest upload first, lowest RTT second, deterministic PeerId tie-break
        eligible.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        for (_, _, id) in eligible.into_iter().take(needed) {
            if let Some(p) = swarm.peers.get_mut(&id) {
                p.is_seed = true;
                p.tier = 0;
            }
        }
    }
}

fn score_candidate(req: &PeerRecord, cand: &PeerRecord) -> i64 {
    let mut score: i64 = 0;

    // Strongly prefer upstream seeds and low-tier relays
    if cand.is_seed {
        score += 500;
    } else {
        score += (4 - i64::from(cand.tier.min(4))) * 60;
    }

    // Locality bonuses (RFC 7285 ALTO-inspired)
    if req.caps.asn.is_some() && req.caps.asn == cand.caps.asn {
        score += 200;
    }
    if req.caps.region.is_some() && req.caps.region == cand.caps.region {
        score += 120;
    }

    // Upload capacity & metered protection
    if cand.caps.metered {
        score -= 300;
    } else {
        score += i64::from((cand.caps.upload_kbps / 1000).min(100)) * 2;
    }

    // NAT friendliness
    score += match cand.caps.nat {
        NatKind::Public => 80,
        NatKind::FullCone => 50,
        NatKind::Symmetric => -60,
        NatKind::RelayOnly => -10_000,
    };

    // RTT penalty
    score -= i64::from(cand.caps.rtt_ms.min(500)) / 2;

    score
}

/// Deterministic FNV-1a mix of `(requester, candidate)` so peers evenly fan out across
/// equal-tier neighbors without requiring randomness.
fn deterministic_spread(a: &str, b: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in a.bytes().chain([0xFF]).chain(b.bytes()) {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn aggregate_metrics<'a>(peers: impl Iterator<Item = &'a PeerRecord>) -> SwarmMetricsSnapshot {
    let mut snap = SwarmMetricsSnapshot::default();
    for p in peers {
        if p.quarantined {
            snap.quarantined_peers += 1;
            continue;
        }
        snap.active_peers += 1;
        if p.is_seed {
            snap.seed_peers += 1;
        }
        snap.total_p2p_chunks_rx += p.stats.p2p_chunks_rx;
        snap.total_origin_chunks_rx += p.stats.origin_chunks_rx;
        snap.total_p2p_chunks_tx += p.stats.p2p_chunks_tx;
    }
    let total_rx = snap.total_p2p_chunks_rx + snap.total_origin_chunks_rx;
    snap.origin_offload_ratio = if total_rx == 0 {
        0.0
    } else {
        snap.total_p2p_chunks_rx as f64 / total_rx as f64
    };
    snap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_mesh_degree_and_seed_promotion() {
        let mut tracker = SwarmTracker::new(TrackerConfig {
            min_mesh_degree: 4,
            max_mesh_degree: 5,
            max_seed_peers: 2,
            peer_timeout_ms: 10_000,
            max_bad_reports: 2,
            stall_fallback_ms: 250,
        });
        let stream = StreamId::from_name("channel-a");

        for i in 0..10 {
            let assignment = tracker.register_peer(
                stream,
                PeerId::new(format!("peer-{i}")),
                PeerCapabilities {
                    rtt_ms: 20 + (i as u16) * 5,
                    upload_kbps: 20_000,
                    nat: NatKind::Public,
                    asn: Some(64512),
                    region: Some("us-east".into()),
                    metered: false,
                    layer_id: 1,
                },
                1_000,
            );
            assert_eq!(assignment.is_seed, i < 2);
            assert!(assignment.neighbors.len() <= 5);
        }

        // Remove seed peer-0 -> another eligible peer gets promoted to seed
        assert!(tracker.remove_peer(stream, &PeerId::from("peer-0")));
        let metrics = tracker.metrics(stream);
        assert_eq!(metrics.active_peers, 9);
        assert_eq!(metrics.seed_peers, 2);
    }

    #[test]
    fn quarantine_malicious_peer_and_evict_stale() {
        let mut tracker = SwarmTracker::new(TrackerConfig::default());
        let stream = StreamId(1);

        tracker.register_peer(stream, "seed-1".into(), PeerCapabilities::default(), 1_000);
        tracker.register_peer(
            stream,
            "viewer-1".into(),
            PeerCapabilities::default(),
            1_000,
        );
        tracker.register_peer(
            stream,
            "viewer-2".into(),
            PeerCapabilities::default(),
            1_000,
        );
        tracker.register_peer(stream, "rogue".into(), PeerCapabilities::default(), 1_000);

        // One report is not enough to quarantine (default = 2)
        assert!(!tracker.report_bad_chunk(stream, &"viewer-1".into(), &"rogue".into()));
        assert!(!tracker.is_quarantined(stream, &"rogue".into()));

        // Second independent report quarantines rogue peer
        assert!(tracker.report_bad_chunk(stream, &"viewer-2".into(), &"rogue".into()));
        assert!(tracker.is_quarantined(stream, &"rogue".into()));

        // Quarantined peer never appears in neighbor selection
        let peers = tracker.select_peers(stream, &"viewer-1".into(), 6);
        assert!(peers.iter().all(|p| p.peer_id.as_str() != "rogue"));

        // Evict stale after timeout
        let evicted = tracker.evict_stale(20_000);
        assert_eq!(evicted.len(), 4);
    }
}
