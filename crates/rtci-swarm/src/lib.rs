#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure sans-I/O P2P-assisted WebRTC CDN overlay crate.
//!
//! `rtci-swarm` lets a single live broadcast origin offload 75–90% of video/audio egress onto
//! viewer-to-viewer WebRTC DataChannels while guaranteeing cryptographic media authenticity:
//!
//! - [`chunk`]: deterministic binary framing for [`Chunk`], [`ChunkHeader`], [`ChunkId`],
//!   [`MediaKind`], plus Ed25519 [`OriginSigner`] and [`ChunkVerifier`].
//! - [`ring_buffer`]: fixed-capacity GOP/keyframe-indexed sliding [`RingBuffer`].
//! - [`tracker`]: pure sans-I/O [`SwarmTracker`] managing bounded-degree (`K = 4..=6`) peer
//!   selection, locality/RTT scoring, rogue peer quarantine, and origin-fallback thresholds.
//! - [`protocol`]: deterministic binary [`SwarmControl`] messages (`HAVE`, `WANT`, `CHUNK`,
//!   `BACKPRESSURE`, `STATS`).
//! - [`session`]: sans-I/O [`PeerSession`] driving gossip/pull propagation and stall fallback.

pub mod chunk;
pub mod error;
pub mod protocol;
pub mod ring_buffer;
pub mod session;
pub mod tracker;

pub use chunk::{
    CHUNK_HEADER_WIRE_LEN, CHUNK_MAGIC, CHUNK_WIRE_VERSION, Chunk, ChunkFlags, ChunkHeader,
    ChunkId, ChunkVerifier, MAX_CHUNK_PAYLOAD_BYTES, MediaKind, OriginSigner, StreamId,
    chunk_signing_digest,
};
pub use error::SwarmError;
pub use protocol::{MAX_HAVE_IDS, MAX_WANT_IDS, PeerStats, SwarmControl};
pub use ring_buffer::RingBuffer;
pub use session::{PeerSession, PeerTarget, SessionEvent};
pub use tracker::{
    NatKind, PeerCapabilities, PeerDescriptor, PeerId, SwarmAssignment, SwarmMetricsSnapshot,
    SwarmTracker, TrackerConfig,
};
