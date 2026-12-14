//! Deterministic binary wire protocol (`SwarmControl`) for WebRTC DataChannel peer exchange.

use serde::{Deserialize, Serialize};

use crate::chunk::{Chunk, ChunkId, MAX_CHUNK_PAYLOAD_BYTES, StreamId};
use crate::error::SwarmError;

/// Maximum chunk IDs carried in a single `HAVE` announcement.
pub const MAX_HAVE_IDS: usize = 256;

/// Maximum chunk IDs requested in a single `WANT` message.
pub const MAX_WANT_IDS: usize = 64;

const TAG_HAVE: u8 = 1;
const TAG_WANT: u8 = 2;
const TAG_CHUNK: u8 = 3;
const TAG_BACKPRESSURE: u8 = 4;
const TAG_STATS: u8 = 5;

/// Telemetry summary exchanged via [`SwarmControl::Stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PeerStats {
    /// Smoothed round-trip time estimate in milliseconds.
    pub rtt_ms: u16,
    /// Estimated sustainable upload capacity in kbps.
    pub upload_kbps: u32,
    /// Total verified media chunks received from P2P neighbors.
    pub p2p_chunks_rx: u64,
    /// Total verified media chunks fetched directly from Origin.
    pub origin_chunks_rx: u64,
    /// Total media chunks served to P2P neighbors.
    pub p2p_chunks_tx: u64,
    /// Total invalid/forged chunks rejected by [`crate::ChunkVerifier`].
    pub dropped_invalid: u32,
}

/// Wire messages exchanged between peers (and origin fallback) over WebRTC DataChannels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwarmControl {
    /// Announces recently available chunks for gossip/pull discovery.
    Have {
        /// Stream identifier.
        stream_id: StreamId,
        /// Quality layer identifier.
        layer_id: u8,
        /// Newest chunk coordinate held by the sender.
        latest: ChunkId,
        /// Subset of available chunk IDs in the sender's ring buffer.
        available: Vec<ChunkId>,
    },
    /// Requests specific missing chunks before a playback deadline.
    Want {
        /// Stream identifier.
        stream_id: StreamId,
        /// Quality layer identifier.
        layer_id: u8,
        /// Requested chunk coordinates.
        chunks: Vec<ChunkId>,
        /// Remaining playout deadline in milliseconds.
        deadline_ms: u16,
    },
    /// Delivers a cryptographically signed media chunk.
    Chunk(Chunk),
    /// Signals send-queue congestion or pause/resume to an upstream neighbor.
    Backpressure {
        /// When `true`, upstream peer should pause pushing new chunks.
        paused: bool,
        /// Suggested send bitrate cap in kbps (`0` = no explicit cap).
        suggested_rate_kbps: u32,
        /// Sender's current outbound queue depth.
        queue_depth: u16,
    },
    /// Periodic peer health & offload telemetry snapshot.
    Stats(PeerStats),
}

impl SwarmControl {
    /// Encodes this control message into compact big-endian binary wire format.
    pub fn encode(&self) -> Result<Vec<u8>, SwarmError> {
        let mut out = Vec::new();
        match self {
            Self::Have {
                stream_id,
                layer_id,
                latest,
                available,
            } => {
                if available.len() > MAX_HAVE_IDS {
                    return Err(SwarmError::TooManyItems {
                        actual: available.len(),
                        max: MAX_HAVE_IDS,
                    });
                }
                out.push(TAG_HAVE);
                out.extend_from_slice(&stream_id.0.to_be_bytes());
                out.push(*layer_id);
                write_chunk_id(&mut out, *latest);
                out.extend_from_slice(&(available.len() as u16).to_be_bytes());
                for id in available {
                    write_chunk_id(&mut out, *id);
                }
            }
            Self::Want {
                stream_id,
                layer_id,
                chunks,
                deadline_ms,
            } => {
                if chunks.len() > MAX_WANT_IDS {
                    return Err(SwarmError::TooManyItems {
                        actual: chunks.len(),
                        max: MAX_WANT_IDS,
                    });
                }
                out.push(TAG_WANT);
                out.extend_from_slice(&stream_id.0.to_be_bytes());
                out.push(*layer_id);
                out.extend_from_slice(&deadline_ms.to_be_bytes());
                out.extend_from_slice(&(chunks.len() as u16).to_be_bytes());
                for id in chunks {
                    write_chunk_id(&mut out, *id);
                }
            }
            Self::Chunk(chunk) => {
                out.push(TAG_CHUNK);
                let encoded = chunk.encode()?;
                out.extend_from_slice(&encoded);
            }
            Self::Backpressure {
                paused,
                suggested_rate_kbps,
                queue_depth,
            } => {
                out.push(TAG_BACKPRESSURE);
                out.push(u8::from(*paused));
                out.extend_from_slice(&suggested_rate_kbps.to_be_bytes());
                out.extend_from_slice(&queue_depth.to_be_bytes());
            }
            Self::Stats(stats) => {
                out.push(TAG_STATS);
                out.extend_from_slice(&stats.rtt_ms.to_be_bytes());
                out.extend_from_slice(&stats.upload_kbps.to_be_bytes());
                out.extend_from_slice(&stats.p2p_chunks_rx.to_be_bytes());
                out.extend_from_slice(&stats.origin_chunks_rx.to_be_bytes());
                out.extend_from_slice(&stats.p2p_chunks_tx.to_be_bytes());
                out.extend_from_slice(&stats.dropped_invalid.to_be_bytes());
            }
        }
        Ok(out)
    }

    /// Decodes a [`SwarmControl`] message from wire bytes.
    ///
    /// Never panics on malformed or truncated input.
    pub fn decode(bytes: &[u8]) -> Result<Self, SwarmError> {
        let Some((&tag, rest)) = bytes.split_first() else {
            return Err(SwarmError::TruncatedFrame {
                expected: 1,
                actual: 0,
            });
        };
        match tag {
            TAG_HAVE => {
                const HEADER_LEN: usize = 4 + 1 + 8 + 2;
                if rest.len() < HEADER_LEN {
                    return Err(SwarmError::TruncatedFrame {
                        expected: 1 + HEADER_LEN,
                        actual: bytes.len(),
                    });
                }
                let stream_id = StreamId(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]));
                let layer_id = rest[4];
                let latest = read_chunk_id(&rest[5..13]);
                let count = u16::from_be_bytes([rest[13], rest[14]]) as usize;
                if count > MAX_HAVE_IDS {
                    return Err(SwarmError::TooManyItems {
                        actual: count,
                        max: MAX_HAVE_IDS,
                    });
                }
                let needed = HEADER_LEN + count * 8;
                if rest.len() < needed {
                    return Err(SwarmError::TruncatedFrame {
                        expected: 1 + needed,
                        actual: bytes.len(),
                    });
                }
                if rest.len() > needed {
                    return Err(SwarmError::TrailingBytes {
                        remaining: rest.len() - needed,
                    });
                }
                let mut available = Vec::with_capacity(count);
                for i in 0..count {
                    let off = HEADER_LEN + i * 8;
                    available.push(read_chunk_id(&rest[off..off + 8]));
                }
                Ok(Self::Have {
                    stream_id,
                    layer_id,
                    latest,
                    available,
                })
            }
            TAG_WANT => {
                const HEADER_LEN: usize = 4 + 1 + 2 + 2;
                if rest.len() < HEADER_LEN {
                    return Err(SwarmError::TruncatedFrame {
                        expected: 1 + HEADER_LEN,
                        actual: bytes.len(),
                    });
                }
                let stream_id = StreamId(u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]));
                let layer_id = rest[4];
                let deadline_ms = u16::from_be_bytes([rest[5], rest[6]]);
                let count = u16::from_be_bytes([rest[7], rest[8]]) as usize;
                if count > MAX_WANT_IDS {
                    return Err(SwarmError::TooManyItems {
                        actual: count,
                        max: MAX_WANT_IDS,
                    });
                }
                let needed = HEADER_LEN + count * 8;
                if rest.len() < needed {
                    return Err(SwarmError::TruncatedFrame {
                        expected: 1 + needed,
                        actual: bytes.len(),
                    });
                }
                if rest.len() > needed {
                    return Err(SwarmError::TrailingBytes {
                        remaining: rest.len() - needed,
                    });
                }
                let mut chunks = Vec::with_capacity(count);
                for i in 0..count {
                    let off = HEADER_LEN + i * 8;
                    chunks.push(read_chunk_id(&rest[off..off + 8]));
                }
                Ok(Self::Want {
                    stream_id,
                    layer_id,
                    chunks,
                    deadline_ms,
                })
            }
            TAG_CHUNK => {
                let (chunk, consumed) = Chunk::decode_prefix(rest, MAX_CHUNK_PAYLOAD_BYTES)?;
                if consumed != rest.len() {
                    return Err(SwarmError::TrailingBytes {
                        remaining: rest.len() - consumed,
                    });
                }
                Ok(Self::Chunk(chunk))
            }
            TAG_BACKPRESSURE => {
                const BODY_LEN: usize = 1 + 4 + 2;
                if rest.len() < BODY_LEN {
                    return Err(SwarmError::TruncatedFrame {
                        expected: 1 + BODY_LEN,
                        actual: bytes.len(),
                    });
                }
                if rest.len() > BODY_LEN {
                    return Err(SwarmError::TrailingBytes {
                        remaining: rest.len() - BODY_LEN,
                    });
                }
                Ok(Self::Backpressure {
                    paused: rest[0] != 0,
                    suggested_rate_kbps: u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]),
                    queue_depth: u16::from_be_bytes([rest[5], rest[6]]),
                })
            }
            TAG_STATS => {
                const BODY_LEN: usize = 2 + 4 + 8 + 8 + 8 + 4;
                if rest.len() < BODY_LEN {
                    return Err(SwarmError::TruncatedFrame {
                        expected: 1 + BODY_LEN,
                        actual: bytes.len(),
                    });
                }
                if rest.len() > BODY_LEN {
                    return Err(SwarmError::TrailingBytes {
                        remaining: rest.len() - BODY_LEN,
                    });
                }
                Ok(Self::Stats(PeerStats {
                    rtt_ms: u16::from_be_bytes([rest[0], rest[1]]),
                    upload_kbps: u32::from_be_bytes([rest[2], rest[3], rest[4], rest[5]]),
                    p2p_chunks_rx: u64::from_be_bytes([
                        rest[6], rest[7], rest[8], rest[9], rest[10], rest[11], rest[12], rest[13],
                    ]),
                    origin_chunks_rx: u64::from_be_bytes([
                        rest[14], rest[15], rest[16], rest[17], rest[18], rest[19], rest[20],
                        rest[21],
                    ]),
                    p2p_chunks_tx: u64::from_be_bytes([
                        rest[22], rest[23], rest[24], rest[25], rest[26], rest[27], rest[28],
                        rest[29],
                    ]),
                    dropped_invalid: u32::from_be_bytes([rest[30], rest[31], rest[32], rest[33]]),
                }))
            }
            other => Err(SwarmError::InvalidMessageType(other)),
        }
    }
}

fn write_chunk_id(out: &mut Vec<u8>, id: ChunkId) {
    out.extend_from_slice(&id.gop_seq.to_be_bytes());
    out.extend_from_slice(&id.frame_idx.to_be_bytes());
    out.extend_from_slice(&id.frag_idx.to_be_bytes());
}

fn read_chunk_id(bytes: &[u8]) -> ChunkId {
    ChunkId {
        gop_seq: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        frame_idx: u16::from_be_bytes([bytes[4], bytes[5]]),
        frag_idx: u16::from_be_bytes([bytes[6], bytes[7]]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::{ChunkFlags, MediaKind, OriginSigner};

    #[test]
    fn roundtrip_all_control_messages() {
        let signer = OriginSigner::from_seed([5u8; 32]);
        let chunk = signer
            .sign_chunk(
                StreamId(7),
                1,
                ChunkId::new(3, 2, 0),
                MediaKind::Video,
                99_000,
                ChunkFlags::KEYFRAME,
                1,
                vec![9, 8, 7],
            )
            .unwrap();

        let cases = vec![
            SwarmControl::Have {
                stream_id: StreamId(7),
                layer_id: 1,
                latest: ChunkId::new(3, 2, 0),
                available: vec![ChunkId::new(3, 0, 0), ChunkId::new(3, 1, 0)],
            },
            SwarmControl::Want {
                stream_id: StreamId(7),
                layer_id: 1,
                chunks: vec![ChunkId::new(3, 2, 0)],
                deadline_ms: 180,
            },
            SwarmControl::Chunk(chunk),
            SwarmControl::Backpressure {
                paused: true,
                suggested_rate_kbps: 1500,
                queue_depth: 42,
            },
            SwarmControl::Stats(PeerStats {
                rtt_ms: 28,
                upload_kbps: 25_000,
                p2p_chunks_rx: 420,
                origin_chunks_rx: 12,
                p2p_chunks_tx: 890,
                dropped_invalid: 1,
            }),
        ];

        for msg in cases {
            let encoded = msg.encode().expect("encode");
            let decoded = SwarmControl::decode(&encoded).expect("decode");
            assert_eq!(decoded, msg);
        }
    }

    #[test]
    fn reject_invalid_and_oversized_messages() {
        assert!(matches!(
            SwarmControl::decode(&[]),
            Err(SwarmError::TruncatedFrame { .. })
        ));
        assert!(matches!(
            SwarmControl::decode(&[99]),
            Err(SwarmError::InvalidMessageType(99))
        ));

        let too_many_wants = SwarmControl::Want {
            stream_id: StreamId(1),
            layer_id: 0,
            chunks: vec![ChunkId::new(0, 0, 0); MAX_WANT_IDS + 1],
            deadline_ms: 100,
        };
        assert!(matches!(
            too_many_wants.encode(),
            Err(SwarmError::TooManyItems { .. })
        ));
    }
}
