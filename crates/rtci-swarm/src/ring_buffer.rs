//! Fixed-capacity GOP/keyframe-indexed sliding media chunk cache.

use std::collections::{BTreeMap, BTreeSet};

use crate::chunk::{Chunk, ChunkId};

/// Sliding window cache of verified media chunks indexed by [`ChunkId`] and GOP keyframes.
///
/// Supports instant lookup for P2P `WANT` responses and keyframe-aligned catch-up for newly
/// joining viewers or instant clip extraction.
#[derive(Debug, Clone)]
pub struct RingBuffer {
    max_chunks: usize,
    max_window_us: u64,
    chunks: BTreeMap<ChunkId, Chunk>,
    keyframes: BTreeSet<ChunkId>,
    total_bytes: usize,
    latest_pts_us: u64,
}

impl RingBuffer {
    /// Creates a new ring buffer bounded by `max_chunks` and a sliding time window `max_window_us`.
    ///
    /// For live streaming, a 5–10 second window (`5_000_000`–`10_000_000` µs) covers multiple GOPs
    /// for instant keyframe catch-up and P2P repair while bounding memory usage.
    pub fn new(max_chunks: usize, max_window_us: u64) -> Self {
        Self {
            max_chunks: max_chunks.max(1),
            max_window_us,
            chunks: BTreeMap::new(),
            keyframes: BTreeSet::new(),
            total_bytes: 0,
            latest_pts_us: 0,
        }
    }

    /// Default live-edge ring buffer: 4096 chunks, 10-second sliding window.
    pub fn default_live() -> Self {
        Self::new(4096, 10_000_000)
    }

    /// Inserts a chunk into the buffer.
    ///
    /// Returns `true` if the chunk was newly inserted, or `false` if a chunk with the same
    /// [`ChunkId`] was already cached.
    pub fn insert(&mut self, chunk: Chunk) -> bool {
        let id = chunk.header.chunk_id;
        if self.chunks.contains_key(&id) {
            return false;
        }
        let payload_len = chunk.payload.len();
        let is_keyframe = chunk.header.flags.is_keyframe();
        if chunk.header.pts_us > self.latest_pts_us {
            self.latest_pts_us = chunk.header.pts_us;
        }
        self.chunks.insert(id, chunk);
        if is_keyframe {
            self.keyframes.insert(id);
        }
        self.total_bytes += payload_len;
        self.evict_expired();
        true
    }

    /// Looks up a chunk by [`ChunkId`].
    pub fn get(&self, id: ChunkId) -> Option<&Chunk> {
        self.chunks.get(&id)
    }

    /// Returns whether the buffer currently holds `id`.
    pub fn contains(&self, id: ChunkId) -> bool {
        self.chunks.contains_key(&id)
    }

    /// Returns the newest [`ChunkId`] in the buffer, if any.
    pub fn latest_id(&self) -> Option<ChunkId> {
        self.chunks.keys().next_back().copied()
    }

    /// Returns the newest keyframe [`ChunkId`] in the buffer, if any.
    pub fn latest_keyframe(&self) -> Option<ChunkId> {
        self.keyframes.iter().next_back().copied()
    }

    /// Returns all cached chunks starting at the most recent keyframe for instant playback join.
    pub fn chunks_from_latest_keyframe(&self) -> Vec<&Chunk> {
        let Some(kf) = self.latest_keyframe() else {
            return Vec::new();
        };
        self.chunks.range(kf..).map(|(_, c)| c).collect()
    }

    /// Returns all cached chunks from the first keyframe of `gop_seq` onward.
    pub fn chunks_from_gop(&self, gop_seq: u32) -> Vec<&Chunk> {
        let start = ChunkId::new(gop_seq, 0, 0);
        self.chunks.range(start..).map(|(_, c)| c).collect()
    }

    /// Returns up to `limit` most recent [`ChunkId`]s for advertising in a `HAVE` message.
    pub fn recent_ids(&self, limit: usize) -> Vec<ChunkId> {
        let mut ids: Vec<ChunkId> = self.chunks.keys().rev().take(limit).copied().collect();
        ids.reverse();
        ids
    }

    /// Number of cached chunks.
    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    /// Returns `true` when no chunks are cached.
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Total payload bytes currently stored.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Number of indexed keyframes currently cached.
    pub fn keyframe_count(&self) -> usize {
        self.keyframes.len()
    }

    fn evict_expired(&mut self) {
        while self.chunks.len() > self.max_chunks {
            self.pop_oldest();
        }
        if self.max_window_us > 0 {
            let cutoff = self.latest_pts_us.saturating_sub(self.max_window_us);
            while let Some((&oldest_id, oldest_chunk)) = self.chunks.iter().next() {
                if oldest_chunk.header.pts_us < cutoff {
                    let _ = oldest_id;
                    self.pop_oldest();
                } else {
                    break;
                }
            }
        }
    }

    fn pop_oldest(&mut self) {
        if let Some((id, removed)) = self.chunks.pop_first() {
            self.total_bytes = self.total_bytes.saturating_sub(removed.payload.len());
            self.keyframes.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::{ChunkFlags, MediaKind, OriginSigner, StreamId};

    fn make_chunk(
        signer: &OriginSigner,
        gop: u32,
        frame: u16,
        pts_us: u64,
        keyframe: bool,
    ) -> Chunk {
        let flags = if keyframe {
            ChunkFlags::KEYFRAME.union(ChunkFlags::END_OF_FRAME)
        } else {
            ChunkFlags::END_OF_FRAME
        };
        signer
            .sign_chunk(
                StreamId(1),
                1,
                ChunkId::new(gop, frame, 0),
                MediaKind::Video,
                pts_us,
                flags,
                1,
                vec![0x55; 100],
            )
            .unwrap()
    }

    #[test]
    fn keyframe_aligned_catchup_and_window_eviction() {
        let signer = OriginSigner::from_seed([1u8; 32]);
        let mut rb = RingBuffer::new(100, 5_000_000); // 5 second window

        // Insert 3 GOPs at 0s, 2s, 4s (2 frames per GOP)
        for gop in 0..3u32 {
            let base = (gop as u64) * 2_000_000;
            assert!(rb.insert(make_chunk(&signer, gop, 0, base, true)));
            assert!(rb.insert(make_chunk(&signer, gop, 1, base + 500_000, false)));
        }
        assert_eq!(rb.len(), 6);
        assert_eq!(rb.keyframe_count(), 3);
        assert_eq!(rb.latest_keyframe(), Some(ChunkId::new(2, 0, 0)));

        let catchup = rb.chunks_from_latest_keyframe();
        assert_eq!(catchup.len(), 2);
        assert_eq!(catchup[0].header.chunk_id, ChunkId::new(2, 0, 0));
        assert_eq!(catchup[1].header.chunk_id, ChunkId::new(2, 1, 0));

        // Insert GOP at 7s -> evicts GOP 0 (pts 0 and 0.5s < cutoff 2.0s)
        assert!(rb.insert(make_chunk(&signer, 3, 0, 7_000_000, true)));
        assert!(!rb.contains(ChunkId::new(0, 0, 0)));
        assert!(!rb.contains(ChunkId::new(0, 1, 0)));
        assert!(rb.contains(ChunkId::new(1, 0, 0)));
        assert_eq!(rb.keyframe_count(), 3);
    }

    #[test]
    fn capacity_limit_evicts_oldest() {
        let signer = OriginSigner::from_seed([2u8; 32]);
        let mut rb = RingBuffer::new(3, 60_000_000);
        for i in 0..5u16 {
            rb.insert(make_chunk(&signer, 0, i, (i as u64) * 33_000, i == 0));
        }
        assert_eq!(rb.len(), 3);
        assert!(!rb.contains(ChunkId::new(0, 0, 0)));
        assert!(!rb.contains(ChunkId::new(0, 1, 0)));
        assert!(rb.contains(ChunkId::new(0, 4, 0)));
        assert_eq!(rb.total_bytes(), 300);
    }
}
