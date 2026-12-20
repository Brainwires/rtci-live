//! RTP depacketization, Access-Unit reassembly, and GOP/chunk batching pipeline.
//!
//! Shared by WHIP, RTMP, and SRT ingest so that:
//! 1. Fragmented RTP streams (such as RFC 6184 H.264 FU-A / STAP-A and multi-packet VP8/VP9/AV1
//!    frames) are reassembled into complete Access Units before entering [`crate::dvr::DvrEngine`].
//! 2. 32-bit wrapping RTP timestamps are unwrapped into real monotonic `pts_us` timestamps
//!    (eliminating hardcoded `33_333 µs` ticks).
//! 3. Ed25519-signed [`rtci_swarm::Chunk`]s are emitted at keyframe / GOP / chunk boundaries
//!    instead of running SHA-256 + Ed25519 + mutex locks on every single RTP packet.

use bytes::Bytes;
use rtci::rtp;
use rtci::rtp::codec::vp8::Vp8Packet;
use rtci::rtp::packetizer::Depacketizer;
use rtci_ingest::IngestCodec;
use rtci_ingest::h264::{NALU_TYPE_FU_A, NALU_TYPE_IDR, NALU_TYPE_SPS};
use rtci_record::VideoCodec;
use rtci_sfu::sfu::is_keyframe_start;
use rtci_swarm::MediaKind;

const NALU_TYPE_STAP_A: u8 = 24;
const ANNEX_B_START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Default maximum payload bytes per batched swarm chunk (safely under 64 KiB wire cap).
pub const DEFAULT_SWARM_CHUNK_MAX_BYTES: usize = 48 * 1024;
/// Default maximum media span per batched swarm chunk (250 ms for sub-second P2P latency).
pub const DEFAULT_SWARM_CHUNK_MAX_DURATION_US: u64 = 250_000;
/// Default maximum reassembled frames batched into a single non-keyframe swarm chunk.
pub const DEFAULT_SWARM_CHUNK_MAX_FRAMES: usize = 15;

/// Unified media codec enum shared across WHIP, RTMP, and SRT ingest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaCodec {
    H264,
    H265,
    Vp8,
    Vp9,
    Av1,
    Opus,
    Aac,
}

impl MediaCodec {
    /// Maps an `rtci-ingest` codec to [`MediaCodec`].
    pub const fn from_ingest(codec: IngestCodec) -> Self {
        match codec {
            IngestCodec::H264 => Self::H264,
            IngestCodec::H265 => Self::H265,
            IngestCodec::Vp8 => Self::Vp8,
            IngestCodec::Vp9 => Self::Vp9,
            IngestCodec::Av1 => Self::Av1,
            IngestCodec::Opus => Self::Opus,
            IngestCodec::Aac => Self::Aac,
        }
    }

    /// Maps an SDP/RTP MIME type (e.g. `"video/VP8"`, `"video/H264"`, `"audio/opus"`) to [`MediaCodec`].
    pub fn from_mime(mime: &str) -> Option<Self> {
        match mime.to_ascii_lowercase().as_str() {
            "video/h264" => Some(Self::H264),
            "video/h265" | "video/hevc" => Some(Self::H265),
            "video/vp8" => Some(Self::Vp8),
            "video/vp9" => Some(Self::Vp9),
            "video/av1" => Some(Self::Av1),
            "audio/opus" => Some(Self::Opus),
            "audio/aac" | "audio/mpeg4-generic" => Some(Self::Aac),
            _ => None,
        }
    }

    /// Returns the SDP MIME string for this codec.
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::H264 => "video/H264",
            Self::H265 => "video/H265",
            Self::Vp8 => "video/VP8",
            Self::Vp9 => "video/VP9",
            Self::Av1 => "video/AV1",
            Self::Opus => "audio/opus",
            Self::Aac => "audio/mpeg4-generic",
        }
    }

    /// Returns the corresponding `rtci-record` [`VideoCodec`], if this is a video codec.
    pub const fn dvr_video_codec(self) -> Option<VideoCodec> {
        match self {
            Self::H264 => Some(VideoCodec::H264),
            Self::H265 => Some(VideoCodec::H265),
            Self::Vp8 => Some(VideoCodec::Vp8),
            Self::Vp9 => Some(VideoCodec::Vp9),
            Self::Av1 => Some(VideoCodec::Av1),
            Self::Opus | Self::Aac => None,
        }
    }

    /// Returns `true` for audio codecs.
    pub const fn is_audio(self) -> bool {
        matches!(self, Self::Opus | Self::Aac)
    }

    /// Default RTP clock rate in Hz.
    pub const fn clock_rate(self) -> u32 {
        match self {
            Self::Opus | Self::Aac => 48_000,
            Self::H264 | Self::H265 | Self::Vp8 | Self::Vp9 | Self::Av1 => 90_000,
        }
    }
}

/// Complete reassembled video Access Unit or audio frame ready for DVR and Swarm batching.
#[derive(Debug, Clone)]
pub struct AssembledFrame {
    /// Elementary stream media kind.
    pub kind: MediaKind,
    /// Media codec.
    pub codec: MediaCodec,
    /// Original 32-bit RTP timestamp of the access unit.
    pub rtp_timestamp: u32,
    /// Real unwrapped monotonic presentation timestamp in microseconds.
    pub pts_us: u64,
    /// Whether this access unit is a random-access keyframe (IDR / VP8 keyframe / etc.).
    pub is_keyframe: bool,
    /// Reassembled encoded frame bytes (Annex-B for H.264).
    pub payload: Vec<u8>,
}

/// A GOP/chunk-aligned payload ready for a single Ed25519 signature in `SwarmHub`.
#[derive(Debug, Clone)]
pub struct ReadySwarmChunk {
    /// Media kind of the chunk.
    pub kind: MediaKind,
    /// Presentation timestamp in microseconds derived from real RTP timestamps.
    pub pts_us: u64,
    /// Whether this chunk starts a new GOP with a video keyframe.
    pub is_keyframe: bool,
    /// Whether this chunk closes the current GOP.
    pub end_of_gop: bool,
    /// Number of reassembled frames packed into this chunk.
    pub frame_count: usize,
    /// Batched payload bytes (<= `MAX_CHUNK_PAYLOAD_BYTES` for normal chunks).
    pub payload: Vec<u8>,
}

/// Unwraps 32-bit modular RTP timestamps into a 64-bit monotonic microsecond clock.
#[derive(Debug, Default)]
struct RtpTimestampUnwrapper {
    clock_rate: u32,
    last_rtp: Option<u32>,
    unwrapped_ticks: u64,
}

impl RtpTimestampUnwrapper {
    fn new(clock_rate: u32) -> Self {
        Self {
            clock_rate: clock_rate.max(1),
            last_rtp: None,
            unwrapped_ticks: 0,
        }
    }

    fn observe(&mut self, rtp_ts: u32) -> u64 {
        match self.last_rtp {
            None => {
                self.last_rtp = Some(rtp_ts);
                self.unwrapped_ticks = 0;
                0
            }
            Some(prev) => {
                let delta = rtp_ts.wrapping_sub(prev) as i32;
                if delta >= 0 {
                    self.unwrapped_ticks = self.unwrapped_ticks.saturating_add(delta as u64);
                    self.last_rtp = Some(rtp_ts);
                }
                let ticks = if delta >= 0 {
                    self.unwrapped_ticks
                } else {
                    self.unwrapped_ticks
                        .saturating_sub(delta.unsigned_abs() as u64)
                };
                ((ticks as u128) * 1_000_000 / u128::from(self.clock_rate)) as u64
            }
        }
    }
}

/// Reassembles incoming RTP packets (including fragmented H.264 FU-A / STAP-A and multi-packet
/// video frames) into complete [`AssembledFrame`] access units with real RTP-derived timestamps.
#[derive(Debug)]
pub struct MediaFrameAssembler {
    video_clock: RtpTimestampUnwrapper,
    audio_clock: RtpTimestampUnwrapper,
    saw_video_frame: bool,
    video_codec: Option<MediaCodec>,
    pending_video_ts: Option<u32>,
    pending_video_buf: Vec<u8>,
    pending_video_keyframe: bool,
    fua_buf: Vec<u8>,
    fua_active: bool,
}

impl Default for MediaFrameAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl MediaFrameAssembler {
    /// Creates a new RTP -> Access-Unit assembler.
    pub fn new() -> Self {
        Self {
            video_clock: RtpTimestampUnwrapper::new(90_000),
            audio_clock: RtpTimestampUnwrapper::new(48_000),
            saw_video_frame: false,
            video_codec: None,
            pending_video_ts: None,
            pending_video_buf: Vec::new(),
            pending_video_keyframe: false,
            fua_buf: Vec::new(),
            fua_active: false,
        }
    }

    /// Feeds one RTP packet and returns 0, 1, or 2 completed [`AssembledFrame`]s.
    pub fn push_rtp(
        &mut self,
        codec: MediaCodec,
        clock_rate: Option<u32>,
        packet: &rtp::packet::Packet,
    ) -> Vec<AssembledFrame> {
        let payload = packet.payload.as_ref();
        if payload.is_empty() {
            return Vec::new();
        }

        let rate = clock_rate.unwrap_or_else(|| codec.clock_rate()).max(1);
        if codec.is_audio() {
            if self.audio_clock.clock_rate != rate && self.audio_clock.last_rtp.is_none() {
                self.audio_clock.clock_rate = rate;
            }
            let pts_us = self.audio_clock.observe(packet.header.timestamp);
            return vec![AssembledFrame {
                kind: MediaKind::Audio,
                codec,
                rtp_timestamp: packet.header.timestamp,
                pts_us,
                is_keyframe: false,
                payload: payload.to_vec(),
            }];
        }

        if self.video_clock.clock_rate != rate && self.video_clock.last_rtp.is_none() {
            self.video_clock.clock_rate = rate;
        }

        let mut out = Vec::new();
        let ts = packet.header.timestamp;

        // If timestamp advanced before seeing a marker bit, flush the previous access unit first.
        if self.pending_video_ts.is_some_and(|prev| prev != ts)
            && let Some(frame) = self.flush_video()
        {
            out.push(frame);
        }

        self.video_codec = Some(codec);
        self.pending_video_ts = Some(ts);

        match codec {
            MediaCodec::H264 => self.append_h264_rtp(payload),
            MediaCodec::Vp8 => self.append_vp8_rtp(payload),
            other => self.append_generic_video_rtp(other, payload),
        }

        if packet.header.marker
            && let Some(frame) = self.flush_video()
        {
            out.push(frame);
        }

        out
    }

    /// Flushes any buffered partial video Access Unit (e.g. on stream disconnect).
    pub fn flush_video(&mut self) -> Option<AssembledFrame> {
        // Discard an incomplete FU-A fragment if we never received the end bit.
        self.fua_buf.clear();
        self.fua_active = false;

        let ts = self.pending_video_ts.take()?;
        if self.pending_video_buf.is_empty() {
            self.pending_video_keyframe = false;
            return None;
        }
        let codec = self.video_codec.unwrap_or(MediaCodec::H264);
        let payload = std::mem::take(&mut self.pending_video_buf);
        let is_keyframe = self.pending_video_keyframe || !self.saw_video_frame;
        self.pending_video_keyframe = false;
        self.saw_video_frame = true;
        let pts_us = self.video_clock.observe(ts);

        Some(AssembledFrame {
            kind: MediaKind::Video,
            codec,
            rtp_timestamp: ts,
            pts_us,
            is_keyframe,
            payload,
        })
    }

    fn append_h264_rtp(&mut self, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                // Single NAL unit packet (RFC 6184 §5.6)
                self.fua_buf.clear();
                self.fua_active = false;
                if nal_type == NALU_TYPE_IDR || nal_type == NALU_TYPE_SPS {
                    self.pending_video_keyframe = true;
                }
                self.pending_video_buf
                    .extend_from_slice(&ANNEX_B_START_CODE);
                self.pending_video_buf.extend_from_slice(payload);
            }
            NALU_TYPE_STAP_A => {
                // Single-Time Aggregation Packet (RFC 6184 §5.7.1)
                self.fua_buf.clear();
                self.fua_active = false;
                let mut offset = 1usize;
                while offset + 2 <= payload.len() {
                    let nalu_len =
                        u16::from_be_bytes([payload[offset], payload[offset + 1]]) as usize;
                    offset += 2;
                    if nalu_len == 0 || offset + nalu_len > payload.len() {
                        break;
                    }
                    let nalu = &payload[offset..offset + nalu_len];
                    let inner_type = nalu[0] & 0x1F;
                    if inner_type == NALU_TYPE_IDR || inner_type == NALU_TYPE_SPS {
                        self.pending_video_keyframe = true;
                    }
                    self.pending_video_buf
                        .extend_from_slice(&ANNEX_B_START_CODE);
                    self.pending_video_buf.extend_from_slice(nalu);
                    offset += nalu_len;
                }
            }
            NALU_TYPE_FU_A => {
                // Fragmentation Unit FU-A (RFC 6184 §5.8)
                if payload.len() < 2 {
                    return;
                }
                let fu_indicator = payload[0];
                let fu_header = payload[1];
                let start = (fu_header & 0x80) != 0;
                let end = (fu_header & 0x40) != 0;
                let inner_type = fu_header & 0x1F;

                if start {
                    self.fua_buf.clear();
                    self.fua_active = true;
                    let reconstructed_hdr = (fu_indicator & 0xE0) | inner_type;
                    self.fua_buf.push(reconstructed_hdr);
                    self.fua_buf.extend_from_slice(&payload[2..]);
                    if inner_type == NALU_TYPE_IDR || inner_type == NALU_TYPE_SPS {
                        self.pending_video_keyframe = true;
                    }
                } else if self.fua_active {
                    self.fua_buf.extend_from_slice(&payload[2..]);
                }

                if end && self.fua_active {
                    self.pending_video_buf
                        .extend_from_slice(&ANNEX_B_START_CODE);
                    self.pending_video_buf.extend_from_slice(&self.fua_buf);
                    self.fua_buf.clear();
                    self.fua_active = false;
                }
            }
            _ => {
                // Unknown/unsupported NAL packetization mode: keep raw bytes safely.
                self.pending_video_buf.extend_from_slice(payload);
            }
        }
    }

    fn append_vp8_rtp(&mut self, payload: &[u8]) {
        let bytes = Bytes::copy_from_slice(payload);
        if is_keyframe_start("video/VP8", &bytes) {
            self.pending_video_keyframe = true;
        }
        let mut depkt = Vp8Packet::default();
        if let Ok(depacketized) = depkt.depacketize(&bytes) {
            self.pending_video_buf.extend_from_slice(&depacketized);
        } else {
            self.pending_video_buf.extend_from_slice(payload);
        }
    }

    fn append_generic_video_rtp(&mut self, codec: MediaCodec, payload: &[u8]) {
        let bytes = Bytes::copy_from_slice(payload);
        if is_keyframe_start(codec.mime_type(), &bytes) {
            self.pending_video_keyframe = true;
        }
        self.pending_video_buf.extend_from_slice(payload);
    }
}

/// Accumulates reassembled [`AssembledFrame`]s into GOP/chunk-aligned [`ReadySwarmChunk`]s so
/// SHA-256 + Ed25519 signing runs per keyframe/chunk rather than on every individual RTP packet.
#[derive(Debug)]
pub struct GopChunkAccumulator {
    max_chunk_bytes: usize,
    max_chunk_duration_us: u64,
    max_frames_per_chunk: usize,
    buf: Vec<u8>,
    frame_count: usize,
    chunk_start_pts_us: Option<u64>,
    chunk_kind: MediaKind,
}

impl Default for GopChunkAccumulator {
    fn default() -> Self {
        Self::new(
            DEFAULT_SWARM_CHUNK_MAX_BYTES,
            DEFAULT_SWARM_CHUNK_MAX_DURATION_US,
            DEFAULT_SWARM_CHUNK_MAX_FRAMES,
        )
    }
}

impl GopChunkAccumulator {
    /// Creates a new GOP/chunk batcher with explicit byte, duration, and frame limits.
    pub fn new(
        max_chunk_bytes: usize,
        max_chunk_duration_us: u64,
        max_frames_per_chunk: usize,
    ) -> Self {
        Self {
            max_chunk_bytes: max_chunk_bytes.max(1024),
            max_chunk_duration_us: max_chunk_duration_us.max(20_000),
            max_frames_per_chunk: max_frames_per_chunk.max(1),
            buf: Vec::new(),
            frame_count: 0,
            chunk_start_pts_us: None,
            chunk_kind: MediaKind::Video,
        }
    }

    /// Pushes a reassembled frame and returns any ready GOP/chunk payloads to sign & emit.
    pub fn push(&mut self, frame: &AssembledFrame) -> Vec<ReadySwarmChunk> {
        let mut ready = Vec::new();

        // Video keyframe marks a new GOP boundary: close any pending GOP chunk first, then
        // emit the keyframe access unit immediately so newly joining P2P peers get instant
        // random-access join with only ONE Ed25519 signature for the entire keyframe.
        if frame.kind == MediaKind::Video && frame.is_keyframe {
            if let Some(prev) = self.flush(true) {
                ready.push(prev);
            }
            ready.push(ReadySwarmChunk {
                kind: MediaKind::Video,
                pts_us: frame.pts_us,
                is_keyframe: true,
                end_of_gop: false,
                frame_count: 1,
                payload: frame.payload.clone(),
            });
            return ready;
        }

        let entry_overhead = 9usize; // 1B kind + 4B pts_delta_ms + 4B payload_len
        let needed = entry_overhead + frame.payload.len();
        if !self.buf.is_empty()
            && self.buf.len() + needed > self.max_chunk_bytes
            && let Some(prev) = self.flush(false)
        {
            ready.push(prev);
        }

        let start_pts = *self.chunk_start_pts_us.get_or_insert(frame.pts_us);
        if frame.kind == MediaKind::Video {
            self.chunk_kind = MediaKind::Video;
        } else if self.frame_count == 0 {
            self.chunk_kind = MediaKind::Audio;
        }

        let delta_ms = frame.pts_us.saturating_sub(start_pts) / 1_000;
        self.buf.push(frame.kind as u8);
        self.buf
            .extend_from_slice(&(delta_ms.min(u64::from(u32::MAX)) as u32).to_be_bytes());
        self.buf
            .extend_from_slice(&(frame.payload.len() as u32).to_be_bytes());
        self.buf.extend_from_slice(&frame.payload);
        self.frame_count += 1;

        let span_us = frame.pts_us.saturating_sub(start_pts);
        if (self.buf.len() >= self.max_chunk_bytes
            || self.frame_count >= self.max_frames_per_chunk
            || span_us >= self.max_chunk_duration_us)
            && let Some(chunk) = self.flush(false)
        {
            ready.push(chunk);
        }

        ready
    }

    /// Flushes any currently accumulated frames as a single [`ReadySwarmChunk`].
    pub fn flush(&mut self, end_of_gop: bool) -> Option<ReadySwarmChunk> {
        if self.buf.is_empty() || self.frame_count == 0 {
            self.buf.clear();
            self.frame_count = 0;
            self.chunk_start_pts_us = None;
            return None;
        }
        let payload = std::mem::take(&mut self.buf);
        let frame_count = self.frame_count;
        let pts_us = self.chunk_start_pts_us.take().unwrap_or(0);
        let kind = self.chunk_kind;
        self.frame_count = 0;
        self.chunk_kind = MediaKind::Video;

        Some(ReadySwarmChunk {
            kind,
            pts_us,
            is_keyframe: false,
            end_of_gop,
            frame_count,
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rtp(seq: u16, ts: u32, marker: bool, payload: Vec<u8>) -> rtp::packet::Packet {
        let mut pkt = rtp::packet::Packet::default();
        pkt.header.version = 2;
        pkt.header.sequence_number = seq;
        pkt.header.timestamp = ts;
        pkt.header.marker = marker;
        pkt.payload = Bytes::from(payload);
        pkt
    }

    #[test]
    fn h264_fua_reassembles_into_single_annex_b_keyframe_and_batches_gop_chunks() {
        let mut assembler = MediaFrameAssembler::new();
        let mut batcher = GopChunkAccumulator::default();

        // 1. SPS + PPS + 5-fragment FU-A IDR keyframe all sharing RTP ts=90_000 (1 Access Unit!)
        let sps = make_rtp(1, 90_000, false, vec![0x67, 0x42, 0xC0, 0x1F]);
        let pps = make_rtp(2, 90_000, false, vec![0x68, 0xCE, 0x3C, 0x80]);
        // FU-A indicator: NRI=3 (0x60) | type=28 (0x1C) = 0x7C
        // Inner NAL type = 5 (IDR): reconstructed header = 0x65
        let fua1 = make_rtp(3, 90_000, false, vec![0x7C, 0x85, 0xAA, 0xBB]);
        let fua2 = make_rtp(4, 90_000, false, vec![0x7C, 0x05, 0xCC, 0xDD]);
        let fua3 = make_rtp(5, 90_000, true, vec![0x7C, 0x45, 0xEE, 0xFF]);

        let mut frames = Vec::new();
        for pkt in [sps, pps, fua1, fua2, fua3] {
            frames.extend(assembler.push_rtp(MediaCodec::H264, Some(90_000), &pkt));
        }

        assert_eq!(
            frames.len(),
            1,
            "5 RTP packets (SPS+PPS+3 FU-A) must reassemble into 1 Access Unit"
        );
        let kf = &frames[0];
        assert!(kf.is_keyframe);
        assert_eq!(kf.pts_us, 0);
        // Verify Annex-B SPS + PPS + reconstructed IDR (0x65, 0xAA..0xFF)
        assert_eq!(
            kf.payload,
            vec![
                0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x1F, // SPS
                0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
                0x00, 0x00, 0x00, 0x01, 0x65, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, // IDR
            ]
        );

        let mut emitted_chunks = Vec::new();
        emitted_chunks.extend(batcher.push(kf));
        assert_eq!(emitted_chunks.len(), 1);
        assert!(emitted_chunks[0].is_keyframe);

        // 2. Push 30 P-frames (60 RTP packets: 2 FU-A packets each, 33.3ms apart)
        let mut seq = 6u16;
        for i in 1..=30u32 {
            let ts = 90_000 + i * 3_000; // 33.333ms at 90 kHz
            let p1 = make_rtp(seq, ts, false, vec![0x5C, 0x81, i as u8, 0x11]);
            seq += 1;
            let p2 = make_rtp(seq, ts, true, vec![0x5C, 0x41, 0x22, 0x33]);
            seq += 1;
            for pkt in [p1, p2] {
                for frame in assembler.push_rtp(MediaCodec::H264, Some(90_000), &pkt) {
                    assert!(!frame.is_keyframe);
                    let expected_us = (u64::from(i) * 3_000 * 1_000_000) / 90_000;
                    assert_eq!(frame.pts_us, expected_us);
                    emitted_chunks.extend(batcher.push(&frame));
                }
            }
        }
        if let Some(tail) = batcher.flush(true) {
            emitted_chunks.push(tail);
        }

        // 65 RTP packets (1 keyframe + 30 delta frames) must produce far fewer signed chunks
        // (around 5 chunks: 1 keyframe + ~4 batched 250ms chunks), NEVER 65 per-packet chunks!
        assert!(
            emitted_chunks.len() <= 6,
            "expected GOP/chunk batching (<=6 chunks for 65 RTP packets), got {}",
            emitted_chunks.len()
        );
        assert!(emitted_chunks.len() >= 2);
        // Real RTP timestamps preserved (not hardcoded 33_333 * chunk_idx!)
        assert!(emitted_chunks.last().unwrap().pts_us > 500_000);
    }

    #[test]
    fn rtp_timestamp_unwrapper_handles_32bit_wraparound() {
        let mut unwrapper = RtpTimestampUnwrapper::new(90_000);
        let base = u32::MAX - 4_500; // 50ms before wrap
        assert_eq!(unwrapper.observe(base), 0);
        let wrapped = base.wrapping_add(9_000); // +100ms across u32::MAX wrap
        assert_eq!(unwrapper.observe(wrapped), 100_000);
    }
}
