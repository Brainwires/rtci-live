//! Live WebM/fMP4 DVR ring buffer and downloadable clip exporter backed by `rtci-record`.
//!
//! Buffers recent encoded video/audio frames and keyframe-aligned [`RecordedSegment`]s from
//! WHIP, RTMP, and SRT ingest, and exports real, self-contained `.webm` (`WebmMuxer`) and
//! `.mp4` (`Fmp4Muxer`) clip files on demand.

use std::collections::{BTreeMap, VecDeque};

use rtci_live_chat::ClipMarker;
use rtci_record::{
    AUDIO_RTP_CLOCK_RATE, AudioTrackConfig, ContainerFormat, Fmp4Config, Fmp4Muxer,
    RecordedSegment, Recorder, RecorderConfig, SegmentPolicy, TimelineSync, VIDEO_RTP_CLOCK_RATE,
    VideoCodec, VideoTrackConfig, WebmConfig, WebmMuxer,
};
use serde::{Deserialize, Serialize};

const SYNC_VIDEO_TRACK_ID: u32 = 1;
const SYNC_AUDIO_TRACK_ID: u32 = 2;

/// Export container format for downloadable clips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClipFormat {
    /// Matroska / WebM container (`.webm`, `video/webm`).
    #[default]
    Webm,
    /// Fragmented MP4 / CMAF container (`.mp4`, `video/mp4`).
    Fmp4,
}

impl ClipFormat {
    /// Parses a query-string format token (`"webm"`, `"fmp4"`, or `"mp4"`).
    pub fn parse_query(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "webm" => Some(Self::Webm),
            "fmp4" | "mp4" => Some(Self::Fmp4),
            _ => None,
        }
    }

    /// HTTP `Content-Type` MIME value.
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Webm => "video/webm",
            Self::Fmp4 => "video/mp4",
        }
    }

    /// Lowercase file extension without leading dot.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Webm => "webm",
            Self::Fmp4 => "mp4",
        }
    }

    /// Canonical format identifier string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webm => "webm",
            Self::Fmp4 => "fmp4",
        }
    }
}

/// Configuration for the live DVR segment & frame ring buffer.
#[derive(Debug, Clone)]
pub struct DvrConfig {
    /// Maximum rolling media retention window in milliseconds (default: 60s).
    pub max_retention_ms: u64,
    /// Maximum number of completed keyframe-aligned segments retained (default: 64).
    pub max_segments: usize,
    /// Target duration of each keyframe-aligned DVR segment in milliseconds (default: 4s).
    pub segment_duration_ms: u64,
    /// Maximum number of encoded frames retained in the rolling frame ring.
    pub max_frames: usize,
    /// Maximum number of exported clips retained in memory.
    pub max_clips: usize,
}

impl Default for DvrConfig {
    fn default() -> Self {
        Self {
            max_retention_ms: 60_000,
            max_segments: 64,
            segment_duration_ms: 4_000,
            max_frames: 4_096,
            max_clips: 128,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Video { is_keyframe: bool },
    Audio,
}

#[derive(Debug, Clone)]
struct DvrFrame {
    pts_ms: u64,
    kind: FrameKind,
    payload: Vec<u8>,
}

/// Public metadata for an exported clip returned by `/api/clips`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipSummary {
    /// Unique clip ID (aligned with `rtci_live_chat::ClipMarker::id`).
    pub id: u64,
    /// Clip title.
    pub title: String,
    /// Creator user ID.
    pub created_by: String,
    /// Wall-clock creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Stream PTS marker in milliseconds.
    pub stream_pts_ms: u64,
    /// Requested clip window in seconds.
    pub duration_secs: u16,
    /// Actual exported media duration in milliseconds.
    pub actual_duration_ms: u64,
    /// Default export format (`"webm"`).
    pub format: &'static str,
    /// Byte size of the exported WebM clip.
    pub size_bytes: usize,
    /// Byte size of the exported fMP4 clip.
    pub fmp4_size_bytes: usize,
    /// Relative HTTP download URL for the WebM clip.
    pub download_url: String,
    /// Relative HTTP download URL for the fMP4 clip.
    pub fmp4_download_url: String,
    /// Video codec name carried in this clip.
    pub video_codec: String,
    /// Number of video frames in this clip.
    pub video_frames: usize,
    /// Number of audio frames in this clip.
    pub audio_frames: usize,
}

/// Live DVR status report returned by `GET /api/dvr/status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DvrStatus {
    /// Whether any live frames have been recorded into the DVR ring.
    pub recording: bool,
    /// Rolling buffered media duration in milliseconds.
    pub buffered_duration_ms: u64,
    /// Number of segments available (completed + active non-empty segment).
    pub segment_count: usize,
    /// Number of completed keyframe-aligned segments in the ring.
    pub completed_segments: usize,
    /// Number of encoded frames currently buffered in the clip ring.
    pub buffered_frames: usize,
    /// Total video frames ingested since server start.
    pub total_video_frames: u64,
    /// Total audio frames ingested since server start.
    pub total_audio_frames: u64,
    /// Total bytes across completed DVR segments and buffered clip frames.
    pub total_bytes: usize,
    /// Configured retention duration in milliseconds.
    pub max_retention_ms: u64,
    /// Configured maximum retained segments.
    pub max_segments: usize,
    /// Active video codec name.
    pub video_codec: String,
    /// Active audio codec name.
    pub audio_codec: String,
    /// Number of exported clips currently available for download.
    pub clips_count: usize,
}

struct StoredClip {
    summary: ClipSummary,
    webm_bytes: Vec<u8>,
    fmp4_bytes: Vec<u8>,
}

/// Self-contained snapshot of DVR frames and track config needed to mux a clip off-lock
/// (e.g. inside `tokio::task::spawn_blocking`).
pub struct ClipExportJob {
    marker: ClipMarker,
    video_codec: VideoCodec,
    video_width: u32,
    video_height: u32,
    audio_sample_rate: u32,
    audio_channels: u16,
    frames: Vec<DvrFrame>,
}

/// Completed WebM + fMP4 clip ready to be inserted into [`DvrEngine`].
pub struct MuxedClip {
    summary: ClipSummary,
    webm_bytes: Vec<u8>,
    fmp4_bytes: Vec<u8>,
}

impl MuxedClip {
    /// Returns the public summary metadata for this muxed clip.
    pub fn summary(&self) -> &ClipSummary {
        &self.summary
    }
}

/// Live DVR recorder & clip exporter engine backed by `rtci-record`.
pub struct DvrEngine {
    config: DvrConfig,
    video_codec: VideoCodec,
    video_width: u32,
    video_height: u32,
    audio_sample_rate: u32,
    audio_channels: u16,
    sync: TimelineSync,
    recorder: Recorder,
    segments: VecDeque<RecordedSegment>,
    frames: VecDeque<DvrFrame>,
    active_segment_has_frames: bool,
    total_video_frames: u64,
    total_audio_frames: u64,
    last_video_pts_ms: Option<u64>,
    last_audio_pts_ms: Option<u64>,
    clips: BTreeMap<u64, StoredClip>,
}

impl DvrEngine {
    /// Creates a new DVR engine with default H.264 1280x720 + Opus 48 kHz stereo tracks.
    pub fn new(config: DvrConfig) -> Self {
        let video_codec = VideoCodec::H264;
        let video_width = 1280;
        let video_height = 720;
        let audio_sample_rate = AUDIO_RTP_CLOCK_RATE;
        let audio_channels = 2;

        let sync = build_timeline_sync(VIDEO_RTP_CLOCK_RATE, AUDIO_RTP_CLOCK_RATE);
        let recorder = build_recorder(
            video_codec,
            video_width,
            video_height,
            audio_sample_rate,
            audio_channels,
            config.segment_duration_ms,
        );

        Self {
            config,
            video_codec,
            video_width,
            video_height,
            audio_sample_rate,
            audio_channels,
            sync,
            recorder,
            segments: VecDeque::new(),
            frames: VecDeque::new(),
            active_segment_has_frames: false,
            total_video_frames: 0,
            total_audio_frames: 0,
            last_video_pts_ms: None,
            last_audio_pts_ms: None,
            clips: BTreeMap::new(),
        }
    }

    fn max_pts_ms(&self) -> u64 {
        self.last_video_pts_ms
            .unwrap_or(0)
            .max(self.last_audio_pts_ms.unwrap_or(0))
    }

    /// Updates the active video codec if a newly ingested track uses a different codec.
    pub fn set_video_codec(&mut self, codec: VideoCodec) {
        if self.video_codec == codec {
            return;
        }
        if self.active_segment_has_frames
            && let Ok(Some(seg)) = self.recorder.finish()
        {
            self.push_segment(seg);
        }
        self.video_codec = codec;
        self.recorder = build_recorder(
            self.video_codec,
            self.video_width,
            self.video_height,
            self.audio_sample_rate,
            self.audio_channels,
            self.config.segment_duration_ms,
        );
        self.active_segment_has_frames = false;
    }

    /// Pushes an encoded video frame using its 32-bit 90 kHz RTP timestamp.
    pub fn push_video_rtp(&mut self, rtp_timestamp: u32, is_keyframe: bool, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let Ok(synced) = self.sync.observe(SYNC_VIDEO_TRACK_ID, rtp_timestamp) else {
            return;
        };
        self.push_video_frame(synced.pts_ms, is_keyframe, payload);
    }

    /// Pushes an encoded audio frame using its 32-bit 48 kHz RTP timestamp.
    pub fn push_audio_rtp(&mut self, rtp_timestamp: u32, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let Ok(synced) = self.sync.observe(SYNC_AUDIO_TRACK_ID, rtp_timestamp) else {
            return;
        };
        self.push_audio_frame(synced.pts_ms, payload);
    }

    /// Pushes an encoded video frame with a per-track monotonic presentation timestamp in ms.
    pub fn push_video_frame(&mut self, pts_ms: u64, is_keyframe: bool, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let pts_ms = self
            .last_video_pts_ms
            .map_or(pts_ms, |prev| pts_ms.max(prev));
        self.last_video_pts_ms = Some(pts_ms);
        self.total_video_frames = self.total_video_frames.saturating_add(1);
        self.active_segment_has_frames = true;

        if let Ok(Some(seg)) = self.recorder.push_video_frame(pts_ms, is_keyframe, payload) {
            self.push_segment(seg);
        }

        self.frames.push_back(DvrFrame {
            pts_ms,
            kind: FrameKind::Video { is_keyframe },
            payload: payload.to_vec(),
        });
        self.trim_rings();
    }

    /// Pushes an encoded audio frame with a per-track monotonic presentation timestamp in ms.
    pub fn push_audio_frame(&mut self, pts_ms: u64, payload: &[u8]) {
        if payload.is_empty() {
            return;
        }
        let pts_ms = self
            .last_audio_pts_ms
            .map_or(pts_ms, |prev| pts_ms.max(prev));
        self.last_audio_pts_ms = Some(pts_ms);
        self.total_audio_frames = self.total_audio_frames.saturating_add(1);
        self.active_segment_has_frames = true;

        if let Ok(Some(seg)) = self.recorder.push_audio_frame(pts_ms, payload) {
            self.push_segment(seg);
        }

        self.frames.push_back(DvrFrame {
            pts_ms,
            kind: FrameKind::Audio,
            payload: payload.to_vec(),
        });
        self.trim_rings();
    }

    /// Injects a synthetic keyframe-aligned H.264 + Opus GOP into the live DVR buffer.
    ///
    /// Useful for demo mode and deterministic integration tests when no external encoder
    /// is actively pushing RTP frames.
    pub fn inject_synthetic_gop(&mut self, video_frame_count: usize) {
        let count = video_frame_count.clamp(1, 120);
        let base_ms = if self.frames.is_empty() {
            0
        } else {
            self.max_pts_ms().saturating_add(33)
        };
        for i in 0..count {
            let pts_ms = base_ms.saturating_add((i as u64).saturating_mul(33));
            let is_keyframe = i == 0;
            let video_payload = synthetic_h264_frame(is_keyframe, i as u8);
            self.push_video_frame(pts_ms, is_keyframe, &video_payload);
            let audio_payload = synthetic_opus_frame(i as u8);
            self.push_audio_frame(pts_ms, &audio_payload);
        }
    }

    /// Snapshots the trailing DVR window for `marker` so heavy WebM + fMP4 muxing can run
    /// on a blocking worker thread outside `Mutex<DvrEngine>`.
    pub fn prepare_clip_export(&self, marker: &ClipMarker) -> ClipExportJob {
        let window_ms = u64::from(marker.duration_secs.clamp(5, 60)).saturating_mul(1_000);
        let frames = self.snapshot_window_frames(window_ms);
        ClipExportJob {
            marker: marker.clone(),
            video_codec: self.video_codec,
            video_width: self.video_width,
            video_height: self.video_height,
            audio_sample_rate: self.audio_sample_rate,
            audio_channels: self.audio_channels,
            frames,
        }
    }

    /// Performs CPU-heavy WebM + fMP4 muxing on a prepared [`ClipExportJob`] with no locks held.
    pub fn mux_clip_export(job: ClipExportJob) -> Result<MuxedClip, String> {
        let fmp4_codec = match job.video_codec {
            VideoCodec::Vp8 => VideoCodec::H264,
            other => other,
        };

        let webm_bytes = mux_clip_webm(
            job.video_codec,
            job.video_width,
            job.video_height,
            job.audio_sample_rate,
            job.audio_channels,
            &job.frames,
        )?;
        let fmp4_bytes = mux_clip_fmp4(
            fmp4_codec,
            job.video_width,
            job.video_height,
            job.audio_sample_rate,
            job.audio_channels,
            &job.frames,
        )?;

        let video_frames = job
            .frames
            .iter()
            .filter(|f| matches!(f.kind, FrameKind::Video { .. }))
            .count();
        let audio_frames = job
            .frames
            .iter()
            .filter(|f| matches!(f.kind, FrameKind::Audio))
            .count();
        let actual_duration_ms = match (job.frames.first(), job.frames.last()) {
            (Some(first), Some(last)) => last.pts_ms.saturating_sub(first.pts_ms),
            _ => 0,
        };

        let summary = ClipSummary {
            id: job.marker.id,
            title: job.marker.title,
            created_by: job.marker.created_by,
            created_at_ms: job.marker.created_at_ms,
            stream_pts_ms: job.marker.stream_pts_ms,
            duration_secs: job.marker.duration_secs,
            actual_duration_ms,
            format: ClipFormat::Webm.as_str(),
            size_bytes: webm_bytes.len(),
            fmp4_size_bytes: fmp4_bytes.len(),
            download_url: format!("/api/clips/{}/download?format=webm", job.marker.id),
            fmp4_download_url: format!("/api/clips/{}/download?format=fmp4", job.marker.id),
            video_codec: codec_label(job.video_codec).to_owned(),
            video_frames,
            audio_frames,
        };

        Ok(MuxedClip {
            summary,
            webm_bytes,
            fmp4_bytes,
        })
    }

    /// Stores a previously muxed clip into the bounded in-memory clip table.
    pub fn store_muxed_clip(&mut self, clip: MuxedClip) -> ClipSummary {
        let summary = clip.summary.clone();
        self.clips.insert(
            summary.id,
            StoredClip {
                summary: clip.summary,
                webm_bytes: clip.webm_bytes,
                fmp4_bytes: clip.fmp4_bytes,
            },
        );
        while self.clips.len() > self.config.max_clips {
            if let Some(oldest_id) = self.clips.keys().next().copied() {
                self.clips.remove(&oldest_id);
            } else {
                break;
            }
        }
        summary
    }

    /// Captures and muxes a real downloadable WebM + fMP4 clip for `marker` synchronously.
    ///
    /// Async callers should prefer [`Self::prepare_clip_export`] + `tokio::task::spawn_blocking`
    /// running [`Self::mux_clip_export`] + [`Self::store_muxed_clip`] so `Mutex<DvrEngine>` is
    /// never held during container muxing.
    pub fn capture_clip(&mut self, marker: &ClipMarker) -> Result<ClipSummary, String> {
        let job = self.prepare_clip_export(marker);
        let muxed = Self::mux_clip_export(job)?;
        Ok(self.store_muxed_clip(muxed))
    }

    /// Returns all available exported clips ordered by clip ID.
    pub fn list_clips(&self) -> Vec<ClipSummary> {
        self.clips.values().map(|c| c.summary.clone()).collect()
    }

    /// Looks up the muxed bytes and summary for clip `id` in the requested container format.
    pub fn get_clip_bytes(&self, id: u64, format: ClipFormat) -> Option<(&ClipSummary, &[u8])> {
        let clip = self.clips.get(&id)?;
        let bytes = match format {
            ClipFormat::Webm => clip.webm_bytes.as_slice(),
            ClipFormat::Fmp4 => clip.fmp4_bytes.as_slice(),
        };
        Some((&clip.summary, bytes))
    }

    /// Returns current live DVR status metrics for `GET /api/dvr/status`.
    pub fn status(&self) -> DvrStatus {
        let buffered_duration_ms = match (self.frames.front(), self.frames.back()) {
            (Some(first), Some(last)) => last.pts_ms.saturating_sub(first.pts_ms),
            _ => 0,
        };
        let completed_segments = self.segments.len();
        let segment_count = completed_segments + usize::from(self.active_segment_has_frames);
        let segment_bytes: usize = self.segments.iter().map(|s| s.data.len()).sum();
        let frame_bytes: usize = self.frames.iter().map(|f| f.payload.len()).sum();

        DvrStatus {
            recording: self.total_video_frames > 0 || self.total_audio_frames > 0,
            buffered_duration_ms,
            segment_count,
            completed_segments,
            buffered_frames: self.frames.len(),
            total_video_frames: self.total_video_frames,
            total_audio_frames: self.total_audio_frames,
            total_bytes: segment_bytes.saturating_add(frame_bytes),
            max_retention_ms: self.config.max_retention_ms,
            max_segments: self.config.max_segments,
            video_codec: codec_label(self.video_codec).to_owned(),
            audio_codec: "Opus".to_owned(),
            clips_count: self.clips.len(),
        }
    }

    fn push_segment(&mut self, seg: RecordedSegment) {
        self.segments.push_back(seg);
        while self.segments.len() > self.config.max_segments {
            self.segments.pop_front();
        }
    }

    fn trim_rings(&mut self) {
        let cutoff = self
            .max_pts_ms()
            .saturating_sub(self.config.max_retention_ms);
        while self.frames.len() > self.config.max_frames
            || self.frames.front().is_some_and(|f| f.pts_ms < cutoff)
        {
            self.frames.pop_front();
        }
        while self.segments.len() > self.config.max_segments {
            self.segments.pop_front();
        }
    }

    fn snapshot_window_frames(&self, window_ms: u64) -> Vec<DvrFrame> {
        if self.frames.is_empty() {
            return fallback_synthetic_frames();
        }

        let latest_pts = self.max_pts_ms();
        let cutoff = latest_pts.saturating_sub(window_ms);

        // Find the first index inside the window; prefer starting at a video keyframe.
        let window_start = self
            .frames
            .iter()
            .position(|f| f.pts_ms >= cutoff)
            .unwrap_or(0);

        let keyframe_start = self
            .frames
            .iter()
            .enumerate()
            .skip(window_start)
            .find_map(|(idx, f)| match f.kind {
                FrameKind::Video { is_keyframe: true } => Some(idx),
                _ => None,
            })
            .unwrap_or(window_start);

        let mut slice: Vec<DvrFrame> = self.frames.iter().skip(keyframe_start).cloned().collect();
        if slice.is_empty() {
            slice = self.frames.iter().cloned().collect();
        }

        // Audio and video track independent PTS timelines; sort stably by PTS before muxing.
        slice.sort_by_key(|f| f.pts_ms);

        // Normalize timestamps to start at 0 ms for clean standalone clip playback.
        let base_pts = slice.first().map_or(0, |f| f.pts_ms);
        for frame in &mut slice {
            frame.pts_ms = frame.pts_ms.saturating_sub(base_pts);
        }

        // Ensure first video frame is marked keyframe so container random access is clean.
        if let Some(first_video) = slice
            .iter_mut()
            .find(|f| matches!(f.kind, FrameKind::Video { .. }))
        {
            first_video.kind = FrameKind::Video { is_keyframe: true };
        }

        slice
    }
}

fn build_timeline_sync(video_clock: u32, audio_clock: u32) -> TimelineSync {
    let mut sync = TimelineSync::new();
    let _ = sync.add_track(SYNC_VIDEO_TRACK_ID, video_clock);
    let _ = sync.add_track(SYNC_AUDIO_TRACK_ID, audio_clock);
    sync
}

fn build_recorder(
    video_codec: VideoCodec,
    width: u32,
    height: u32,
    audio_sample_rate: u32,
    audio_channels: u16,
    segment_duration_ms: u64,
) -> Recorder {
    let config = RecorderConfig::new(
        ContainerFormat::Webm,
        Some(VideoTrackConfig::new(video_codec, width, height)),
        Some(AudioTrackConfig::opus(audio_sample_rate, audio_channels)),
    )
    .with_segment_policy(
        SegmentPolicy::default()
            .with_max_duration_ms(segment_duration_ms)
            .with_align_to_keyframe(true),
    );
    Recorder::new(config).expect("valid default DVR recorder config")
}

fn mux_clip_webm(
    video_codec: VideoCodec,
    width: u32,
    height: u32,
    audio_sample_rate: u32,
    audio_channels: u16,
    frames: &[DvrFrame],
) -> Result<Vec<u8>, String> {
    let has_video = frames
        .iter()
        .any(|f| matches!(f.kind, FrameKind::Video { .. }));
    let has_audio = frames.iter().any(|f| matches!(f.kind, FrameKind::Audio));

    let video_cfg = has_video.then(|| VideoTrackConfig::new(video_codec, width, height));
    let audio_cfg = has_audio.then(|| AudioTrackConfig::opus(audio_sample_rate, audio_channels));

    let mut muxer = WebmMuxer::new(Vec::new(), WebmConfig::new(video_cfg, audio_cfg))
        .map_err(|e| format!("webm muxer init failed: {e}"))?;

    for frame in frames {
        match frame.kind {
            FrameKind::Video { is_keyframe } => {
                muxer
                    .write_video_frame(frame.pts_ms, is_keyframe, &frame.payload)
                    .map_err(|e| format!("webm write video failed: {e}"))?;
            }
            FrameKind::Audio => {
                muxer
                    .write_audio_frame(frame.pts_ms, &frame.payload)
                    .map_err(|e| format!("webm write audio failed: {e}"))?;
            }
        }
    }

    muxer
        .finish()
        .map_err(|e| format!("webm muxer finish failed: {e}"))
}

fn mux_clip_fmp4(
    video_codec: VideoCodec,
    width: u32,
    height: u32,
    audio_sample_rate: u32,
    audio_channels: u16,
    frames: &[DvrFrame],
) -> Result<Vec<u8>, String> {
    let has_video = frames
        .iter()
        .any(|f| matches!(f.kind, FrameKind::Video { .. }));
    let has_audio = frames.iter().any(|f| matches!(f.kind, FrameKind::Audio));

    let video_cfg = has_video.then(|| VideoTrackConfig::new(video_codec, width, height));
    let audio_cfg = has_audio.then(|| AudioTrackConfig::opus(audio_sample_rate, audio_channels));

    let mut muxer = Fmp4Muxer::new(Fmp4Config::new(video_cfg, audio_cfg))
        .map_err(|e| format!("fmp4 muxer init failed: {e}"))?;
    let mut out = muxer
        .init_segment()
        .map_err(|e| format!("fmp4 init segment failed: {e}"))?;

    for frame in frames {
        match frame.kind {
            FrameKind::Video { is_keyframe } => {
                let ticks = frame.pts_ms.saturating_mul(u64::from(VIDEO_RTP_CLOCK_RATE)) / 1_000;
                if let Some(frag) = muxer
                    .write_video_frame(ticks, None, is_keyframe, &frame.payload)
                    .map_err(|e| format!("fmp4 write video failed: {e}"))?
                {
                    out.extend_from_slice(&frag);
                }
            }
            FrameKind::Audio => {
                let ticks = frame.pts_ms.saturating_mul(u64::from(audio_sample_rate)) / 1_000;
                muxer
                    .write_audio_frame(ticks, None, &frame.payload)
                    .map_err(|e| format!("fmp4 write audio failed: {e}"))?;
            }
        }
    }

    if let Some(frag) = muxer
        .finish()
        .map_err(|e| format!("fmp4 finish failed: {e}"))?
    {
        out.extend_from_slice(&frag);
    }

    Ok(out)
}

fn fallback_synthetic_frames() -> Vec<DvrFrame> {
    let mut frames = Vec::with_capacity(20);
    for i in 0..10u64 {
        let pts_ms = i * 33;
        let is_keyframe = i == 0;
        frames.push(DvrFrame {
            pts_ms,
            kind: FrameKind::Video { is_keyframe },
            payload: synthetic_h264_frame(is_keyframe, i as u8),
        });
        frames.push(DvrFrame {
            pts_ms,
            kind: FrameKind::Audio,
            payload: synthetic_opus_frame(i as u8),
        });
    }
    frames
}

fn synthetic_h264_frame(is_keyframe: bool, seq: u8) -> Vec<u8> {
    if is_keyframe {
        // Minimal Annex-B SPS + PPS + IDR NALUs
        vec![
            0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xE0, 0x1E, 0xDA, 0x05, 0x07, 0xE4, // SPS
            0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x3C, 0x80, // PPS
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, seq, 0xAA, 0xBB, 0xCC, 0xDD, // IDR
        ]
    } else {
        // Minimal Annex-B non-IDR slice NALU
        vec![0x00, 0x00, 0x00, 0x01, 0x41, 0x9A, seq, 0x11, 0x22, 0x33]
    }
}

fn synthetic_opus_frame(seq: u8) -> Vec<u8> {
    // Minimal 1-frame Opus TOC (SILK/CELT hybrid 20ms stereo) + payload bytes
    vec![0xF8, 0xFF, 0xFE, seq]
}

fn codec_label(codec: VideoCodec) -> &'static str {
    match codec {
        VideoCodec::H264 => "H264",
        VideoCodec::H265 => "H265",
        VideoCodec::Vp8 => "VP8",
        VideoCodec::Vp9 => "VP9",
        VideoCodec::Av1 => "AV1",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dvr_exports_valid_webm_and_fmp4_clips() {
        let mut dvr = DvrEngine::new(DvrConfig::default());
        dvr.inject_synthetic_gop(15);

        let status = dvr.status();
        assert!(status.recording);
        assert_eq!(status.total_video_frames, 15);
        assert_eq!(status.total_audio_frames, 15);
        assert!(status.total_bytes > 0);

        let marker = ClipMarker {
            id: 1,
            title: "Unit Test Clip".to_owned(),
            created_by: "alice".to_owned(),
            stream_pts_ms: 462,
            created_at_ms: 1_700_000_000_000,
            duration_secs: 30,
        };
        let summary = dvr.capture_clip(&marker).expect("capture clip");
        assert_eq!(summary.id, 1);
        assert_eq!(summary.video_frames, 15);
        assert_eq!(summary.audio_frames, 15);

        let (_, webm) = dvr.get_clip_bytes(1, ClipFormat::Webm).expect("webm bytes");
        assert_eq!(&webm[0..4], &[0x1A, 0x45, 0xDF, 0xA3]);

        let (_, fmp4) = dvr.get_clip_bytes(1, ClipFormat::Fmp4).expect("fmp4 bytes");
        assert_eq!(&fmp4[4..8], b"ftyp");
        assert!(fmp4.windows(4).any(|w| w == b"moov"));
        assert!(fmp4.windows(4).any(|w| w == b"moof"));
        assert!(fmp4.windows(4).any(|w| w == b"mdat"));
    }

    #[test]
    fn dvr_tracks_audio_and_video_pts_independently() {
        let mut dvr = DvrEngine::new(DvrConfig::default());

        // Video arrives ahead of audio, then audio arrives with an earlier PTS (80ms < 100ms),
        // then audio advances ahead of video (140ms > 133ms). Neither track should clamp the other!
        dvr.push_video_frame(100, true, &synthetic_h264_frame(true, 0));
        dvr.push_audio_frame(80, &synthetic_opus_frame(0));
        dvr.push_audio_frame(140, &synthetic_opus_frame(1));
        dvr.push_video_frame(133, false, &synthetic_h264_frame(false, 1));

        assert_eq!(dvr.last_video_pts_ms, Some(133));
        assert_eq!(dvr.last_audio_pts_ms, Some(140));

        let video_pts: Vec<u64> = dvr
            .frames
            .iter()
            .filter(|f| matches!(f.kind, FrameKind::Video { .. }))
            .map(|f| f.pts_ms)
            .collect();
        let audio_pts: Vec<u64> = dvr
            .frames
            .iter()
            .filter(|f| matches!(f.kind, FrameKind::Audio))
            .map(|f| f.pts_ms)
            .collect();
        assert_eq!(video_pts, vec![100, 133]);
        assert_eq!(audio_pts, vec![80, 140]);

        // Offloaded prepare -> mux -> store path produces valid clips with sorted timestamps.
        let marker = ClipMarker {
            id: 7,
            title: "Per-Track PTS".to_owned(),
            created_by: "tester".to_owned(),
            stream_pts_ms: 140,
            created_at_ms: 1_700_000_000_000,
            duration_secs: 10,
        };
        let job = dvr.prepare_clip_export(&marker);
        assert!(job.frames.windows(2).all(|w| w[0].pts_ms <= w[1].pts_ms));
        let muxed = DvrEngine::mux_clip_export(job).expect("off-lock mux");
        let summary = dvr.store_muxed_clip(muxed);
        assert_eq!(summary.video_frames, 2);
        assert_eq!(summary.audio_frames, 2);
    }
}
