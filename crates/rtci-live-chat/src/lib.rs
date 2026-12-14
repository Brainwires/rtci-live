#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure sans-I/O streamer-server-authoritative chat, moderation, and Twitch-inspired interactive
//! state machine for `rtci-live`.
//!
//! Every chat message and interactive action travels exclusively through the streamer's server
//! (`chat` / `mod` WebRTC DataChannels or WebSocket fallback) — viewers never exchange chat P2P.
//! All moderation rules, strict role hierarchy, slow mode, allowlist-only speaker grants, AutoMod
//! word filters, polls, predictions, channel points, clips, and raids execute deterministically
//! inside [`ChatEngine`].

pub mod engine;
pub mod protocol;
pub mod types;

pub use engine::{ChatEngine, MAX_CHAT_MESSAGE_CHARS, MAX_RECENT_MESSAGES, MAX_TIMEOUT_SECS};
pub use protocol::{ActionOutcome, ClientMsg, RoomSnapshotData, ServerEvent};
pub use types::{
    ChatMessage, ClipMarker, HostEvent, ModAction, Poll, PollOption, PollStatus, Prediction,
    PredictionOutcome, PredictionStatus, RaidEvent, RedemptionReward, RejectCode, Role, RoomModes,
    StreamMetadata, UserProfile,
};
