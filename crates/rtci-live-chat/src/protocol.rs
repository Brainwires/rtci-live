//! Structured JSON wire protocol (`ClientMsg` / `ServerEvent`) for `chat` and `mod` channels.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::types::{
    ChatMessage, ClipMarker, HostEvent, ModAction, Poll, Prediction, RaidEvent, RedemptionReward,
    RejectCode, Role, RoomModes, StreamMetadata,
};

/// Client-to-server wire message carried over WebRTC DataChannels (`chat` / `mod`) or WebSocket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Registers or updates the caller's display name upon joining.
    Join {
        /// Display name requested by the client.
        display_name: String,
    },
    /// Submits a chat message for authoritative moderation and fan-out.
    SendChat {
        /// Chat message text.
        text: String,
        /// Optional message ID being replied to.
        #[serde(default)]
        reply_to: Option<u64>,
    },
    /// Submits a privileged moderation or room-control command (`mod` channel).
    ModCommand {
        /// Action to execute.
        #[serde(flatten)]
        action: ModAction,
    },
    /// Creates a new live poll (Owner/Moderator only).
    CreatePoll {
        /// Poll question.
        question: String,
        /// 2..=6 answer options.
        options: Vec<String>,
        /// Poll duration in seconds.
        duration_secs: u64,
    },
    /// Casts a vote in an open poll (strictly one vote per user).
    VotePoll {
        /// Target poll ID.
        poll_id: u64,
        /// Zero-based option index.
        option_index: usize,
    },
    /// Closes an open poll early (Owner/Moderator only).
    ClosePoll {
        /// Target poll ID.
        poll_id: u64,
    },
    /// Creates a new channel-points prediction (Owner/Moderator only).
    CreatePrediction {
        /// Prediction title.
        title: String,
        /// 2..=4 outcome labels.
        outcomes: Vec<String>,
    },
    /// Stakes channel points on a prediction outcome.
    StakePrediction {
        /// Target prediction ID.
        prediction_id: u64,
        /// Zero-based outcome index.
        outcome_index: usize,
        /// Number of channel points to stake.
        points: u64,
    },
    /// Resolves a prediction and distributes the pool proportionally to winners (Owner/Moderator).
    ResolvePrediction {
        /// Target prediction ID.
        prediction_id: u64,
        /// Winning zero-based outcome index.
        winning_outcome: usize,
    },
    /// Cancels a prediction and refunds all staked points (Owner/Moderator).
    RefundPrediction {
        /// Target prediction ID.
        prediction_id: u64,
    },
    /// Sends a live hype/emote reaction pulse.
    React {
        /// Emote or reaction identifier (e.g. `"🔥"`, `":hype:"`).
        emote: String,
    },
    /// Redeems a custom channel-points reward.
    RedeemReward {
        /// Reward identifier.
        reward_id: String,
        /// Optional viewer note attached to the redemption.
        #[serde(default)]
        note: Option<String>,
    },
    /// Creates a timestamped clip marker on the live broadcast.
    CreateClip {
        /// Clip title.
        title: String,
        /// Current stream PTS in milliseconds.
        stream_pts_ms: u64,
        /// Requested clip length in seconds (`5..=60`).
        duration_secs: u16,
    },
}

/// Full room snapshot payload sent to a newly joined client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomSnapshotData {
    /// Current stream metadata.
    pub metadata: StreamMetadata,
    /// Active chat room modes.
    pub modes: RoomModes,
    /// Currently pinned message, if any.
    pub pinned_message: Option<ChatMessage>,
    /// Active or most recent poll, if any.
    pub active_poll: Option<Poll>,
    /// Active or most recent prediction, if any.
    pub active_prediction: Option<Prediction>,
    /// Recent non-cleared chat scrollback.
    pub recent_messages: Vec<ChatMessage>,
    /// Configured channel-points rewards.
    pub rewards: Vec<RedemptionReward>,
    /// Current user's authoritative role.
    pub your_role: Role,
    /// Current user's channel points balance.
    pub your_points: u64,
}

/// Authoritative server-to-client wire event broadcast to viewers or sent directly to one client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    /// Full room snapshot sent to a newly joined client.
    RoomSnapshot(Box<RoomSnapshotData>),
    /// Approved chat message broadcast to the room.
    ChatMessage(ChatMessage),
    /// Single message deletion tombstone.
    MessageDeleted {
        /// Deleted message ID.
        message_id: u64,
        /// Moderator who deleted it.
        by: String,
    },
    /// Full chat clear tombstone.
    ChatCleared {
        /// Moderator who cleared chat.
        by: String,
    },
    /// User was temporarily timed out.
    UserTimedOut {
        /// Timed-out user ID.
        user_id: String,
        /// Expiration timestamp in milliseconds.
        until_ms: u64,
        /// Duration in seconds.
        duration_secs: u64,
        /// Optional reason.
        reason: Option<String>,
        /// Moderator who issued the timeout.
        by: String,
    },
    /// User was permanently banned.
    UserBanned {
        /// Banned user ID.
        user_id: String,
        /// Optional reason.
        reason: Option<String>,
        /// Moderator who issued the ban.
        by: String,
    },
    /// User ban was lifted.
    UserUnbanned {
        /// Unbanned user ID.
        user_id: String,
        /// Moderator who lifted the ban.
        by: String,
    },
    /// User's channel role was updated.
    RoleUpdated {
        /// Target user ID.
        user_id: String,
        /// Newly assigned role.
        role: Role,
        /// Staff member who updated the role.
        by: String,
    },
    /// User's explicit `AllowlistOnly` speak permission was updated.
    SpeakPermissionUpdated {
        /// Target user ID.
        user_id: String,
        /// Whether the user may speak in allowlist-only mode.
        allowed: bool,
        /// Staff member who updated the permission.
        by: String,
    },
    /// Room modes changed.
    ModesUpdated {
        /// Updated room modes.
        modes: RoomModes,
        /// Staff member who updated the modes.
        by: String,
    },
    /// AutoMod blocked word list updated.
    AutomodUpdated {
        /// Current sorted blocked words.
        words: Vec<String>,
        /// Staff member who updated the filter.
        by: String,
    },
    /// Pinned message set or cleared.
    MessagePinned {
        /// Pinned message (`None` when unpinned).
        message: Option<ChatMessage>,
        /// Staff member who pinned/unpinned.
        by: String,
    },
    /// Highlighted channel announcement.
    Announcement {
        /// Announcement text.
        text: String,
        /// Optional accent color.
        color: Option<String>,
        /// Staff member who sent the announcement.
        by: String,
        /// Timestamp in milliseconds.
        ts_ms: u64,
    },
    /// Live poll created, voted on, or closed.
    PollUpdated(Poll),
    /// Live prediction created, staked on, resolved, or refunded.
    PredictionUpdated(Prediction),
    /// Coalesced burst of viewer emote reactions.
    ReactionBurst {
        /// Map of emote -> reaction count in this window.
        counts: BTreeMap<String, u64>,
        /// Timestamp in milliseconds.
        ts_ms: u64,
    },
    /// Channel points balance update for a specific user.
    PointsUpdated {
        /// Affected user ID.
        user_id: String,
        /// New total balance.
        balance: u64,
        /// Signed change applied.
        delta: i64,
        /// Human-readable reason.
        reason: String,
    },
    /// Channel-points reward redeemed.
    RewardRedeemed {
        /// Unique redemption ID.
        redemption_id: u64,
        /// Redeeming user ID.
        user_id: String,
        /// Redeeming user display name.
        display_name: String,
        /// Reward title.
        reward_title: String,
        /// Cost deducted.
        cost: u64,
        /// Optional viewer note.
        note: Option<String>,
        /// Timestamp in milliseconds.
        ts_ms: u64,
    },
    /// Clip marker created.
    ClipCreated(ClipMarker),
    /// Raid started.
    RaidStarted(RaidEvent),
    /// Host redirect started.
    HostStarted(HostEvent),
    /// Stream title, category, live status, or viewer count changed.
    StreamMetadataUpdated(StreamMetadata),
    /// Direct rejection sent only to the caller whose request failed validation or ACLs.
    Rejected {
        /// Machine-readable rejection code.
        code: RejectCode,
        /// Human-readable explanation.
        reason: String,
        /// Optional retry delay in milliseconds (e.g. slow mode or timeout remaining).
        retry_after_ms: Option<u64>,
    },
}

/// Output produced by handling a single [`ClientMsg`] or server action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionOutcome {
    /// Events to fan out to all connected viewers in the room.
    pub broadcast: Vec<ServerEvent>,
    /// Events delivered directly to the triggering user only (e.g. rejections, snapshots).
    pub direct: Vec<ServerEvent>,
}

impl ActionOutcome {
    /// Outcome with a single room-wide broadcast event.
    pub fn broadcast(event: ServerEvent) -> Self {
        Self {
            broadcast: vec![event],
            direct: Vec::new(),
        }
    }

    /// Outcome with a single direct-only event.
    pub fn direct(event: ServerEvent) -> Self {
        Self {
            broadcast: Vec::new(),
            direct: vec![event],
        }
    }

    /// Outcome representing a direct rejection to the caller.
    pub fn reject(
        code: RejectCode,
        reason: impl Into<String>,
        retry_after_ms: Option<u64>,
    ) -> Self {
        Self::direct(ServerEvent::Rejected {
            code,
            reason: reason.into(),
            retry_after_ms,
        })
    }
}
