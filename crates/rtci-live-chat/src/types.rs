//! Domain types for authoritative chat, roles, moderation, and interactive live events.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Channel role with strict privilege hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Unauthenticated or anonymous viewer (read-only unless guests are allowed).
    Guest = 0,
    /// Authenticated standard viewer.
    Viewer = 1,
    /// Paid subscriber / channel member.
    Subscriber = 2,
    /// Recognized VIP (bypasses slow mode).
    Vip = 3,
    /// Appointed channel moderator (cannot act against Owner or peer Moderators).
    Moderator = 4,
    /// Channel streamer / owner (full unrestricted authority).
    Owner = 5,
}

impl Role {
    /// Numeric privilege tier used for strict hierarchy enforcement.
    pub const fn level(self) -> u8 {
        self as u8
    }

    /// Returns `true` for [`Role::Owner`] and [`Role::Moderator`].
    pub const fn is_staff(self) -> bool {
        matches!(self, Self::Owner | Self::Moderator)
    }

    /// Returns whether `self` has authority to moderate `target`.
    ///
    /// - `Owner` can moderate anyone except another `Owner`.
    /// - `Moderator` can moderate `Vip`, `Subscriber`, `Viewer`, and `Guest`, but NEVER `Owner`
    ///   or another `Moderator`.
    pub const fn can_moderate(self, target: Self) -> bool {
        match self {
            Self::Owner => !matches!(target, Self::Owner),
            Self::Moderator => target.level() < Self::Moderator.level(),
            _ => false,
        }
    }
}

/// Authoritative server-side profile for a user in a channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    /// Stable user identifier.
    pub user_id: String,
    /// Display name rendered in chat.
    pub display_name: String,
    /// Assigned channel role.
    pub role: Role,
    /// Whether this user follows the channel.
    pub is_follower: bool,
    /// Timestamp (ms) when the user began following, if following.
    pub followed_since_ms: Option<u64>,
    /// Explicit speaker grant for `AllowlistOnly` mode.
    pub can_speak_allowlist: bool,
    /// Channel points balance accrued from watching / P2P contribution.
    pub channel_points: u64,
    /// Optional visual badges (e.g. `"FOUNDER"`, `"P2P_SEED"`).
    pub badges: Vec<String>,
}

impl UserProfile {
    /// Creates a new viewer profile.
    pub fn new(user_id: impl Into<String>, display_name: impl Into<String>, role: Role) -> Self {
        Self {
            user_id: user_id.into(),
            display_name: display_name.into(),
            role,
            is_follower: role.level() >= Role::Subscriber.level(),
            followed_since_ms: None,
            can_speak_allowlist: role.is_staff(),
            channel_points: 0,
            badges: Vec::new(),
        }
    }
}

/// Live chat room restrictions controlled exclusively by Owner / Moderators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomModes {
    /// Per-user slow-mode cooldown in seconds (`0` = disabled).
    pub slow_mode_secs: u32,
    /// Followers-only mode: `None` = disabled, `Some(min_secs)` = enabled.
    pub followers_only_min_secs: Option<u64>,
    /// When `true`, only `Subscriber`, `Vip`, `Moderator`, and `Owner` may chat.
    pub subscribers_only: bool,
    /// When `true`, only emote tokens (e.g. `:pog:` or Unicode emoji) are accepted.
    pub emote_only: bool,
    /// When `true`, only `Owner`, `Moderator`, and explicitly allowlisted speakers may chat.
    pub allowlist_only: bool,
    /// Whether `Guest` users may send chat messages when no stricter mode blocks them.
    pub guests_can_chat: bool,
    /// Panic shield mode (forces subscribers-only and blocks guests).
    pub shield_mode: bool,
}

impl Default for RoomModes {
    fn default() -> Self {
        Self {
            slow_mode_secs: 0,
            followers_only_min_secs: None,
            subscribers_only: false,
            emote_only: false,
            allowlist_only: false,
            guests_can_chat: true,
            shield_mode: false,
        }
    }
}

/// A single authoritative chat message assigned a monotonic sequence ID by the streamer's server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Monotonically increasing server-assigned message ID.
    pub id: u64,
    /// Sender user ID.
    pub user_id: String,
    /// Sender display name.
    pub display_name: String,
    /// Sender role at time of broadcast.
    pub role: Role,
    /// Sender badges.
    pub badges: Vec<String>,
    /// Message text body.
    pub text: String,
    /// Optional parent message ID being replied to.
    pub reply_to: Option<u64>,
    /// Server timestamp in milliseconds.
    pub ts_ms: u64,
    /// Whether this message was highlighted (e.g. via channel points redemption).
    pub highlighted: bool,
    /// Whether this message has been deleted by a moderator.
    pub deleted: bool,
}

/// Live channel metadata shown in the player header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamMetadata {
    /// Channel slug.
    pub channel: String,
    /// Broadcast title.
    pub title: String,
    /// Stream category / topic.
    pub category: String,
    /// Whether a WHIP publisher is currently live.
    pub is_live: bool,
    /// Current concurrent viewer count.
    pub viewer_count: u64,
}

/// Single option in a live [`Poll`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollOption {
    /// Option display label.
    pub label: String,
    /// Current authoritative vote count.
    pub votes: u64,
}

/// Lifecycle state of a [`Poll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PollStatus {
    /// Accepting votes.
    Open,
    /// Closed with final tally.
    Closed,
}

/// Live interactive viewer poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Poll {
    /// Unique poll identifier.
    pub id: u64,
    /// Poll question.
    pub question: String,
    /// Options with live tallies.
    pub options: Vec<PollOption>,
    /// Current poll status.
    pub status: PollStatus,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Planned closing timestamp in milliseconds.
    pub ends_at_ms: u64,
    /// Creator user ID.
    pub created_by: String,
    /// Set of user IDs who have already voted (enforces one vote per user).
    #[serde(skip)]
    pub voters: BTreeSet<String>,
}

/// Single outcome in a channel-points [`Prediction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredictionOutcome {
    /// Outcome label (e.g. `"Win"`, `"Lose"`).
    pub label: String,
    /// Total channel points staked on this outcome.
    pub total_points: u64,
    /// Number of unique participants who staked on this outcome.
    pub participants: u64,
}

/// Lifecycle state of a [`Prediction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredictionStatus {
    /// Accepting stakes.
    Open,
    /// Betting closed, awaiting streamer resolution.
    Locked,
    /// Resolved in favor of `winning_outcome` with points paid out.
    Resolved {
        /// Zero-based index of the winning outcome.
        winning_outcome: usize,
    },
    /// Cancelled and all staked points refunded.
    Refunded,
}

/// Live channel-points prediction market.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prediction {
    /// Unique prediction identifier.
    pub id: u64,
    /// Prediction prompt/title.
    pub title: String,
    /// Possible outcomes.
    pub outcomes: Vec<PredictionOutcome>,
    /// Lifecycle status.
    pub status: PredictionStatus,
    /// Creator user ID.
    pub created_by: String,
    /// Creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Per-user stake records `(outcome_index, total_points_staked)`.
    #[serde(skip)]
    pub stakes: BTreeMap<String, (usize, u64)>,
}

/// Custom channel-points reward definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedemptionReward {
    /// Stable reward slug/ID.
    pub id: String,
    /// Reward display title.
    pub title: String,
    /// Cost in channel points.
    pub cost: u64,
    /// Whether viewers can currently redeem this reward.
    pub enabled: bool,
}

/// Stream timestamp clip bookmark created by streamer or viewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipMarker {
    /// Unique clip marker ID.
    pub id: u64,
    /// Clip title.
    pub title: String,
    /// User who created the clip marker.
    pub created_by: String,
    /// Stream presentation timestamp in milliseconds.
    pub stream_pts_ms: u64,
    /// Wall-clock creation timestamp in milliseconds.
    pub created_at_ms: u64,
    /// Requested clip window duration in seconds (clamped to `5..=60`).
    pub duration_secs: u16,
}

/// Outgoing raid redirect event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RaidEvent {
    /// Destination channel name.
    pub target_channel: String,
    /// Destination URL.
    pub target_url: String,
    /// Streamer/mod who initiated the raid.
    pub initiated_by: String,
    /// Number of viewers carried in the raid.
    pub viewer_count: u64,
    /// Countdown seconds before redirect.
    pub countdown_secs: u16,
    /// Creation timestamp in milliseconds.
    pub ts_ms: u64,
}

/// Outgoing host redirect event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEvent {
    /// Hosted channel name.
    pub target_channel: String,
    /// Hosted channel URL.
    pub target_url: String,
    /// Streamer/mod who initiated the host.
    pub initiated_by: String,
    /// Creation timestamp in milliseconds.
    pub ts_ms: u64,
}

/// Reason code when the server rejects a chat, moderation, or interactive action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectCode {
    /// Caller lacks required role or attempted privilege escalation.
    Unauthorized,
    /// User is permanently banned from the channel.
    Banned,
    /// User is currently timed out.
    TimedOut,
    /// Room is in `AllowlistOnly` mode and user does not have explicit speak permission.
    NotOnAllowlist,
    /// Room is in `FollowersOnly` mode and user does not satisfy follow duration.
    FollowersOnly,
    /// Room is in `SubscribersOnly` or `ShieldMode`.
    SubscribersOnly,
    /// Room is in `EmoteOnly` mode and message contained non-emote text.
    EmoteOnly,
    /// Guests are currently disabled from chatting.
    GuestsDisabled,
    /// User hit slow-mode cooldown.
    SlowMode,
    /// Message matched the channel's AutoMod word filter.
    AutomodBlocked,
    /// Invalid request payload (empty text, too long, unknown target, duplicate vote, etc.).
    InvalidRequest,
    /// Insufficient channel points for prediction stake or reward redemption.
    InsufficientPoints,
}

/// Moderation and channel-control actions accepted on the `mod` channel or admin API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ModAction {
    /// Permanently bans `target` from chatting.
    Ban {
        /// Target user ID.
        target: String,
        /// Optional moderation reason.
        reason: Option<String>,
    },
    /// Lifts a ban on `target`.
    Unban {
        /// Target user ID.
        target: String,
    },
    /// Temporarily mutes `target` for `duration_secs` seconds.
    Timeout {
        /// Target user ID.
        target: String,
        /// Timeout duration in seconds (1..=1_209_600).
        duration_secs: u64,
        /// Optional moderation reason.
        reason: Option<String>,
    },
    /// Deletes a single chat message by ID across all clients.
    DeleteMessage {
        /// Message ID to delete.
        message_id: u64,
    },
    /// Clears chat history across all clients.
    ClearChat,
    /// Enables or disables slow mode (`0` disables).
    SetSlowMode {
        /// Cooldown interval in seconds.
        interval_secs: u32,
    },
    /// Enables or disables followers-only mode.
    SetFollowersOnly {
        /// Whether followers-only mode is active.
        enabled: bool,
        /// Minimum follow duration in seconds.
        #[serde(default)]
        min_follow_secs: u64,
    },
    /// Enables or disables subscribers-only mode.
    SetSubscribersOnly {
        /// Whether subscribers-only mode is active.
        enabled: bool,
    },
    /// Enables or disables emote-only mode.
    SetEmoteOnly {
        /// Whether emote-only mode is active.
        enabled: bool,
    },
    /// Enables or disables explicit allowlist-only speaker mode.
    SetAllowlistOnly {
        /// Whether allowlist-only mode is active.
        enabled: bool,
    },
    /// Explicitly grants speaker permission in `AllowlistOnly` mode.
    GrantSpeak {
        /// Target user ID.
        target: String,
    },
    /// Revokes speaker permission in `AllowlistOnly` mode.
    RevokeSpeak {
        /// Target user ID.
        target: String,
    },
    /// Grants a channel role (`Moderator` requires `Owner`; `Owner` cannot be granted).
    GrantRole {
        /// Target user ID.
        target: String,
        /// Role to assign.
        role: Role,
    },
    /// Revokes elevated role back to `Viewer` (revoking `Moderator` requires `Owner`).
    RevokeRole {
        /// Target user ID.
        target: String,
    },
    /// Adds a blocked word/phrase to the AutoMod word filter.
    AddAutomodWord {
        /// Word or phrase (matched case-insensitively).
        word: String,
    },
    /// Removes a blocked word/phrase from the AutoMod word filter.
    RemoveAutomodWord {
        /// Word or phrase to remove.
        word: String,
    },
    /// Pins an existing non-deleted chat message to the top of chat.
    PinMessage {
        /// Message ID to pin.
        message_id: u64,
    },
    /// Unpins the currently pinned chat message.
    UnpinMessage,
    /// Toggles panic Shield Mode.
    SetShieldMode {
        /// Whether shield mode is active.
        enabled: bool,
    },
    /// Broadcasts a highlighted channel announcement banner.
    Announcement {
        /// Announcement message text.
        text: String,
        /// Optional accent color (e.g. `"purple"`, `"blue"`, `"amber"`).
        color: Option<String>,
    },
    /// Updates stream title and/or category.
    UpdateStreamInfo {
        /// Optional new stream title.
        title: Option<String>,
        /// Optional new stream category.
        category: Option<String>,
    },
    /// Initiates a raid redirect to another channel.
    StartRaid {
        /// Target channel slug.
        target_channel: String,
        /// Target stream URL.
        target_url: String,
        /// Countdown in seconds before viewers follow the raid.
        countdown_secs: u16,
    },
    /// Initiates a host redirect to another channel.
    StartHost {
        /// Target channel slug.
        target_channel: String,
        /// Target stream URL.
        target_url: String,
    },
}
