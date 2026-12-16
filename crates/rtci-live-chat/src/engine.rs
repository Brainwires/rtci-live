//! Pure sans-I/O authoritative chat, moderation, and Twitch-inspired interactive state machine.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::protocol::{ActionOutcome, ClientMsg, RoomSnapshotData, ServerEvent};
use crate::types::{
    ChatMessage, ClipMarker, HostEvent, ModAction, Poll, PollOption, PollStatus, Prediction,
    PredictionOutcome, PredictionStatus, RaidEvent, RedemptionReward, RejectCode, Role, RoomModes,
    StreamMetadata, UserProfile,
};

/// Maximum length of a single chat message in UTF-8 characters.
pub const MAX_CHAT_MESSAGE_CHARS: usize = 500;

/// Maximum number of recent chat messages kept in scrollback history.
pub const MAX_RECENT_MESSAGES: usize = 200;

/// Maximum timeout duration (14 days in seconds).
pub const MAX_TIMEOUT_SECS: u64 = 1_209_600;

/// Authoritative per-channel chat, moderation, and interactive feature engine.
///
/// Zero ambient clocks or I/O: every state transition takes an explicit `now_ms: u64` timestamp,
/// making the entire engine 100% deterministic and unit-testable.
#[derive(Debug)]
pub struct ChatEngine {
    metadata: StreamMetadata,
    modes: RoomModes,
    users: BTreeMap<String, UserProfile>,
    banned_users: BTreeSet<String>,
    timeouts_until_ms: BTreeMap<String, u64>,
    last_chat_ms: BTreeMap<String, u64>,
    automod_words: BTreeSet<String>,
    messages: VecDeque<ChatMessage>,
    pinned_message_id: Option<u64>,
    next_message_id: u64,
    next_poll_id: u64,
    polls: BTreeMap<u64, Poll>,
    active_poll_id: Option<u64>,
    next_prediction_id: u64,
    predictions: BTreeMap<u64, Prediction>,
    active_prediction_id: Option<u64>,
    next_clip_id: u64,
    clips: Vec<ClipMarker>,
    next_redemption_id: u64,
    rewards: BTreeMap<String, RedemptionReward>,
    pending_reactions: BTreeMap<String, u64>,
}

impl ChatEngine {
    /// Creates a new channel chat engine owned by `owner_user_id`.
    pub fn new(
        channel: impl Into<String>,
        title: impl Into<String>,
        category: impl Into<String>,
        owner_user_id: impl Into<String>,
        owner_display_name: impl Into<String>,
    ) -> Self {
        let owner_id = owner_user_id.into();
        let mut users = BTreeMap::new();
        let mut owner = UserProfile::new(owner_id.clone(), owner_display_name, Role::Owner);
        owner.badges.push("OWNER".to_owned());
        users.insert(owner_id, owner);

        let mut rewards = BTreeMap::new();
        for reward in default_rewards() {
            rewards.insert(reward.id.clone(), reward);
        }

        Self {
            metadata: StreamMetadata {
                channel: channel.into(),
                title: title.into(),
                category: category.into(),
                is_live: false,
                viewer_count: 0,
            },
            modes: RoomModes::default(),
            users,
            banned_users: BTreeSet::new(),
            timeouts_until_ms: BTreeMap::new(),
            last_chat_ms: BTreeMap::new(),
            automod_words: BTreeSet::new(),
            messages: VecDeque::with_capacity(MAX_RECENT_MESSAGES),
            pinned_message_id: None,
            next_message_id: 1,
            next_poll_id: 1,
            polls: BTreeMap::new(),
            active_poll_id: None,
            next_prediction_id: 1,
            predictions: BTreeMap::new(),
            active_prediction_id: None,
            next_clip_id: 1,
            clips: Vec::new(),
            next_redemption_id: 1,
            rewards,
            pending_reactions: BTreeMap::new(),
        }
    }

    /// Registers or updates a user profile directly (used by server auth/session wiring).
    pub fn upsert_user(&mut self, profile: UserProfile) {
        self.users.insert(profile.user_id.clone(), profile);
    }

    /// Ensures a user exists with at least the specified default role if not already present.
    pub fn ensure_user(&mut self, user_id: &str, display_name: &str, default_role: Role) {
        self.users
            .entry(user_id.to_owned())
            .and_modify(|u| {
                if !display_name.trim().is_empty() {
                    u.display_name = display_name.trim().to_owned();
                }
            })
            .or_insert_with(|| UserProfile::new(user_id, display_name, default_role));
    }

    /// Looks up a user profile.
    pub fn user(&self, user_id: &str) -> Option<&UserProfile> {
        self.users.get(user_id)
    }

    /// Marks a user as following the channel since `since_ms`.
    pub fn set_follower(&mut self, user_id: &str, following: bool, since_ms: Option<u64>) {
        if let Some(u) = self.users.get_mut(user_id) {
            u.is_follower = following;
            u.followed_since_ms = if following { since_ms } else { None };
        }
    }

    /// Returns current stream metadata.
    pub fn metadata(&self) -> &StreamMetadata {
        &self.metadata
    }

    /// Returns current chat room modes.
    pub fn modes(&self) -> &RoomModes {
        &self.modes
    }

    /// Returns current AutoMod blocked words.
    pub fn automod_words(&self) -> Vec<String> {
        self.automod_words.iter().cloned().collect()
    }

    /// Returns recent messages in chronological order.
    pub fn recent_messages(&self) -> Vec<ChatMessage> {
        self.messages.iter().cloned().collect()
    }

    /// Returns all created clip markers.
    pub fn clips(&self) -> &[ClipMarker] {
        &self.clips
    }

    /// Returns whether `user_id` is permanently banned.
    pub fn is_banned(&self, user_id: &str) -> bool {
        self.banned_users.contains(user_id)
    }

    /// Returns the active pinned message, if any.
    pub fn pinned_message(&self) -> Option<ChatMessage> {
        let id = self.pinned_message_id?;
        self.messages
            .iter()
            .find(|m| m.id == id && !m.deleted)
            .cloned()
    }

    /// Builds a [`ServerEvent::RoomSnapshot`] for `user_id`.
    pub fn snapshot_for(&self, user_id: &str) -> ServerEvent {
        let (role, points) = self
            .users
            .get(user_id)
            .map_or((Role::Guest, 0), |u| (u.role, u.channel_points));
        ServerEvent::RoomSnapshot(Box::new(RoomSnapshotData {
            metadata: self.metadata.clone(),
            modes: self.modes.clone(),
            pinned_message: self.pinned_message(),
            active_poll: self
                .active_poll_id
                .and_then(|id| self.polls.get(&id).cloned()),
            active_prediction: self
                .active_prediction_id
                .and_then(|id| self.predictions.get(&id).cloned()),
            recent_messages: self.recent_messages(),
            rewards: self.rewards.values().cloned().collect(),
            your_role: role,
            your_points: points,
        }))
    }

    /// Updates live status and viewer count, returning a broadcast event if changed.
    pub fn set_stream_status(&mut self, is_live: bool, viewer_count: u64) -> Option<ServerEvent> {
        if self.metadata.is_live == is_live && self.metadata.viewer_count == viewer_count {
            return None;
        }
        self.metadata.is_live = is_live;
        self.metadata.viewer_count = viewer_count;
        Some(ServerEvent::StreamMetadataUpdated(self.metadata.clone()))
    }

    /// Accrues passive watch-time channel points plus optional P2P upload bonus points.
    pub fn accrue_channel_points(
        &mut self,
        user_id: &str,
        base_points: u64,
        p2p_upload_bonus: u64,
    ) -> Option<ServerEvent> {
        let total = base_points.saturating_add(p2p_upload_bonus);
        if total == 0 {
            return None;
        }
        let user = self.users.get_mut(user_id)?;
        user.channel_points = user.channel_points.saturating_add(total);
        let reason = if p2p_upload_bonus > 0 {
            format!("Watch time (+{base_points}) & P2P seed bonus (+{p2p_upload_bonus})")
        } else {
            format!("Watch time (+{base_points})")
        };
        Some(ServerEvent::PointsUpdated {
            user_id: user_id.to_owned(),
            balance: user.channel_points,
            delta: total as i64,
            reason,
        })
    }

    /// Flushes accumulated hype/emote reactions into a single coalesced [`ServerEvent::ReactionBurst`].
    pub fn flush_reactions(&mut self, now_ms: u64) -> Option<ServerEvent> {
        if self.pending_reactions.is_empty() {
            return None;
        }
        let counts = std::mem::take(&mut self.pending_reactions);
        Some(ServerEvent::ReactionBurst {
            counts,
            ts_ms: now_ms,
        })
    }

    /// Processes a single [`ClientMsg`] from `sender_id` at deterministic timestamp `now_ms`.
    pub fn handle_client_msg(
        &mut self,
        sender_id: &str,
        msg: ClientMsg,
        now_ms: u64,
    ) -> ActionOutcome {
        match msg {
            ClientMsg::Join { display_name } => {
                let clean = sanitize_display_name(&display_name, sender_id);
                self.ensure_user(sender_id, &clean, Role::Viewer);
                ActionOutcome::direct(self.snapshot_for(sender_id))
            }
            ClientMsg::SendChat { text, reply_to } => {
                self.handle_send_chat(sender_id, &text, reply_to, false, now_ms)
            }
            ClientMsg::ModCommand { action } => self.handle_mod_action(sender_id, action, now_ms),
            ClientMsg::CreatePoll {
                question,
                options,
                duration_secs,
            } => self.handle_create_poll(sender_id, question, options, duration_secs, now_ms),
            ClientMsg::VotePoll {
                poll_id,
                option_index,
            } => self.handle_vote_poll(sender_id, poll_id, option_index, now_ms),
            ClientMsg::ClosePoll { poll_id } => self.handle_close_poll(sender_id, poll_id),
            ClientMsg::CreatePrediction { title, outcomes } => {
                self.handle_create_prediction(sender_id, title, outcomes, now_ms)
            }
            ClientMsg::StakePrediction {
                prediction_id,
                outcome_index,
                points,
            } => self.handle_stake_prediction(sender_id, prediction_id, outcome_index, points),
            ClientMsg::ResolvePrediction {
                prediction_id,
                winning_outcome,
            } => self.handle_resolve_prediction(sender_id, prediction_id, winning_outcome),
            ClientMsg::RefundPrediction { prediction_id } => {
                self.handle_refund_prediction(sender_id, prediction_id)
            }
            ClientMsg::React { emote } => self.handle_react(sender_id, &emote),
            ClientMsg::RedeemReward { reward_id, note } => {
                self.handle_redeem_reward(sender_id, &reward_id, note, now_ms)
            }
            ClientMsg::CreateClip {
                title,
                stream_pts_ms,
                duration_secs,
            } => self.handle_create_clip(sender_id, title, stream_pts_ms, duration_secs, now_ms),
        }
    }

    fn handle_send_chat(
        &mut self,
        sender_id: &str,
        raw_text: &str,
        reply_to: Option<u64>,
        highlighted: bool,
        now_ms: u64,
    ) -> ActionOutcome {
        let Some(user) = self.users.get(sender_id).cloned() else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user session", None);
        };

        // 1. Permanent ban check
        if self.banned_users.contains(sender_id) && user.role != Role::Owner {
            return ActionOutcome::reject(
                RejectCode::Banned,
                "You are banned from chatting in this channel",
                None,
            );
        }

        // 2. Active timeout check
        if let Some(&until_ms) = self.timeouts_until_ms.get(sender_id) {
            if now_ms < until_ms && user.role != Role::Owner {
                return ActionOutcome::reject(
                    RejectCode::TimedOut,
                    "You are currently timed out",
                    Some(until_ms - now_ms),
                );
            }
            if now_ms >= until_ms {
                self.timeouts_until_ms.remove(sender_id);
            }
        }

        // 3. Room talk permission checks (Owner & Moderator bypass room restrictions)
        if !user.role.is_staff() {
            if self.modes.allowlist_only && !user.can_speak_allowlist {
                return ActionOutcome::reject(
                    RejectCode::NotOnAllowlist,
                    "Chat is in allowlist-only mode; ask the streamer for speaking permission",
                    None,
                );
            }
            if user.role == Role::Guest && (!self.modes.guests_can_chat || self.modes.shield_mode) {
                return ActionOutcome::reject(
                    RejectCode::GuestsDisabled,
                    "Guest chat is currently disabled",
                    None,
                );
            }
            if (self.modes.subscribers_only || self.modes.shield_mode)
                && user.role.level() < Role::Subscriber.level()
            {
                return ActionOutcome::reject(
                    RejectCode::SubscribersOnly,
                    "Chat is in subscribers-only mode",
                    None,
                );
            }
            if let Some(min_follow_secs) = self.modes.followers_only_min_secs
                && user.role.level() < Role::Subscriber.level()
            {
                if !user.is_follower {
                    return ActionOutcome::reject(
                        RejectCode::FollowersOnly,
                        "Chat is in followers-only mode",
                        None,
                    );
                }
                if min_follow_secs > 0 {
                    let followed_ms = user
                        .followed_since_ms
                        .map_or(0, |since| now_ms.saturating_sub(since));
                    let required_ms = min_follow_secs.saturating_mul(1_000);
                    if followed_ms < required_ms {
                        return ActionOutcome::reject(
                            RejectCode::FollowersOnly,
                            format!("Must follow for at least {min_follow_secs}s to chat"),
                            Some(required_ms - followed_ms),
                        );
                    }
                }
            }
        }

        // 4. Slow mode check (Owner, Moderator, VIP bypass)
        if self.modes.slow_mode_secs > 0
            && user.role.level() < Role::Vip.level()
            && let Some(&prev_ms) = self.last_chat_ms.get(sender_id)
        {
            let cooldown_ms = u64::from(self.modes.slow_mode_secs) * 1_000;
            let elapsed = now_ms.saturating_sub(prev_ms);
            if elapsed < cooldown_ms {
                return ActionOutcome::reject(
                    RejectCode::SlowMode,
                    format!("Slow mode active ({}s interval)", self.modes.slow_mode_secs),
                    Some(cooldown_ms - elapsed),
                );
            }
        }

        // 5. Message text validation
        let text = raw_text.trim();
        if text.is_empty() {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Message cannot be empty",
                None,
            );
        }
        if text.chars().count() > MAX_CHAT_MESSAGE_CHARS {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                format!("Message exceeds {MAX_CHAT_MESSAGE_CHARS} characters"),
                None,
            );
        }

        // 6. Emote-only mode check
        if self.modes.emote_only && !user.role.is_staff() && !is_emote_only_message(text) {
            return ActionOutcome::reject(
                RejectCode::EmoteOnly,
                "Chat is in emote-only mode (use :emote: codes or emoji)",
                None,
            );
        }

        // 7. AutoMod word filter check (Owner/Moderator bypass)
        if !user.role.is_staff() && self.matches_automod(text) {
            return ActionOutcome::reject(
                RejectCode::AutomodBlocked,
                "Message blocked by channel AutoMod word filter",
                None,
            );
        }

        // 8. Accept, sequence monotonically, store, and broadcast
        let id = self.next_message_id;
        self.next_message_id += 1;
        self.last_chat_ms.insert(sender_id.to_owned(), now_ms);

        let message = ChatMessage {
            id,
            user_id: user.user_id,
            display_name: user.display_name,
            role: user.role,
            badges: user.badges,
            text: text.to_owned(),
            reply_to,
            ts_ms: now_ms,
            highlighted,
            deleted: false,
        };
        if self.messages.len() >= MAX_RECENT_MESSAGES {
            self.messages.pop_front();
        }
        self.messages.push_back(message.clone());

        ActionOutcome::broadcast(ServerEvent::ChatMessage(message))
    }

    /// Executes a privileged [`ModAction`] from `actor_id` with strict hierarchy enforcement.
    pub fn handle_mod_action(
        &mut self,
        actor_id: &str,
        action: ModAction,
        now_ms: u64,
    ) -> ActionOutcome {
        let Some(actor) = self.users.get(actor_id).cloned() else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown actor", None);
        };
        if !actor.role.is_staff() {
            return ActionOutcome::reject(
                RejectCode::Unauthorized,
                "Only channel Owner or Moderators may execute moderation actions",
                None,
            );
        }

        match action {
            ModAction::Ban { target, reason } => {
                if target == actor_id {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Cannot ban yourself",
                        None,
                    );
                }
                let target_role = self.users.get(&target).map_or(Role::Viewer, |u| u.role);
                if !actor.role.can_moderate(target_role) {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Insufficient privilege to ban this user",
                        None,
                    );
                }
                self.banned_users.insert(target.clone());
                self.timeouts_until_ms.remove(&target);
                ActionOutcome::broadcast(ServerEvent::UserBanned {
                    user_id: target,
                    reason,
                    by: actor.user_id,
                })
            }
            ModAction::Unban { target } => {
                self.banned_users.remove(&target);
                ActionOutcome::broadcast(ServerEvent::UserUnbanned {
                    user_id: target,
                    by: actor.user_id,
                })
            }
            ModAction::Timeout {
                target,
                duration_secs,
                reason,
            } => {
                if target == actor_id {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Cannot timeout yourself",
                        None,
                    );
                }
                if duration_secs == 0 || duration_secs > MAX_TIMEOUT_SECS {
                    return ActionOutcome::reject(
                        RejectCode::InvalidRequest,
                        format!("Timeout duration must be 1..={MAX_TIMEOUT_SECS} seconds"),
                        None,
                    );
                }
                let target_role = self.users.get(&target).map_or(Role::Viewer, |u| u.role);
                if !actor.role.can_moderate(target_role) {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Insufficient privilege to timeout this user",
                        None,
                    );
                }
                let until_ms = now_ms.saturating_add(duration_secs.saturating_mul(1_000));
                self.timeouts_until_ms.insert(target.clone(), until_ms);
                ActionOutcome::broadcast(ServerEvent::UserTimedOut {
                    user_id: target,
                    until_ms,
                    duration_secs,
                    reason,
                    by: actor.user_id,
                })
            }
            ModAction::DeleteMessage { message_id } => {
                let Some(msg) = self.messages.iter_mut().find(|m| m.id == message_id) else {
                    return ActionOutcome::reject(
                        RejectCode::InvalidRequest,
                        "Message not found",
                        None,
                    );
                };
                if msg.role == Role::Owner && actor.role != Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Moderators cannot delete the Owner's messages",
                        None,
                    );
                }
                msg.deleted = true;
                msg.text = "[deleted]".to_owned();
                if self.pinned_message_id == Some(message_id) {
                    self.pinned_message_id = None;
                }
                ActionOutcome::broadcast(ServerEvent::MessageDeleted {
                    message_id,
                    by: actor.user_id,
                })
            }
            ModAction::ClearChat => {
                self.messages.clear();
                self.pinned_message_id = None;
                ActionOutcome::broadcast(ServerEvent::ChatCleared { by: actor.user_id })
            }
            ModAction::SetSlowMode { interval_secs } => {
                self.modes.slow_mode_secs = interval_secs.min(3600);
                ActionOutcome::broadcast(ServerEvent::ModesUpdated {
                    modes: self.modes.clone(),
                    by: actor.user_id,
                })
            }
            ModAction::SetFollowersOnly {
                enabled,
                min_follow_secs,
            } => {
                self.modes.followers_only_min_secs = enabled.then_some(min_follow_secs);
                ActionOutcome::broadcast(ServerEvent::ModesUpdated {
                    modes: self.modes.clone(),
                    by: actor.user_id,
                })
            }
            ModAction::SetSubscribersOnly { enabled } => {
                self.modes.subscribers_only = enabled;
                ActionOutcome::broadcast(ServerEvent::ModesUpdated {
                    modes: self.modes.clone(),
                    by: actor.user_id,
                })
            }
            ModAction::SetEmoteOnly { enabled } => {
                self.modes.emote_only = enabled;
                ActionOutcome::broadcast(ServerEvent::ModesUpdated {
                    modes: self.modes.clone(),
                    by: actor.user_id,
                })
            }
            ModAction::SetAllowlistOnly { enabled } => {
                self.modes.allowlist_only = enabled;
                ActionOutcome::broadcast(ServerEvent::ModesUpdated {
                    modes: self.modes.clone(),
                    by: actor.user_id,
                })
            }
            ModAction::GrantSpeak { target } => {
                self.ensure_user(&target, &target, Role::Viewer);
                if let Some(u) = self.users.get_mut(&target) {
                    u.can_speak_allowlist = true;
                }
                ActionOutcome::broadcast(ServerEvent::SpeakPermissionUpdated {
                    user_id: target,
                    allowed: true,
                    by: actor.user_id,
                })
            }
            ModAction::RevokeSpeak { target } => {
                let target_role = self.users.get(&target).map_or(Role::Viewer, |u| u.role);
                if !actor.role.can_moderate(target_role) {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Insufficient privilege to revoke speak permission from this user",
                        None,
                    );
                }
                if let Some(u) = self.users.get_mut(&target) {
                    u.can_speak_allowlist = false;
                }
                ActionOutcome::broadcast(ServerEvent::SpeakPermissionUpdated {
                    user_id: target,
                    allowed: false,
                    by: actor.user_id,
                })
            }
            ModAction::GrantRole { target, role } => {
                if role == Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Owner role cannot be granted dynamically",
                        None,
                    );
                }
                if role == Role::Moderator && actor.role != Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Only the channel Owner may appoint Moderators",
                        None,
                    );
                }
                let current_role = self.users.get(&target).map_or(Role::Viewer, |u| u.role);
                if !actor.role.can_moderate(current_role) {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Insufficient privilege to change this user's role",
                        None,
                    );
                }
                self.ensure_user(&target, &target, role);
                if let Some(u) = self.users.get_mut(&target) {
                    u.role = role;
                    if role.is_staff() {
                        u.can_speak_allowlist = true;
                    }
                }
                ActionOutcome::broadcast(ServerEvent::RoleUpdated {
                    user_id: target,
                    role,
                    by: actor.user_id,
                })
            }
            ModAction::RevokeRole { target } => {
                let current_role = self.users.get(&target).map_or(Role::Viewer, |u| u.role);
                if current_role == Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Cannot revoke Owner role",
                        None,
                    );
                }
                if current_role == Role::Moderator && actor.role != Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Only the channel Owner may revoke Moderators",
                        None,
                    );
                }
                if !actor.role.can_moderate(current_role) {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Insufficient privilege to revoke this user's role",
                        None,
                    );
                }
                if let Some(u) = self.users.get_mut(&target) {
                    u.role = Role::Viewer;
                }
                ActionOutcome::broadcast(ServerEvent::RoleUpdated {
                    user_id: target,
                    role: Role::Viewer,
                    by: actor.user_id,
                })
            }
            ModAction::AddAutomodWord { word } => {
                let normalized = word.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    return ActionOutcome::reject(
                        RejectCode::InvalidRequest,
                        "Automod word cannot be empty",
                        None,
                    );
                }
                self.automod_words.insert(normalized);
                ActionOutcome::broadcast(ServerEvent::AutomodUpdated {
                    words: self.automod_words(),
                    by: actor.user_id,
                })
            }
            ModAction::RemoveAutomodWord { word } => {
                let normalized = word.trim().to_ascii_lowercase();
                self.automod_words.remove(&normalized);
                ActionOutcome::broadcast(ServerEvent::AutomodUpdated {
                    words: self.automod_words(),
                    by: actor.user_id,
                })
            }
            ModAction::PinMessage { message_id } => {
                let Some(msg) = self
                    .messages
                    .iter()
                    .find(|m| m.id == message_id && !m.deleted)
                    .cloned()
                else {
                    return ActionOutcome::reject(
                        RejectCode::InvalidRequest,
                        "Message not found or deleted",
                        None,
                    );
                };
                self.pinned_message_id = Some(message_id);
                ActionOutcome::broadcast(ServerEvent::MessagePinned {
                    message: Some(msg),
                    by: actor.user_id,
                })
            }
            ModAction::UnpinMessage => {
                self.pinned_message_id = None;
                ActionOutcome::broadcast(ServerEvent::MessagePinned {
                    message: None,
                    by: actor.user_id,
                })
            }
            ModAction::SetShieldMode { enabled } => {
                self.modes.shield_mode = enabled;
                ActionOutcome::broadcast(ServerEvent::ModesUpdated {
                    modes: self.modes.clone(),
                    by: actor.user_id,
                })
            }
            ModAction::Announcement { text, color } => {
                let clean = text.trim();
                if clean.is_empty() {
                    return ActionOutcome::reject(
                        RejectCode::InvalidRequest,
                        "Announcement text cannot be empty",
                        None,
                    );
                }
                ActionOutcome::broadcast(ServerEvent::Announcement {
                    text: clean.to_owned(),
                    color,
                    by: actor.user_id,
                    ts_ms: now_ms,
                })
            }
            ModAction::UpdateStreamInfo { title, category } => {
                if let Some(t) = title
                    && !t.trim().is_empty()
                {
                    self.metadata.title = t.trim().to_owned();
                }
                if let Some(c) = category
                    && !c.trim().is_empty()
                {
                    self.metadata.category = c.trim().to_owned();
                }
                ActionOutcome::broadcast(ServerEvent::StreamMetadataUpdated(self.metadata.clone()))
            }
            ModAction::StartRaid {
                target_channel,
                target_url,
                countdown_secs,
            } => {
                if actor.role != Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Only the channel Owner may start a raid",
                        None,
                    );
                }
                ActionOutcome::broadcast(ServerEvent::RaidStarted(RaidEvent {
                    target_channel,
                    target_url,
                    initiated_by: actor.user_id,
                    viewer_count: self.metadata.viewer_count,
                    countdown_secs: countdown_secs.clamp(5, 120),
                    ts_ms: now_ms,
                }))
            }
            ModAction::StartHost {
                target_channel,
                target_url,
            } => {
                if actor.role != Role::Owner {
                    return ActionOutcome::reject(
                        RejectCode::Unauthorized,
                        "Only the channel Owner may host another channel",
                        None,
                    );
                }
                ActionOutcome::broadcast(ServerEvent::HostStarted(HostEvent {
                    target_channel,
                    target_url,
                    initiated_by: actor.user_id,
                    ts_ms: now_ms,
                }))
            }
        }
    }

    fn handle_create_poll(
        &mut self,
        actor_id: &str,
        question: String,
        options: Vec<String>,
        duration_secs: u64,
        now_ms: u64,
    ) -> ActionOutcome {
        let Some(actor) = self.users.get(actor_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if !actor.role.is_staff() {
            return ActionOutcome::reject(
                RejectCode::Unauthorized,
                "Only Owner/Moderators may create polls",
                None,
            );
        }
        let clean_q = question.trim().to_owned();
        let clean_opts: Vec<PollOption> = options
            .into_iter()
            .map(|o| o.trim().to_owned())
            .filter(|o| !o.is_empty())
            .map(|label| PollOption { label, votes: 0 })
            .collect();
        if clean_q.is_empty() || !(2..=6).contains(&clean_opts.len()) {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Poll requires a non-empty question and 2..=6 options",
                None,
            );
        }
        let id = self.next_poll_id;
        self.next_poll_id += 1;
        let poll = Poll {
            id,
            question: clean_q,
            options: clean_opts,
            status: PollStatus::Open,
            created_at_ms: now_ms,
            ends_at_ms: now_ms.saturating_add(duration_secs.clamp(10, 3600) * 1_000),
            created_by: actor_id.to_owned(),
            voters: BTreeSet::new(),
        };
        self.polls.insert(id, poll.clone());
        self.active_poll_id = Some(id);
        ActionOutcome::broadcast(ServerEvent::PollUpdated(poll))
    }

    fn handle_vote_poll(
        &mut self,
        voter_id: &str,
        poll_id: u64,
        option_index: usize,
        now_ms: u64,
    ) -> ActionOutcome {
        if self.banned_users.contains(voter_id) {
            return ActionOutcome::reject(RejectCode::Banned, "Banned users cannot vote", None);
        }
        let Some(poll) = self.polls.get_mut(&poll_id) else {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Poll not found", None);
        };
        if poll.status != PollStatus::Open || now_ms >= poll.ends_at_ms {
            poll.status = PollStatus::Closed;
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Poll is closed", None);
        }
        if option_index >= poll.options.len() {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Invalid poll option index",
                None,
            );
        }
        if !poll.voters.insert(voter_id.to_owned()) {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "You have already voted in this poll",
                None,
            );
        }
        poll.options[option_index].votes += 1;
        ActionOutcome::broadcast(ServerEvent::PollUpdated(poll.clone()))
    }

    fn handle_close_poll(&mut self, actor_id: &str, poll_id: u64) -> ActionOutcome {
        let Some(actor) = self.users.get(actor_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if !actor.role.is_staff() {
            return ActionOutcome::reject(
                RejectCode::Unauthorized,
                "Only Owner/Moderators may close polls",
                None,
            );
        }
        let Some(poll) = self.polls.get_mut(&poll_id) else {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Poll not found", None);
        };
        poll.status = PollStatus::Closed;
        ActionOutcome::broadcast(ServerEvent::PollUpdated(poll.clone()))
    }

    fn handle_create_prediction(
        &mut self,
        actor_id: &str,
        title: String,
        outcomes: Vec<String>,
        now_ms: u64,
    ) -> ActionOutcome {
        let Some(actor) = self.users.get(actor_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if !actor.role.is_staff() {
            return ActionOutcome::reject(
                RejectCode::Unauthorized,
                "Only Owner/Moderators may create predictions",
                None,
            );
        }
        let clean_title = title.trim().to_owned();
        let clean_outcomes: Vec<PredictionOutcome> = outcomes
            .into_iter()
            .map(|o| o.trim().to_owned())
            .filter(|o| !o.is_empty())
            .map(|label| PredictionOutcome {
                label,
                total_points: 0,
                participants: 0,
            })
            .collect();
        if clean_title.is_empty() || !(2..=4).contains(&clean_outcomes.len()) {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Prediction requires a non-empty title and 2..=4 outcomes",
                None,
            );
        }
        let id = self.next_prediction_id;
        self.next_prediction_id += 1;
        let pred = Prediction {
            id,
            title: clean_title,
            outcomes: clean_outcomes,
            status: PredictionStatus::Open,
            created_by: actor_id.to_owned(),
            created_at_ms: now_ms,
            stakes: BTreeMap::new(),
        };
        self.predictions.insert(id, pred.clone());
        self.active_prediction_id = Some(id);
        ActionOutcome::broadcast(ServerEvent::PredictionUpdated(pred))
    }

    fn handle_stake_prediction(
        &mut self,
        user_id: &str,
        prediction_id: u64,
        outcome_index: usize,
        points: u64,
    ) -> ActionOutcome {
        if points == 0 {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Stake must be greater than zero",
                None,
            );
        }
        if self.banned_users.contains(user_id) {
            return ActionOutcome::reject(RejectCode::Banned, "Banned users cannot stake", None);
        }
        let Some(pred) = self.predictions.get(&prediction_id) else {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Prediction not found", None);
        };
        if pred.status != PredictionStatus::Open {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Prediction is no longer open for stakes",
                None,
            );
        }
        if outcome_index >= pred.outcomes.len() {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Invalid prediction outcome index",
                None,
            );
        }
        if let Some(&(existing_idx, _)) = pred.stakes.get(user_id)
            && existing_idx != outcome_index
        {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Cannot stake on multiple outcomes in the same prediction",
                None,
            );
        }

        let Some(user) = self.users.get_mut(user_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if user.channel_points < points {
            return ActionOutcome::reject(
                RejectCode::InsufficientPoints,
                format!("Need {points} points, have {}", user.channel_points),
                None,
            );
        }
        user.channel_points -= points;
        let new_balance = user.channel_points;

        let pred = self.predictions.get_mut(&prediction_id).unwrap();
        let is_new_participant = !pred.stakes.contains_key(user_id);
        let entry = pred
            .stakes
            .entry(user_id.to_owned())
            .or_insert((outcome_index, 0));
        entry.1 = entry.1.saturating_add(points);
        pred.outcomes[outcome_index].total_points = pred.outcomes[outcome_index]
            .total_points
            .saturating_add(points);
        if is_new_participant {
            pred.outcomes[outcome_index].participants += 1;
        }

        ActionOutcome {
            broadcast: vec![ServerEvent::PredictionUpdated(pred.clone())],
            direct: vec![ServerEvent::PointsUpdated {
                user_id: user_id.to_owned(),
                balance: new_balance,
                delta: -(points as i64),
                reason: format!("Staked on prediction #{prediction_id}"),
            }],
        }
    }

    fn handle_resolve_prediction(
        &mut self,
        actor_id: &str,
        prediction_id: u64,
        winning_outcome: usize,
    ) -> ActionOutcome {
        let Some(actor) = self.users.get(actor_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if !actor.role.is_staff() {
            return ActionOutcome::reject(
                RejectCode::Unauthorized,
                "Only Owner/Moderators may resolve predictions",
                None,
            );
        }
        let Some(pred) = self.predictions.get_mut(&prediction_id) else {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Prediction not found", None);
        };
        if !matches!(
            pred.status,
            PredictionStatus::Open | PredictionStatus::Locked
        ) {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Prediction is already finalized",
                None,
            );
        }
        if winning_outcome >= pred.outcomes.len() {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Invalid winning outcome index",
                None,
            );
        }

        let total_pool: u64 = pred.outcomes.iter().map(|o| o.total_points).sum();
        let winning_pool = pred.outcomes[winning_outcome].total_points;
        let stakes: Vec<(String, usize, u64)> = pred
            .stakes
            .iter()
            .map(|(uid, &(idx, pts))| (uid.clone(), idx, pts))
            .collect();
        pred.status = PredictionStatus::Resolved { winning_outcome };
        let updated_pred = pred.clone();

        let mut broadcast = vec![ServerEvent::PredictionUpdated(updated_pred)];
        if winning_pool > 0 {
            for (uid, idx, pts) in stakes {
                if idx == winning_outcome
                    && let Some(user) = self.users.get_mut(&uid)
                {
                    let payout = ((u128::from(pts) * u128::from(total_pool))
                        / u128::from(winning_pool)) as u64;
                    user.channel_points = user.channel_points.saturating_add(payout);
                    broadcast.push(ServerEvent::PointsUpdated {
                        user_id: uid,
                        balance: user.channel_points,
                        delta: payout as i64,
                        reason: format!("Won prediction #{prediction_id}"),
                    });
                }
            }
        }

        ActionOutcome {
            broadcast,
            direct: Vec::new(),
        }
    }

    fn handle_refund_prediction(&mut self, actor_id: &str, prediction_id: u64) -> ActionOutcome {
        let Some(actor) = self.users.get(actor_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if !actor.role.is_staff() {
            return ActionOutcome::reject(
                RejectCode::Unauthorized,
                "Only Owner/Moderators may refund predictions",
                None,
            );
        }
        let Some(pred) = self.predictions.get_mut(&prediction_id) else {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Prediction not found", None);
        };
        if !matches!(
            pred.status,
            PredictionStatus::Open | PredictionStatus::Locked
        ) {
            return ActionOutcome::reject(
                RejectCode::InvalidRequest,
                "Prediction is already finalized",
                None,
            );
        }
        let stakes: Vec<(String, u64)> = pred
            .stakes
            .iter()
            .map(|(uid, &(_, pts))| (uid.clone(), pts))
            .collect();
        pred.status = PredictionStatus::Refunded;
        let updated_pred = pred.clone();

        let mut broadcast = vec![ServerEvent::PredictionUpdated(updated_pred)];
        for (uid, pts) in stakes {
            if let Some(user) = self.users.get_mut(&uid) {
                user.channel_points = user.channel_points.saturating_add(pts);
                broadcast.push(ServerEvent::PointsUpdated {
                    user_id: uid,
                    balance: user.channel_points,
                    delta: pts as i64,
                    reason: format!("Refunded prediction #{prediction_id}"),
                });
            }
        }
        ActionOutcome {
            broadcast,
            direct: Vec::new(),
        }
    }

    fn handle_react(&mut self, user_id: &str, emote: &str) -> ActionOutcome {
        if self.banned_users.contains(user_id) {
            return ActionOutcome::reject(RejectCode::Banned, "Banned users cannot react", None);
        }
        let clean = emote.trim();
        if clean.is_empty() || clean.chars().count() > 24 {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Invalid emote", None);
        }
        *self.pending_reactions.entry(clean.to_owned()).or_insert(0) += 1;
        ActionOutcome::default()
    }

    fn handle_redeem_reward(
        &mut self,
        user_id: &str,
        reward_id: &str,
        note: Option<String>,
        now_ms: u64,
    ) -> ActionOutcome {
        if self.banned_users.contains(user_id) {
            return ActionOutcome::reject(RejectCode::Banned, "Banned users cannot redeem", None);
        }
        let Some(reward) = self.rewards.get(reward_id).cloned() else {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Unknown reward", None);
        };
        if !reward.enabled {
            return ActionOutcome::reject(RejectCode::InvalidRequest, "Reward is disabled", None);
        }
        let Some(user) = self.users.get_mut(user_id) else {
            return ActionOutcome::reject(RejectCode::Unauthorized, "Unknown user", None);
        };
        if user.channel_points < reward.cost {
            return ActionOutcome::reject(
                RejectCode::InsufficientPoints,
                format!("Need {} points, have {}", reward.cost, user.channel_points),
                None,
            );
        }
        user.channel_points -= reward.cost;
        let balance = user.channel_points;
        let display_name = user.display_name.clone();

        let redemption_id = self.next_redemption_id;
        self.next_redemption_id += 1;

        let mut outcome = ActionOutcome {
            broadcast: vec![ServerEvent::RewardRedeemed {
                redemption_id,
                user_id: user_id.to_owned(),
                display_name,
                reward_title: reward.title,
                cost: reward.cost,
                note: note.clone(),
                ts_ms: now_ms,
            }],
            direct: vec![ServerEvent::PointsUpdated {
                user_id: user_id.to_owned(),
                balance,
                delta: -(reward.cost as i64),
                reason: format!("Redeemed reward {reward_id}"),
            }],
        };

        // Built-in "highlight" reward posts a highlighted chat message automatically when a note is given
        if reward_id == "highlight"
            && let Some(text) = note.filter(|t| !t.trim().is_empty())
        {
            let chat_out = self.handle_send_chat(user_id, &text, None, true, now_ms);
            outcome.broadcast.extend(chat_out.broadcast);
            outcome.direct.extend(chat_out.direct);
        }

        outcome
    }

    fn handle_create_clip(
        &mut self,
        user_id: &str,
        title: String,
        stream_pts_ms: u64,
        duration_secs: u16,
        now_ms: u64,
    ) -> ActionOutcome {
        if self.banned_users.contains(user_id) {
            return ActionOutcome::reject(
                RejectCode::Banned,
                "Banned users cannot create clips",
                None,
            );
        }
        let clean = title.trim();
        let title = if clean.is_empty() {
            format!("Clip #{}", self.next_clip_id)
        } else {
            clean.chars().take(120).collect()
        };
        let id = self.next_clip_id;
        self.next_clip_id += 1;
        let clip = ClipMarker {
            id,
            title,
            created_by: user_id.to_owned(),
            stream_pts_ms,
            created_at_ms: now_ms,
            duration_secs: duration_secs.clamp(5, 60),
        };
        self.clips.push(clip.clone());
        ActionOutcome::broadcast(ServerEvent::ClipCreated(clip))
    }

    fn matches_automod(&self, text: &str) -> bool {
        if self.automod_words.is_empty() {
            return false;
        }
        let lower = text.to_ascii_lowercase();
        self.automod_words.iter().any(|w| lower.contains(w))
    }
}

fn default_rewards() -> Vec<RedemptionReward> {
    vec![
        RedemptionReward {
            id: "highlight".to_owned(),
            title: "Highlight My Message".to_owned(),
            cost: 250,
            enabled: true,
        },
        RedemptionReward {
            id: "hydrate".to_owned(),
            title: "Hydration Check".to_owned(),
            cost: 500,
            enabled: true,
        },
        RedemptionReward {
            id: "qa-request".to_owned(),
            title: "Ask a Q&A Question".to_owned(),
            cost: 1_000,
            enabled: true,
        },
    ]
}

fn sanitize_display_name(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.chars().take(32).collect()
    }
}

/// Checks whether every whitespace-separated token in `text` is either a `:shortcode:` emote or
/// composed entirely of non-ASCII symbol/emoji characters.
fn is_emote_only_message(text: &str) -> bool {
    let mut saw_token = false;
    for token in text.split_whitespace() {
        saw_token = true;
        let is_shortcode = token.len() >= 3
            && token.starts_with(':')
            && token.ends_with(':')
            && token[1..token.len() - 1]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let is_unicode_emoji = !token.is_ascii()
            && token
                .chars()
                .all(|c| !c.is_ascii_alphanumeric() && !c.is_ascii_punctuation());
        if !is_shortcode && !is_unicode_emoji {
            return false;
        }
    }
    saw_token
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_engine() -> ChatEngine {
        let mut engine = ChatEngine::new("live", "Rust Streaming", "Coding", "owner", "Streamer");
        engine.upsert_user(UserProfile::new("mod1", "ModOne", Role::Moderator));
        engine.upsert_user(UserProfile::new("mod2", "ModTwo", Role::Moderator));
        engine.upsert_user(UserProfile::new("vip1", "VipUser", Role::Vip));
        engine.upsert_user(UserProfile::new("sub1", "SubUser", Role::Subscriber));
        engine.upsert_user(UserProfile::new("viewer1", "ViewerOne", Role::Viewer));
        engine.upsert_user(UserProfile::new("guest1", "GuestOne", Role::Guest));
        engine
    }

    #[test]
    fn privilege_hierarchy_blocks_mod_escalation() {
        let mut engine = setup_engine();

        // Mod cannot ban Owner
        let out = engine.handle_mod_action(
            "mod1",
            ModAction::Ban {
                target: "owner".into(),
                reason: None,
            },
            1_000,
        );
        assert!(matches!(
            out.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::Unauthorized,
                ..
            })
        ));
        assert!(!engine.is_banned("owner"));

        // Mod cannot timeout peer Mod
        let out = engine.handle_mod_action(
            "mod1",
            ModAction::Timeout {
                target: "mod2".into(),
                duration_secs: 60,
                reason: None,
            },
            1_000,
        );
        assert!(matches!(
            out.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::Unauthorized,
                ..
            })
        ));

        // Mod cannot grant Moderator role or Owner role
        let out = engine.handle_mod_action(
            "mod1",
            ModAction::GrantRole {
                target: "viewer1".into(),
                role: Role::Moderator,
            },
            1_000,
        );
        assert!(matches!(
            out.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::Unauthorized,
                ..
            })
        ));

        // Viewer cannot execute any mod command
        let out = engine.handle_mod_action(
            "viewer1",
            ModAction::Timeout {
                target: "guest1".into(),
                duration_secs: 30,
                reason: None,
            },
            1_000,
        );
        assert!(matches!(
            out.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::Unauthorized,
                ..
            })
        ));

        // Owner CAN appoint and revoke a Moderator
        let out = engine.handle_mod_action(
            "owner",
            ModAction::GrantRole {
                target: "viewer1".into(),
                role: Role::Moderator,
            },
            1_000,
        );
        assert!(matches!(
            out.broadcast.first(),
            Some(ServerEvent::RoleUpdated {
                role: Role::Moderator,
                ..
            })
        ));
        assert_eq!(engine.user("viewer1").unwrap().role, Role::Moderator);

        // Mod CAN timeout Viewer/Guest
        let out = engine.handle_mod_action(
            "mod1",
            ModAction::Timeout {
                target: "guest1".into(),
                duration_secs: 60,
                reason: Some("spam".into()),
            },
            2_000,
        );
        assert!(matches!(
            out.broadcast.first(),
            Some(ServerEvent::UserTimedOut {
                until_ms: 62_000,
                ..
            })
        ));

        // Timed-out user is blocked until expiry, then allowed after
        let blocked = engine.handle_client_msg(
            "guest1",
            ClientMsg::SendChat {
                text: "hi".into(),
                reply_to: None,
            },
            30_000,
        );
        assert!(matches!(
            blocked.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::TimedOut,
                retry_after_ms: Some(32_000),
                ..
            })
        ));

        let ok = engine.handle_client_msg(
            "guest1",
            ClientMsg::SendChat {
                text: "back!".into(),
                reply_to: None,
            },
            62_000,
        );
        assert!(matches!(
            ok.broadcast.first(),
            Some(ServerEvent::ChatMessage(_))
        ));
    }

    #[test]
    fn allowlist_only_explicit_speaker_control() {
        let mut engine = setup_engine();

        // Owner enables AllowlistOnly mode
        let out = engine.handle_mod_action(
            "owner",
            ModAction::SetAllowlistOnly { enabled: true },
            1_000,
        );
        assert!(matches!(
            out.broadcast.first(),
            Some(ServerEvent::ModesUpdated { .. })
        ));

        // Regular viewer is blocked
        let denied = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "can I talk?".into(),
                reply_to: None,
            },
            1_100,
        );
        assert!(matches!(
            denied.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::NotOnAllowlist,
                ..
            })
        ));

        // Owner explicitly grants speak permission to viewer1
        engine.handle_mod_action(
            "owner",
            ModAction::GrantSpeak {
                target: "viewer1".into(),
            },
            1_200,
        );
        let allowed = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "thanks for the mic!".into(),
                reply_to: None,
            },
            1_300,
        );
        assert!(matches!(
            allowed.broadcast.first(),
            Some(ServerEvent::ChatMessage(_))
        ));

        // Owner revokes speak permission -> viewer1 blocked again immediately
        engine.handle_mod_action(
            "owner",
            ModAction::RevokeSpeak {
                target: "viewer1".into(),
            },
            1_400,
        );
        let denied_again = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "one more thing".into(),
                reply_to: None,
            },
            1_500,
        );
        assert!(matches!(
            denied_again.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::NotOnAllowlist,
                ..
            })
        ));
    }

    #[test]
    fn slow_mode_automod_emote_only_and_message_deletion() {
        let mut engine = setup_engine();

        // Slow mode 10s
        engine.handle_mod_action("mod1", ModAction::SetSlowMode { interval_secs: 10 }, 1_000);
        let m1 = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "first".into(),
                reply_to: None,
            },
            2_000,
        );
        assert!(matches!(
            m1.broadcast.first(),
            Some(ServerEvent::ChatMessage(_))
        ));

        // Second message 3s later rejected with 7000ms retry_after
        let m2 = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "too fast".into(),
                reply_to: None,
            },
            5_000,
        );
        assert!(matches!(
            m2.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::SlowMode,
                retry_after_ms: Some(7_000),
                ..
            })
        ));

        // VIP bypasses slow mode
        for ts in [5_000, 5_100] {
            let v = engine.handle_client_msg(
                "vip1",
                ClientMsg::SendChat {
                    text: "vip speed".into(),
                    reply_to: None,
                },
                ts,
            );
            assert!(matches!(
                v.broadcast.first(),
                Some(ServerEvent::ChatMessage(_))
            ));
        }

        // AutoMod word filter
        engine.handle_mod_action(
            "mod1",
            ModAction::AddAutomodWord {
                word: "scamlink".into(),
            },
            6_000,
        );
        let blocked = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "free coins at SCAMLINK dot io".into(),
                reply_to: None,
            },
            20_000,
        );
        assert!(matches!(
            blocked.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::AutomodBlocked,
                ..
            })
        ));

        // Emote-only mode
        engine.handle_mod_action("mod1", ModAction::SetEmoteOnly { enabled: true }, 21_000);
        let non_emote = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "hello world".into(),
                reply_to: None,
            },
            35_000,
        );
        assert!(matches!(
            non_emote.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::EmoteOnly,
                ..
            })
        ));
        let emote_ok = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: ":hype: 🔥 :rtci_live:".into(),
                reply_to: None,
            },
            35_000,
        );
        assert!(matches!(
            emote_ok.broadcast.first(),
            Some(ServerEvent::ChatMessage(_))
        ));

        // Pin and delete message
        engine.handle_mod_action("mod1", ModAction::PinMessage { message_id: 1 }, 36_000);
        assert_eq!(engine.pinned_message().unwrap().id, 1);

        let del =
            engine.handle_mod_action("mod1", ModAction::DeleteMessage { message_id: 1 }, 37_000);
        assert!(matches!(
            del.broadcast.first(),
            Some(ServerEvent::MessageDeleted { message_id: 1, .. })
        ));
        assert!(engine.pinned_message().is_none());
    }

    #[test]
    fn polls_predictions_points_reactions_clips_and_raids() {
        let mut engine = setup_engine();

        // Create poll, vote once, refuse double vote, close poll
        let created = engine.handle_client_msg(
            "owner",
            ClientMsg::CreatePoll {
                question: "Next codec?".into(),
                options: vec!["AV1".into(), "VP9".into()],
                duration_secs: 60,
            },
            1_000,
        );
        assert!(matches!(
            created.broadcast.first(),
            Some(ServerEvent::PollUpdated(_))
        ));

        let v1 = engine.handle_client_msg(
            "viewer1",
            ClientMsg::VotePoll {
                poll_id: 1,
                option_index: 0,
            },
            2_000,
        );
        assert!(matches!(
            v1.broadcast.first(),
            Some(ServerEvent::PollUpdated(p)) if p.options[0].votes == 1
        ));

        let dup = engine.handle_client_msg(
            "viewer1",
            ClientMsg::VotePoll {
                poll_id: 1,
                option_index: 1,
            },
            2_500,
        );
        assert!(matches!(
            dup.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::InvalidRequest,
                ..
            })
        ));

        let closed = engine.handle_client_msg("mod1", ClientMsg::ClosePoll { poll_id: 1 }, 3_000);
        assert!(matches!(
            closed.broadcast.first(),
            Some(ServerEvent::PollUpdated(p)) if p.status == PollStatus::Closed
        ));

        // Accrue channel points (with P2P seed bonus!) and run a Prediction
        engine.accrue_channel_points("viewer1", 200, 300); // 500 pts
        engine.accrue_channel_points("sub1", 500, 0); // 500 pts

        engine.handle_client_msg(
            "owner",
            ClientMsg::CreatePrediction {
                title: "Zero warnings first try?".into(),
                outcomes: vec!["Yes".into(), "No".into()],
            },
            4_000,
        );
        engine.handle_client_msg(
            "viewer1",
            ClientMsg::StakePrediction {
                prediction_id: 1,
                outcome_index: 0,
                points: 300,
            },
            4_500,
        );
        engine.handle_client_msg(
            "sub1",
            ClientMsg::StakePrediction {
                prediction_id: 1,
                outcome_index: 1,
                points: 300,
            },
            4_600,
        );
        // Resolve in favor of outcome 0 -> viewer1 wins the entire 600 pool!
        engine.handle_client_msg(
            "owner",
            ClientMsg::ResolvePrediction {
                prediction_id: 1,
                winning_outcome: 0,
            },
            5_000,
        );
        assert_eq!(engine.user("viewer1").unwrap().channel_points, 800); // 200 left + 600 payout
        assert_eq!(engine.user("sub1").unwrap().channel_points, 200);

        // Refund prediction test
        engine.handle_client_msg(
            "owner",
            ClientMsg::CreatePrediction {
                title: "Cancelled bet".into(),
                outcomes: vec!["A".into(), "B".into()],
            },
            6_000,
        );
        engine.handle_client_msg(
            "sub1",
            ClientMsg::StakePrediction {
                prediction_id: 2,
                outcome_index: 0,
                points: 100,
            },
            6_100,
        );
        assert_eq!(engine.user("sub1").unwrap().channel_points, 100);
        engine.handle_client_msg(
            "owner",
            ClientMsg::RefundPrediction { prediction_id: 2 },
            6_200,
        );
        assert_eq!(engine.user("sub1").unwrap().channel_points, 200);

        // Reward redemption (highlight message)
        let redeem = engine.handle_client_msg(
            "viewer1",
            ClientMsg::RedeemReward {
                reward_id: "highlight".into(),
                note: Some("Shoutout to rtci 1.1!".into()),
            },
            7_000,
        );
        assert!(
            redeem
                .broadcast
                .iter()
                .any(|e| matches!(e, ServerEvent::RewardRedeemed { cost: 250, .. }))
        );
        assert!(
            redeem
                .broadcast
                .iter()
                .any(|e| matches!(e, ServerEvent::ChatMessage(m) if m.highlighted))
        );
        assert_eq!(engine.user("viewer1").unwrap().channel_points, 550);

        // Reactions coalesce cleanly
        engine.handle_client_msg(
            "viewer1",
            ClientMsg::React {
                emote: "🔥".into()
            },
            8_000,
        );
        engine.handle_client_msg(
            "sub1",
            ClientMsg::React {
                emote: "🔥".into()
            },
            8_050,
        );
        let burst = engine.flush_reactions(8_200).expect("burst");
        assert!(matches!(
            burst,
            ServerEvent::ReactionBurst { counts, .. } if counts.get("🔥") == Some(&2)
        ));

        // Clip & Raid
        let clip = engine.handle_client_msg(
            "viewer1",
            ClientMsg::CreateClip {
                title: "Epic moment".into(),
                stream_pts_ms: 42_000,
                duration_secs: 30,
            },
            9_000,
        );
        assert!(matches!(
            clip.broadcast.first(),
            Some(ServerEvent::ClipCreated(c)) if c.duration_secs == 30
        ));

        let raid = engine.handle_mod_action(
            "owner",
            ModAction::StartRaid {
                target_channel: "friend".into(),
                target_url: "https://live.example.com/friend".into(),
                countdown_secs: 10,
            },
            10_000,
        );
        assert!(matches!(
            raid.broadcast.first(),
            Some(ServerEvent::RaidStarted(_))
        ));
    }

    #[test]
    fn json_wire_protocol_roundtrip() {
        let msg = ClientMsg::ModCommand {
            action: ModAction::Timeout {
                target: "troll".into(),
                duration_secs: 300,
                reason: Some("spam".into()),
            },
        };
        let json = serde_json::to_string(&msg).unwrap();
        let parsed: ClientMsg = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, msg);
    }

    #[test]
    fn followers_only_sub_only_shield_ban_unban_and_clear_chat() {
        let mut engine = setup_engine();

        // Followers-only with 60s min follow duration
        engine.handle_mod_action(
            "mod1",
            ModAction::SetFollowersOnly {
                enabled: true,
                min_follow_secs: 60,
            },
            10_000,
        );
        let not_following = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "hi".into(),
                reply_to: None,
            },
            20_000,
        );
        assert!(matches!(
            not_following.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::FollowersOnly,
                ..
            })
        ));

        engine.set_follower("viewer1", true, Some(15_000));
        let too_new = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "hi".into(),
                reply_to: None,
            },
            25_000,
        );
        assert!(matches!(
            too_new.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::FollowersOnly,
                retry_after_ms: Some(50_000),
                ..
            })
        ));

        let old_enough = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "hello!".into(),
                reply_to: None,
            },
            75_000,
        );
        assert!(matches!(
            old_enough.broadcast.first(),
            Some(ServerEvent::ChatMessage(_))
        ));

        // Subscribers-only blocks viewer1, allows sub1
        engine.handle_mod_action(
            "mod1",
            ModAction::SetSubscribersOnly { enabled: true },
            76_000,
        );
        let sub_blocked = engine.handle_client_msg(
            "viewer1",
            ClientMsg::SendChat {
                text: "blocked".into(),
                reply_to: None,
            },
            77_000,
        );
        assert!(matches!(
            sub_blocked.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::SubscribersOnly,
                ..
            })
        ));
        let sub_ok = engine.handle_client_msg(
            "sub1",
            ClientMsg::SendChat {
                text: "sub hype".into(),
                reply_to: None,
            },
            77_000,
        );
        assert!(matches!(
            sub_ok.broadcast.first(),
            Some(ServerEvent::ChatMessage(_))
        ));

        // Owner posts a message; Mod CANNOT delete Owner's message
        let owner_msg = engine.handle_client_msg(
            "owner",
            ClientMsg::SendChat {
                text: "Welcome!".into(),
                reply_to: None,
            },
            78_000,
        );
        let owner_msg_id = match owner_msg.broadcast.first() {
            Some(ServerEvent::ChatMessage(m)) => m.id,
            _ => panic!("expected owner message"),
        };
        let del_denied = engine.handle_mod_action(
            "mod1",
            ModAction::DeleteMessage {
                message_id: owner_msg_id,
            },
            79_000,
        );
        assert!(matches!(
            del_denied.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::Unauthorized,
                ..
            })
        ));

        // Ban and unban
        engine.handle_mod_action(
            "mod1",
            ModAction::Ban {
                target: "sub1".into(),
                reason: Some("rule violation".into()),
            },
            80_000,
        );
        assert!(engine.is_banned("sub1"));
        let banned_try = engine.handle_client_msg(
            "sub1",
            ClientMsg::SendChat {
                text: "am i banned?".into(),
                reply_to: None,
            },
            81_000,
        );
        assert!(matches!(
            banned_try.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::Banned,
                ..
            })
        ));
        engine.handle_mod_action(
            "mod1",
            ModAction::Unban {
                target: "sub1".into(),
            },
            82_000,
        );
        assert!(!engine.is_banned("sub1"));

        // Clear chat wipes recent history
        assert!(!engine.recent_messages().is_empty());
        engine.handle_mod_action("owner", ModAction::ClearChat, 83_000);
        assert!(engine.recent_messages().is_empty());

        // Shield mode, announcement, host, metadata update
        engine.handle_mod_action("owner", ModAction::SetShieldMode { enabled: true }, 84_000);
        assert!(engine.modes().shield_mode);
        let ann = engine.handle_mod_action(
            "owner",
            ModAction::Announcement {
                text: "New release!".into(),
                color: Some("purple".into()),
            },
            85_000,
        );
        assert!(matches!(
            ann.broadcast.first(),
            Some(ServerEvent::Announcement { .. })
        ));
        let host = engine.handle_mod_action(
            "owner",
            ModAction::StartHost {
                target_channel: "partner".into(),
                target_url: "https://live.example.com/partner".into(),
            },
            86_000,
        );
        assert!(matches!(
            host.broadcast.first(),
            Some(ServerEvent::HostStarted(_))
        ));
        let info = engine.handle_mod_action(
            "owner",
            ModAction::UpdateStreamInfo {
                title: Some("New Title".into()),
                category: Some("Rust".into()),
            },
            87_000,
        );
        assert!(matches!(
            info.broadcast.first(),
            Some(ServerEvent::StreamMetadataUpdated(m)) if m.title == "New Title" && m.category == "Rust"
        ));
    }

    #[test]
    fn prediction_rejects_hedging_and_insufficient_points() {
        let mut engine = setup_engine();
        engine.accrue_channel_points("viewer1", 100, 0);
        engine.handle_client_msg(
            "owner",
            ClientMsg::CreatePrediction {
                title: "Build green?".into(),
                outcomes: vec!["Yes".into(), "No".into()],
            },
            1_000,
        );

        let too_much = engine.handle_client_msg(
            "viewer1",
            ClientMsg::StakePrediction {
                prediction_id: 1,
                outcome_index: 0,
                points: 500,
            },
            1_100,
        );
        assert!(matches!(
            too_much.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::InsufficientPoints,
                ..
            })
        ));

        engine.handle_client_msg(
            "viewer1",
            ClientMsg::StakePrediction {
                prediction_id: 1,
                outcome_index: 0,
                points: 50,
            },
            1_200,
        );

        let hedge = engine.handle_client_msg(
            "viewer1",
            ClientMsg::StakePrediction {
                prediction_id: 1,
                outcome_index: 1,
                points: 25,
            },
            1_300,
        );
        assert!(matches!(
            hedge.direct.first(),
            Some(ServerEvent::Rejected {
                code: RejectCode::InvalidRequest,
                ..
            })
        ));
    }
}
