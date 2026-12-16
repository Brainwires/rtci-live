//! Sans-I/O WebRTC DataChannel hub built directly on `rtci 1.1.0` + `UfragMux`.
//!
//! Accepts browser/native WebRTC DataChannel offers (`chat` and `mod` channels) on a shared UDP
//! port and bridges JSON [`rtci_live_chat::ClientMsg`] / [`rtci_live_chat::ServerEvent`] frames
//! directly to the authoritative [`rtci_live_chat::ChatEngine`].

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::time::Instant;

use bytes::BytesMut;
use rtci::data_channel::RTCDataChannelId;
use rtci::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtci::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtci::peer_connection::message::RTCMessage;
use rtci::peer_connection::sdp::RTCSessionDescription;
use rtci::peer_connection::state::RTCPeerConnectionState;
use rtci::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate, RTCIceCandidateInit,
};
use rtci::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtci::sansio::Protocol as _;
use rtci::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use rtci_stream_driver::sockets::UfragMux;

/// Incoming text frame decoded from a peer's WebRTC `chat` or `mod` DataChannel.
#[derive(Debug, Clone)]
pub struct IncomingDcMessage {
    /// Internal DataChannel peer session ID.
    pub session_id: String,
    /// Authenticated user ID associated with this DataChannel peer.
    pub user_id: String,
    /// DataChannel label (`"chat"` or `"mod"`).
    pub channel_label: String,
    /// UTF-8 JSON payload text.
    pub text: String,
}

struct DcPeer {
    pc: RTCPeerConnection,
    user_id: String,
    channels: HashMap<RTCDataChannelId, String>,
    chat_dc: Option<RTCDataChannelId>,
}

/// Manages WebRTC DataChannel peer connections multiplexed on one UDP socket.
pub struct DataChannelHub {
    local: SocketAddr,
    mux: UfragMux<String>,
    peers: HashMap<String, DcPeer>,
    next_id: u64,
    outbox: VecDeque<(SocketAddr, BytesMut)>,
    incoming: VecDeque<IncomingDcMessage>,
    newly_opened: VecDeque<(String, String)>,
}

impl DataChannelHub {
    /// Creates a new DataChannel hub bound to `local`.
    pub fn new(local: SocketAddr) -> Self {
        Self {
            local,
            mux: UfragMux::new(),
            peers: HashMap::new(),
            next_id: 1,
            outbox: VecDeque::new(),
            incoming: VecDeque::new(),
            newly_opened: VecDeque::new(),
        }
    }

    /// Returns the shared local UDP address advertised in SDP answers.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Number of active DataChannel peer connections.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Answers a client SDP offer containing `chat` / `mod` DataChannels and returns
    /// `(session_id, sdp_answer)`.
    pub fn accept_offer(
        &mut self,
        now: Instant,
        user_id: String,
        offer_sdp: &str,
    ) -> Result<(String, String), String> {
        let description = RTCSessionDescription::offer(offer_sdp.to_owned())
            .map_err(|e| format!("invalid SDP offer: {e}"))?;

        let mut pc = RTCPeerConnectionBuilder::new()
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .dtls(|s| s.with_answering_role(RTCDtlsRole::Server))
                    .ice(|s| {
                        s.with_failed_without_end_of_candidates(true)
                            .with_tcp_candidate_gathering(false)
                    })
                    .build(),
            )
            .build(now)
            .map_err(|e| format!("peer connection init failed: {e}"))?;

        pc.set_remote_description(now, description)
            .map_err(|e| format!("set_remote_description failed: {e}"))?;

        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: self.local.ip().to_string(),
                port: self.local.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()
        .map_err(|e| format!("candidate build failed: {e}"))?;

        let candidate_json = RTCIceCandidate::from(&host)
            .to_json()
            .map_err(|e| format!("candidate json failed: {e}"))?;
        pc.add_local_candidate(candidate_json)
            .map_err(|e| format!("add_local_candidate failed: {e}"))?;
        pc.add_local_candidate(RTCIceCandidateInit::default())
            .map_err(|e| format!("end-of-candidates failed: {e}"))?;

        let answer = pc
            .create_answer(None)
            .map_err(|e| format!("create_answer failed: {e}"))?;
        pc.set_local_description(now, answer)
            .map_err(|e| format!("set_local_description failed: {e}"))?;

        let answer_sdp = pc
            .local_description()
            .map(|d| d.sdp)
            .ok_or_else(|| "missing local SDP answer".to_owned())?;

        let session_id = format!("dc{}", self.next_id);
        self.next_id += 1;

        for ufrag in pc.ice_username_fragments() {
            self.mux.register(&ufrag, session_id.clone());
        }

        self.peers.insert(
            session_id.clone(),
            DcPeer {
                pc,
                user_id,
                channels: HashMap::new(),
                chat_dc: None,
            },
        );
        self.drain_peer(now, &session_id);
        Ok((session_id, answer_sdp))
    }

    /// Feeds an incoming UDP datagram into the multiplexed DataChannel peers.
    pub fn handle_datagram(&mut self, now: Instant, from: SocketAddr, data: &[u8]) {
        let Some(id) = self.mux.route(from, data) else {
            return;
        };
        if let Some(peer) = self.peers.get_mut(&id) {
            let packet = TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: self.local,
                    peer_addr: from,
                    transport_protocol: TransportProtocol::UDP,
                    ecn: None,
                },
                message: BytesMut::from(data),
            };
            let _ = peer.pc.handle_read(packet);
        }
        self.drain_peer(now, &id);
    }

    /// Advances timeouts for all DataChannel peers.
    pub fn handle_timeout(&mut self, now: Instant) {
        let ids: Vec<String> = self.peers.keys().cloned().collect();
        for id in ids {
            if let Some(peer) = self.peers.get_mut(&id) {
                let _ = peer.pc.handle_timeout(now);
            }
            self.drain_peer(now, &id);
        }
    }

    /// Sends a JSON event text string to a specific DataChannel session.
    pub fn send_text_to_session(&mut self, now: Instant, session_id: &str, text: &str) {
        if let Some(peer) = self.peers.get_mut(session_id)
            && let Some(dc_id) = peer.chat_dc
            && let Some(mut dc) = peer.pc.data_channel(dc_id)
        {
            let _ = dc.send_text(now, text.to_owned());
        }
        self.drain_peer(now, session_id);
    }

    /// Broadcasts a JSON event text string to every open `chat` DataChannel peer.
    pub fn broadcast_text(&mut self, now: Instant, text: &str) {
        let ids: Vec<String> = self.peers.keys().cloned().collect();
        for id in ids {
            self.send_text_to_session(now, &id, text);
        }
    }

    /// Pops the next outbound UDP datagram queued for transmission.
    pub fn poll_transmit(&mut self) -> Option<(SocketAddr, BytesMut)> {
        self.outbox.pop_front()
    }

    /// Pops the next incoming DataChannel text message to dispatch to `ChatEngine`.
    pub fn poll_incoming(&mut self) -> Option<IncomingDcMessage> {
        self.incoming.pop_front()
    }

    /// Pops `(session_id, user_id)` for peers whose `chat` DataChannel just opened.
    pub fn poll_newly_opened(&mut self) -> Option<(String, String)> {
        self.newly_opened.pop_front()
    }

    fn drain_peer(&mut self, now: Instant, session_id: &str) {
        let mut remove_peer = false;
        if let Some(peer) = self.peers.get_mut(session_id) {
            while let Some(out) = peer.pc.poll_write() {
                self.outbox
                    .push_back((out.transport.peer_addr, out.message));
            }
            while let Some(ev) = peer.pc.poll_event() {
                match ev {
                    RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(dc_id)) => {
                        let label = peer
                            .pc
                            .data_channel(dc_id)
                            .map(|dc| dc.label().to_owned())
                            .unwrap_or_else(|| "chat".to_owned());
                        peer.channels.insert(dc_id, label.clone());
                        if label == "chat" || peer.chat_dc.is_none() {
                            peer.chat_dc = Some(dc_id);
                            self.newly_opened
                                .push_back((session_id.to_owned(), peer.user_id.clone()));
                        }
                    }
                    RTCPeerConnectionEvent::OnConnectionStateChangeEvent(
                        RTCPeerConnectionState::Closed | RTCPeerConnectionState::Failed,
                    ) => {
                        remove_peer = true;
                    }
                    _ => {}
                }
            }
            while let Some(msg) = peer.pc.poll_read() {
                if let RTCMessage::DataChannelMessage(dc_id, dc_msg) = msg.message
                    && let Ok(text) = std::str::from_utf8(&dc_msg.data)
                {
                    let channel_label = peer
                        .channels
                        .get(&dc_id)
                        .cloned()
                        .unwrap_or_else(|| "chat".to_owned());
                    self.incoming.push_back(IncomingDcMessage {
                        session_id: session_id.to_owned(),
                        user_id: peer.user_id.clone(),
                        channel_label,
                        text: text.to_owned(),
                    });
                }
            }
            // Re-poll writes generated in response to read/events
            let _ = now;
            while let Some(out) = peer.pc.poll_write() {
                self.outbox
                    .push_back((out.transport.peer_addr, out.message));
            }
        }
        if remove_peer {
            self.peers.remove(session_id);
        }
    }
}
