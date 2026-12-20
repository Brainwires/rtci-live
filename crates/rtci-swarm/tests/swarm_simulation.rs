//! End-to-end deterministic simulations for `rtci-swarm`.

use std::collections::{BTreeMap, VecDeque};

use rtci_swarm::{
    ChunkFlags, ChunkId, MediaKind, NatKind, OriginSigner, PeerCapabilities, PeerId, PeerSession,
    PeerTarget, RingBuffer, SessionEvent, StreamId, SwarmControl, SwarmError, SwarmTracker,
    TrackerConfig,
};

#[test]
fn twenty_peer_swarm_delivers_100_percent_with_over_75_percent_origin_offload() {
    let stream_id = StreamId::from_name("brainwires-live");
    let signer = OriginSigner::from_seed([0x42; 32]);
    let verifier = signer.verifier_for_stream(stream_id);

    // 20 peers total, only 3 Tier-0 seed peers receive media from Origin -> 85% origin offload!
    let mut tracker = SwarmTracker::new(TrackerConfig {
        min_mesh_degree: 4,
        max_mesh_degree: 6,
        max_seed_peers: 3,
        max_children: 8,
        peer_timeout_ms: 15_000,
        max_bad_reports: 2,
        stall_fallback_ms: 250,
    });

    let mut sessions: BTreeMap<PeerId, PeerSession> = BTreeMap::new();
    let mut seed_ids: Vec<PeerId> = Vec::new();
    let mut now_ms = 1_000u64;

    // Register 20 peers with varied regions, ASNs, RTTs, and upload capacities
    for i in 0..20usize {
        let peer_id = PeerId::new(format!("peer-{i:02}"));
        let caps = PeerCapabilities {
            rtt_ms: 15 + (i as u16 % 5) * 10,
            upload_kbps: if i < 16 { 25_000 } else { 5_000 },
            nat: if i % 4 == 0 {
                NatKind::Public
            } else {
                NatKind::FullCone
            },
            asn: Some(64500 + (i as u32 % 3)),
            region: Some(if i % 2 == 0 { "us-east" } else { "us-west" }.into()),
            metered: false,
            layer_id: 1,
        };
        let assignment = tracker.register_peer(stream_id, peer_id.clone(), caps, now_ms);
        if assignment.is_seed {
            seed_ids.push(peer_id.clone());
        }
        let session = PeerSession::new(
            peer_id.clone(),
            stream_id,
            1,
            assignment.is_seed,
            verifier.clone(),
            RingBuffer::default_live(),
            250,
        );
        sessions.insert(peer_id, session);
    }

    assert_eq!(seed_ids.len(), 3, "expected exactly 3 origin seed peers");

    // Wire bidirectional DataChannel mesh according to tracker neighbor selection (K = 4..=6)
    let all_ids: Vec<PeerId> = sessions.keys().cloned().collect();
    for peer_id in &all_ids {
        let neighbors = tracker.select_peers(stream_id, peer_id, 6);
        assert!(
            (4..=6).contains(&neighbors.len()),
            "peer {peer_id:?} expected degree 4..=6, got {}",
            neighbors.len()
        );
        for desc in neighbors {
            sessions
                .get_mut(peer_id)
                .unwrap()
                .add_neighbor(desc.peer_id.clone());
            sessions
                .get_mut(&desc.peer_id)
                .unwrap()
                .add_neighbor(peer_id.clone());
        }
    }

    // Produce 60 signed chunks (6 GOPs x 10 frames/GOP) and feed ONLY the 3 Tier-0 seed peers
    let total_chunks = 60usize;
    let mut origin_ring = RingBuffer::default_live();
    let mut wire_queue: VecDeque<(PeerId, PeerId, Vec<u8>)> = VecDeque::new();

    for seq in 0..total_chunks {
        let gop = (seq / 10) as u32;
        let frame = (seq % 10) as u16;
        let is_kf = frame == 0;
        let flags = if is_kf {
            ChunkFlags::KEYFRAME.union(ChunkFlags::END_OF_FRAME)
        } else {
            ChunkFlags::END_OF_FRAME
        };
        let payload = format!("media-chunk-gop{gop}-frame{frame}-payload").into_bytes();
        let chunk = signer
            .sign_chunk(
                stream_id,
                1,
                ChunkId::new(gop, frame, 0),
                if frame % 3 == 2 {
                    MediaKind::Audio
                } else {
                    MediaKind::Video
                },
                (seq as u64) * 33_333,
                flags,
                1,
                payload,
            )
            .expect("sign chunk");
        origin_ring.insert(chunk.clone());

        // Origin delivers ONLY to Tier-0 seeds
        for seed in &seed_ids {
            assert!(
                sessions
                    .get_mut(seed)
                    .unwrap()
                    .ingest_from_origin(chunk.clone())
                    .expect("seed verify")
            );
        }

        // Drain gossip/pull messages across the full wire serialization path until quiescent
        now_ms += 33;
        for _round in 0..32 {
            for (sender_id, sess) in sessions.iter_mut() {
                while let Some((target, msg)) = sess.poll_outbound() {
                    let wire = msg.encode().expect("wire encode");
                    match target {
                        PeerTarget::Peer(dst) => {
                            wire_queue.push_back((sender_id.clone(), dst, wire));
                        }
                        PeerTarget::Origin => {
                            // Origin fallback handler if any peer ever requested fallback
                            let decoded = SwarmControl::decode(&wire).expect("wire decode");
                            if let SwarmControl::Want { chunks, .. } = decoded {
                                for cid in chunks {
                                    if let Some(c) = origin_ring.get(cid).cloned() {
                                        let _ = sess.ingest_from_origin(c);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if wire_queue.is_empty() {
                break;
            }
            while let Some((from, to, wire)) = wire_queue.pop_front() {
                let decoded = SwarmControl::decode(&wire).expect("wire decode");
                let event = sessions
                    .get_mut(&to)
                    .unwrap()
                    .handle_message(&from, decoded, now_ms);
                assert!(
                    !matches!(event, SessionEvent::BadChunkFromPeer { .. }),
                    "unexpected verification error in honest swarm: {event:?}"
                );
            }
        }
    }

    // Report final stats back to SwarmTracker via heartbeats
    for (peer_id, sess) in &sessions {
        assert_eq!(
            sess.buffer().len(),
            total_chunks,
            "peer {peer_id:?} missed chunks: got {}/{total_chunks}",
            sess.buffer().len()
        );
        assert_eq!(sess.buffer().keyframe_count(), 6);
        assert_eq!(sess.stats().dropped_invalid, 0);
        tracker.heartbeat(stream_id, peer_id, 25, 20_000, sess.stats(), now_ms);
    }

    let metrics = tracker.metrics(stream_id);
    assert_eq!(metrics.active_peers, 20);
    assert_eq!(metrics.seed_peers, 3);
    assert_eq!(
        metrics.total_origin_chunks_rx,
        (3 * total_chunks) as u64,
        "origin should only serve the 3 seed peers"
    );
    assert_eq!(
        metrics.total_p2p_chunks_rx,
        (17 * total_chunks) as u64,
        "remaining 17 peers must receive 100% via P2P"
    );
    assert!(
        metrics.origin_offload_ratio > 0.75,
        "expected >75% origin offload, got {:.2}%",
        metrics.origin_offload_ratio * 100.0
    );
    assert!((metrics.origin_offload_ratio - 0.85).abs() < 1e-6);
}

#[test]
fn tampered_chunk_from_rogue_peer_fails_closed_and_quarantines() {
    let stream_id = StreamId::from_name("secure-live");
    let signer = OriginSigner::from_seed([0x11; 32]);
    let verifier = signer.verifier_for_stream(stream_id);

    let mut tracker = SwarmTracker::new(TrackerConfig::default());
    let rogue = PeerId::from("rogue-peer");
    let victim1 = PeerId::from("victim-1");
    let victim2 = PeerId::from("victim-2");

    for p in [&rogue, &victim1, &victim2] {
        tracker.register_peer(stream_id, p.clone(), PeerCapabilities::default(), 1000);
    }

    let mut s1 = PeerSession::new(
        victim1.clone(),
        stream_id,
        1,
        false,
        verifier.clone(),
        RingBuffer::default_live(),
        250,
    );
    let mut s2 = PeerSession::new(
        victim2.clone(),
        stream_id,
        1,
        false,
        verifier,
        RingBuffer::default_live(),
        250,
    );

    let mut tampered = signer
        .sign_chunk(
            stream_id,
            1,
            ChunkId::new(1, 0, 0),
            MediaKind::Video,
            50_000,
            ChunkFlags::KEYFRAME,
            1,
            b"authentic-video-frame".to_vec(),
        )
        .unwrap();
    // Flip a single bit in the payload
    tampered.payload[0] ^= 0x01;

    let ev1 = s1.handle_message(&rogue, SwarmControl::Chunk(tampered.clone()), 1_100);
    assert_eq!(
        ev1,
        SessionEvent::BadChunkFromPeer {
            peer_id: rogue.clone(),
            error: SwarmError::InvalidSignature,
        }
    );
    assert!(s1.buffer().is_empty());
    assert_eq!(s1.stats().dropped_invalid, 1);
    assert!(!tracker.report_bad_chunk(stream_id, &victim1, &rogue));

    let ev2 = s2.handle_message(&rogue, SwarmControl::Chunk(tampered), 1_105);
    assert!(matches!(ev2, SessionEvent::BadChunkFromPeer { .. }));
    assert!(tracker.report_bad_chunk(stream_id, &victim2, &rogue));
    assert!(tracker.is_quarantined(stream_id, &rogue));
}

#[test]
fn peer_stall_triggers_origin_fallback_and_backpressure_pauses_sends() {
    let stream_id = StreamId::from_name("fallback-live");
    let signer = OriginSigner::from_seed([0x77; 32]);
    let verifier = signer.verifier_for_stream(stream_id);

    let seed_id = PeerId::from("seed");
    let viewer_id = PeerId::from("viewer");

    let mut seed = PeerSession::new(
        seed_id.clone(),
        stream_id,
        1,
        true,
        verifier.clone(),
        RingBuffer::default_live(),
        200,
    );
    let mut viewer = PeerSession::new(
        viewer_id.clone(),
        stream_id,
        1,
        false,
        verifier,
        RingBuffer::default_live(),
        200,
    );

    seed.add_neighbor(viewer_id.clone());
    viewer.add_neighbor(seed_id.clone());

    let chunk = signer
        .sign_chunk(
            stream_id,
            1,
            ChunkId::new(1, 0, 0),
            MediaKind::Video,
            100_000,
            ChunkFlags::KEYFRAME,
            1,
            b"frame-0".to_vec(),
        )
        .unwrap();
    seed.ingest_from_origin(chunk.clone()).unwrap();

    // Deliver HAVE from seed to viewer
    let (target, have_msg) = seed.poll_outbound().expect("seed should announce HAVE");
    assert_eq!(target, PeerTarget::Peer(viewer_id.clone()));
    viewer.handle_message(&seed_id, have_msg, 1_000);

    // Viewer emits WANT to seed
    let (target, want_msg) = viewer.poll_outbound().expect("viewer should send WANT");
    assert_eq!(target, PeerTarget::Peer(seed_id.clone()));

    // Viewer sends backpressure pause to seed so seed does NOT answer the WANT
    seed.handle_message(
        &viewer_id,
        SwarmControl::Backpressure {
            paused: true,
            suggested_rate_kbps: 0,
            queue_depth: 100,
        },
        1_010,
    );
    seed.handle_message(&viewer_id, want_msg, 1_020);
    assert!(
        seed.poll_outbound().is_none(),
        "paused seed must respect backpressure"
    );

    // Before stall threshold (1_150ms < 1_000 + 200), no origin fallback yet
    viewer.tick(1_150);
    assert!(viewer.poll_outbound().is_none());

    // At stall threshold (1_200ms), viewer escalates WANT directly to Origin!
    viewer.tick(1_200);
    let (target, fallback_want) = viewer
        .poll_outbound()
        .expect("stalled viewer must trigger origin fallback");
    assert_eq!(target, PeerTarget::Origin);
    assert!(matches!(
        fallback_want,
        SwarmControl::Want { chunks, .. } if chunks == vec![ChunkId::new(1, 0, 0)]
    ));

    // Origin satisfies fallback -> viewer recovers cleanly
    assert!(viewer.ingest_from_origin(chunk).unwrap());
    assert_eq!(viewer.buffer().len(), 1);
    assert_eq!(viewer.stats().origin_chunks_rx, 1);
}
