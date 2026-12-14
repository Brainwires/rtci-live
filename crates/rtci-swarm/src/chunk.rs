//! Signed media chunks, deterministic binary framing, and Ed25519 verification.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::SwarmError;

/// Four-byte magic prefix for encoded [`Chunk`] frames (`"RTSW"`).
pub const CHUNK_MAGIC: [u8; 4] = *b"RTSW";

/// Wire format version for [`Chunk`] framing.
pub const CHUNK_WIRE_VERSION: u8 = 1;

/// Fixed encoded byte size of a chunk header including magic, version, and Ed25519 signature.
///
/// Layout (big-endian):
/// - `magic` (4 B)
/// - `version` (1 B)
/// - `stream_id` (4 B)
/// - `layer_id` (1 B)
/// - `kind` (1 B)
/// - `flags` (1 B)
/// - `frag_count` (2 B)
/// - `gop_seq` (4 B)
/// - `frame_idx` (2 B)
/// - `frag_idx` (2 B)
/// - `pts_us` (8 B)
/// - `payload_len` (4 B)
/// - `signature` (64 B)
pub const CHUNK_HEADER_WIRE_LEN: usize = 4 + 1 + 4 + 1 + 1 + 1 + 2 + 4 + 2 + 2 + 8 + 4 + 64;

/// Default maximum allowed media chunk payload size (64 KiB).
pub const MAX_CHUNK_PAYLOAD_BYTES: usize = 64 * 1024;

/// Domain separation prefix hashed into every chunk Ed25519 signing preimage.
const SIGNING_DOMAIN: &[u8] = b"rtci-swarm-chunk-v1";

/// Compact 32-bit stream identifier on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StreamId(pub u32);

impl StreamId {
    /// Deterministically derives a [`StreamId`] from a channel or stream slug via SHA-256.
    pub fn from_name(name: &str) -> Self {
        let digest = Sha256::digest(name.as_bytes());
        Self(u32::from_be_bytes([
            digest[0], digest[1], digest[2], digest[3],
        ]))
    }
}

/// Monotonically ordered media chunk coordinate `(gop_seq, frame_idx, frag_idx)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ChunkId {
    /// Group-of-pictures (GOP) sequence number; increments on every keyframe.
    pub gop_seq: u32,
    /// Zero-based frame index within the GOP (`0` is the keyframe).
    pub frame_idx: u16,
    /// Zero-based fragment index within the frame.
    pub frag_idx: u16,
}

impl ChunkId {
    /// Creates a new [`ChunkId`].
    pub const fn new(gop_seq: u32, frame_idx: u16, frag_idx: u16) -> Self {
        Self {
            gop_seq,
            frame_idx,
            frag_idx,
        }
    }

    /// Packs the chunk coordinate into a sortable 64-bit integer.
    pub const fn to_u64(self) -> u64 {
        ((self.gop_seq as u64) << 32) | ((self.frame_idx as u64) << 16) | (self.frag_idx as u64)
    }

    /// Unpacks a 64-bit integer created by [`Self::to_u64`].
    pub const fn from_u64(raw: u64) -> Self {
        Self {
            gop_seq: (raw >> 32) as u32,
            frame_idx: ((raw >> 16) & 0xFFFF) as u16,
            frag_idx: (raw & 0xFFFF) as u16,
        }
    }
}

/// Elementary stream media kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum MediaKind {
    /// Opus or other audio access unit.
    Audio = 0,
    /// Video access unit or fragment (H.264, VP8, VP9, AV1).
    Video = 1,
    /// Timed stream metadata or side-channel control payload.
    Metadata = 2,
}

impl TryFrom<u8> for MediaKind {
    type Error = SwarmError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Audio),
            1 => Ok(Self::Video),
            2 => Ok(Self::Metadata),
            other => Err(SwarmError::InvalidMediaKind(other)),
        }
    }
}

/// Bitmask flags describing chunk properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct ChunkFlags(pub u8);

impl ChunkFlags {
    /// No flags set.
    pub const NONE: Self = Self(0);
    /// Chunk starts or belongs to a video keyframe / random access point.
    pub const KEYFRAME: Self = Self(0x01);
    /// Final fragment of an encoded access unit / frame.
    pub const END_OF_FRAME: Self = Self(0x02);
    /// Final fragment of a Group of Pictures.
    pub const END_OF_GOP: Self = Self(0x04);
    /// Payload is additionally encrypted (e.g., SFrame for subscriber-only streams).
    pub const ENCRYPTED: Self = Self(0x08);

    /// Combines two flag masks.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns whether all bits in `flag` are set.
    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }

    /// Returns whether the [`Self::KEYFRAME`] flag is set.
    pub const fn is_keyframe(self) -> bool {
        self.contains(Self::KEYFRAME)
    }
}

/// Authenticated metadata header for a media [`Chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkHeader {
    /// Stream identifier.
    pub stream_id: StreamId,
    /// Simulcast / SVC quality layer (`0` for audio/base, `1..=255` for video layers).
    pub layer_id: u8,
    /// Elementary media kind.
    pub kind: MediaKind,
    /// Chunk flags (keyframe, end-of-frame, etc.).
    pub flags: ChunkFlags,
    /// Total number of fragments comprising this frame (must be `>= 1`).
    pub frag_count: u16,
    /// Unique chunk coordinate within the stream/layer.
    pub chunk_id: ChunkId,
    /// Presentation timestamp in microseconds.
    pub pts_us: u64,
    /// Byte length of the chunk payload.
    pub payload_len: u32,
    /// Ed25519 signature computed by [`OriginSigner`].
    pub signature: [u8; 64],
}

/// A signed media chunk suitable for untrusted P2P relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    /// Authenticated header and signature.
    pub header: ChunkHeader,
    /// Media payload bytes.
    pub payload: Vec<u8>,
}

impl Chunk {
    /// Encodes the chunk into deterministic big-endian binary wire format.
    pub fn encode(&self) -> Result<Vec<u8>, SwarmError> {
        self.encode_with_limit(MAX_CHUNK_PAYLOAD_BYTES)
    }

    /// Encodes the chunk with a custom maximum payload bound.
    pub fn encode_with_limit(&self, max_payload: usize) -> Result<Vec<u8>, SwarmError> {
        validate_header_and_payload(&self.header, &self.payload, max_payload)?;
        let mut out = Vec::with_capacity(CHUNK_HEADER_WIRE_LEN + self.payload.len());
        out.extend_from_slice(&CHUNK_MAGIC);
        out.push(CHUNK_WIRE_VERSION);
        out.extend_from_slice(&self.header.stream_id.0.to_be_bytes());
        out.push(self.header.layer_id);
        out.push(self.header.kind as u8);
        out.push(self.header.flags.0);
        out.extend_from_slice(&self.header.frag_count.to_be_bytes());
        out.extend_from_slice(&self.header.chunk_id.gop_seq.to_be_bytes());
        out.extend_from_slice(&self.header.chunk_id.frame_idx.to_be_bytes());
        out.extend_from_slice(&self.header.chunk_id.frag_idx.to_be_bytes());
        out.extend_from_slice(&self.header.pts_us.to_be_bytes());
        out.extend_from_slice(&self.header.payload_len.to_be_bytes());
        out.extend_from_slice(&self.header.signature);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decodes a chunk from wire bytes using [`MAX_CHUNK_PAYLOAD_BYTES`].
    ///
    /// Never panics on malformed, truncated, or oversized input.
    pub fn decode(bytes: &[u8]) -> Result<Self, SwarmError> {
        Self::decode_with_limit(bytes, MAX_CHUNK_PAYLOAD_BYTES)
    }

    /// Decodes a chunk from wire bytes with a caller-specified maximum payload size.
    pub fn decode_with_limit(bytes: &[u8], max_payload: usize) -> Result<Self, SwarmError> {
        let (chunk, consumed) = Self::decode_prefix(bytes, max_payload)?;
        if consumed != bytes.len() {
            return Err(SwarmError::TrailingBytes {
                remaining: bytes.len() - consumed,
            });
        }
        Ok(chunk)
    }

    /// Decodes a chunk from the start of `bytes`, returning `(chunk, bytes_consumed)`.
    pub(crate) fn decode_prefix(
        bytes: &[u8],
        max_payload: usize,
    ) -> Result<(Self, usize), SwarmError> {
        if bytes.len() < CHUNK_HEADER_WIRE_LEN {
            return Err(SwarmError::TruncatedFrame {
                expected: CHUNK_HEADER_WIRE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0..4] != CHUNK_MAGIC {
            return Err(SwarmError::InvalidMagic);
        }
        let version = bytes[4];
        if version != CHUNK_WIRE_VERSION {
            return Err(SwarmError::UnsupportedVersion(version));
        }

        let stream_id = StreamId(u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]));
        let layer_id = bytes[9];
        let kind = MediaKind::try_from(bytes[10])?;
        let flags = ChunkFlags(bytes[11]);
        let frag_count = u16::from_be_bytes([bytes[12], bytes[13]]);
        let gop_seq = u32::from_be_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]);
        let frame_idx = u16::from_be_bytes([bytes[18], bytes[19]]);
        let frag_idx = u16::from_be_bytes([bytes[20], bytes[21]]);
        let pts_us = u64::from_be_bytes([
            bytes[22], bytes[23], bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29],
        ]);
        let payload_len = u32::from_be_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);
        let payload_len_usize = payload_len as usize;

        if payload_len_usize > max_payload {
            return Err(SwarmError::PayloadTooLarge {
                actual: payload_len_usize,
                max: max_payload,
            });
        }

        let total_len = CHUNK_HEADER_WIRE_LEN.checked_add(payload_len_usize).ok_or(
            SwarmError::PayloadTooLarge {
                actual: payload_len_usize,
                max: max_payload,
            },
        )?;

        if bytes.len() < total_len {
            return Err(SwarmError::TruncatedFrame {
                expected: total_len,
                actual: bytes.len(),
            });
        }

        let mut signature = [0u8; 64];
        signature.copy_from_slice(&bytes[34..CHUNK_HEADER_WIRE_LEN]);
        let payload = bytes[CHUNK_HEADER_WIRE_LEN..total_len].to_vec();

        let header = ChunkHeader {
            stream_id,
            layer_id,
            kind,
            flags,
            frag_count,
            chunk_id: ChunkId {
                gop_seq,
                frame_idx,
                frag_idx,
            },
            pts_us,
            payload_len,
            signature,
        };
        validate_header_and_payload(&header, &payload, max_payload)?;
        Ok((Self { header, payload }, total_len))
    }
}

fn validate_header_and_payload(
    header: &ChunkHeader,
    payload: &[u8],
    max_payload: usize,
) -> Result<(), SwarmError> {
    if header.frag_count == 0 || header.chunk_id.frag_idx >= header.frag_count {
        return Err(SwarmError::InvalidFragmentMetadata {
            frag_idx: header.chunk_id.frag_idx,
            frag_count: header.frag_count,
        });
    }
    if payload.len() > max_payload {
        return Err(SwarmError::PayloadTooLarge {
            actual: payload.len(),
            max: max_payload,
        });
    }
    if header.payload_len as usize != payload.len() {
        return Err(SwarmError::PayloadLengthMismatch {
            header_len: header.payload_len as usize,
            actual_len: payload.len(),
        });
    }
    Ok(())
}

/// Computes the canonical 32-byte SHA-256 signing digest over:
/// `(domain, stream_id, layer_id, chunk_id, kind, pts_us, flags, frag_count, payload_len, sha256(payload))`.
pub fn chunk_signing_digest(header: &ChunkHeader, payload: &[u8]) -> [u8; 32] {
    let payload_hash = Sha256::digest(payload);
    let mut hasher = Sha256::new();
    hasher.update(SIGNING_DOMAIN);
    hasher.update(header.stream_id.0.to_be_bytes());
    hasher.update([header.layer_id]);
    hasher.update(header.chunk_id.gop_seq.to_be_bytes());
    hasher.update(header.chunk_id.frame_idx.to_be_bytes());
    hasher.update(header.chunk_id.frag_idx.to_be_bytes());
    hasher.update([header.kind as u8]);
    hasher.update(header.pts_us.to_be_bytes());
    hasher.update([header.flags.0]);
    hasher.update(header.frag_count.to_be_bytes());
    hasher.update((payload.len() as u32).to_be_bytes());
    hasher.update(payload_hash);
    hasher.finalize().into()
}

/// Streamer origin Ed25519 chunk signer.
#[derive(Clone)]
pub struct OriginSigner {
    signing_key: SigningKey,
}

impl std::fmt::Debug for OriginSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OriginSigner")
            .field("public_key", &self.public_key_bytes())
            .finish()
    }
}

impl OriginSigner {
    /// Creates an origin signer from a deterministic 32-byte Ed25519 secret seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    /// Generates a fresh random Ed25519 origin signing keypair.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// Returns the raw 32-byte Ed25519 public key to distribute to viewers.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Returns a matching [`ChunkVerifier`] bound to this signer's public key.
    pub fn verifier(&self) -> ChunkVerifier {
        ChunkVerifier {
            verifying_key: self.signing_key.verifying_key(),
            expected_stream: None,
        }
    }

    /// Returns a matching [`ChunkVerifier`] additionally pinned to `stream_id`.
    pub fn verifier_for_stream(&self, stream_id: StreamId) -> ChunkVerifier {
        ChunkVerifier {
            verifying_key: self.signing_key.verifying_key(),
            expected_stream: Some(stream_id),
        }
    }

    /// Signs a media chunk with Ed25519 and returns the authenticated [`Chunk`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_chunk(
        &self,
        stream_id: StreamId,
        layer_id: u8,
        chunk_id: ChunkId,
        kind: MediaKind,
        pts_us: u64,
        flags: ChunkFlags,
        frag_count: u16,
        payload: Vec<u8>,
    ) -> Result<Chunk, SwarmError> {
        if payload.len() > MAX_CHUNK_PAYLOAD_BYTES {
            return Err(SwarmError::PayloadTooLarge {
                actual: payload.len(),
                max: MAX_CHUNK_PAYLOAD_BYTES,
            });
        }
        if frag_count == 0 || chunk_id.frag_idx >= frag_count {
            return Err(SwarmError::InvalidFragmentMetadata {
                frag_idx: chunk_id.frag_idx,
                frag_count,
            });
        }
        let mut header = ChunkHeader {
            stream_id,
            layer_id,
            kind,
            flags,
            frag_count,
            chunk_id,
            pts_us,
            payload_len: payload.len() as u32,
            signature: [0u8; 64],
        };
        let digest = chunk_signing_digest(&header, &payload);
        let sig: Signature = self.signing_key.sign(&digest);
        header.signature = sig.to_bytes();
        Ok(Chunk { header, payload })
    }
}

/// Viewer-side Ed25519 chunk verifier.
///
/// Fails closed on any bit flip in the chunk header or payload.
#[derive(Debug, Clone)]
pub struct ChunkVerifier {
    verifying_key: VerifyingKey,
    expected_stream: Option<StreamId>,
}

impl ChunkVerifier {
    /// Creates a verifier from a raw 32-byte Ed25519 public key.
    pub fn from_public_key_bytes(bytes: &[u8; 32]) -> Result<Self, SwarmError> {
        let verifying_key =
            VerifyingKey::from_bytes(bytes).map_err(|_| SwarmError::InvalidPublicKey)?;
        Ok(Self {
            verifying_key,
            expected_stream: None,
        })
    }

    /// Pins this verifier to reject chunks from any stream other than `stream_id`.
    #[must_use]
    pub fn with_expected_stream(mut self, stream_id: StreamId) -> Self {
        self.expected_stream = Some(stream_id);
        self
    }

    /// Returns the raw 32-byte public key.
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// Verifies chunk structural invariants, optional stream binding, and Ed25519 signature.
    pub fn verify(&self, chunk: &Chunk) -> Result<(), SwarmError> {
        validate_header_and_payload(&chunk.header, &chunk.payload, MAX_CHUNK_PAYLOAD_BYTES)?;
        if let Some(expected) = self.expected_stream
            && chunk.header.stream_id != expected
        {
            return Err(SwarmError::StreamMismatch {
                expected: expected.0,
                actual: chunk.header.stream_id.0,
            });
        }
        let digest = chunk_signing_digest(&chunk.header, &chunk.payload);
        let signature = Signature::from_bytes(&chunk.header.signature);
        self.verifying_key
            .verify(&digest, &signature)
            .map_err(|_| SwarmError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_encode_decode_verify_roundtrip() {
        let signer = OriginSigner::from_seed([7u8; 32]);
        let stream = StreamId::from_name("live-main");
        let verifier = signer.verifier_for_stream(stream);

        let chunk = signer
            .sign_chunk(
                stream,
                1,
                ChunkId::new(10, 0, 0),
                MediaKind::Video,
                1_234_567,
                ChunkFlags::KEYFRAME.union(ChunkFlags::END_OF_FRAME),
                1,
                b"nalu-idr-frame-bytes".to_vec(),
            )
            .expect("sign");

        verifier.verify(&chunk).expect("valid chunk must verify");
        let wire = chunk.encode().expect("encode");
        let decoded = Chunk::decode(&wire).expect("decode");
        assert_eq!(decoded, chunk);
        verifier
            .verify(&decoded)
            .expect("decoded chunk must verify");
    }

    #[test]
    fn single_bit_flip_in_payload_or_header_fails_closed() {
        let signer = OriginSigner::from_seed([42u8; 32]);
        let stream = StreamId::from_name("alpha");
        let verifier = signer.verifier_for_stream(stream);

        let chunk = signer
            .sign_chunk(
                stream,
                1,
                ChunkId::new(1, 2, 0),
                MediaKind::Video,
                500_000,
                ChunkFlags::END_OF_FRAME,
                1,
                vec![0xAB; 256],
            )
            .unwrap();

        // Flip every single bit in a sample of payload bytes
        for byte_idx in [0, 1, 127, 255] {
            for bit in 0..8 {
                let mut tampered = chunk.clone();
                tampered.payload[byte_idx] ^= 1 << bit;
                assert_eq!(
                    verifier.verify(&tampered),
                    Err(SwarmError::InvalidSignature)
                );
            }
        }

        // Flip header fields (pts, chunk_id, flags, kind, layer_id)
        let mut bad_pts = chunk.clone();
        bad_pts.header.pts_us ^= 1;
        assert_eq!(verifier.verify(&bad_pts), Err(SwarmError::InvalidSignature));

        let mut bad_id = chunk.clone();
        bad_id.header.chunk_id.gop_seq += 1;
        assert_eq!(verifier.verify(&bad_id), Err(SwarmError::InvalidSignature));

        let mut bad_flags = chunk.clone();
        bad_flags.header.flags = ChunkFlags::KEYFRAME;
        assert_eq!(
            verifier.verify(&bad_flags),
            Err(SwarmError::InvalidSignature)
        );

        let mut bad_stream = chunk.clone();
        bad_stream.header.stream_id = StreamId(stream.0.wrapping_add(1));
        assert!(matches!(
            verifier.verify(&bad_stream),
            Err(SwarmError::StreamMismatch { .. })
        ));
    }

    #[test]
    fn malformed_wire_inputs_never_panic() {
        assert!(matches!(
            Chunk::decode(&[]),
            Err(SwarmError::TruncatedFrame { .. })
        ));
        assert!(matches!(
            Chunk::decode(&[0u8; 10]),
            Err(SwarmError::TruncatedFrame { .. })
        ));
        assert!(matches!(
            Chunk::decode(&[0u8; CHUNK_HEADER_WIRE_LEN]),
            Err(SwarmError::InvalidMagic)
        ));

        let signer = OriginSigner::from_seed([9u8; 32]);
        let chunk = signer
            .sign_chunk(
                StreamId(1),
                0,
                ChunkId::new(0, 0, 0),
                MediaKind::Audio,
                1000,
                ChunkFlags::END_OF_FRAME,
                1,
                vec![1, 2, 3, 4],
            )
            .unwrap();
        let mut wire = chunk.encode().unwrap();
        wire.push(0xFF);
        assert!(matches!(
            Chunk::decode(&wire),
            Err(SwarmError::TrailingBytes { remaining: 1 })
        ));

        // Corrupt payload_len to u32::MAX (must not panic or allocate)
        let mut huge = chunk.encode().unwrap();
        huge[30..34].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            Chunk::decode(&huge),
            Err(SwarmError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn fuzz_arbitrary_wire_bytes_never_panic() {
        let mut state: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut next_byte = || -> u8 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        };
        for len in 0..250 {
            let bytes: Vec<u8> = (0..len).map(|_| next_byte()).collect();
            let _ = Chunk::decode(&bytes);
            let _ = crate::protocol::SwarmControl::decode(&bytes);
        }
    }
}
