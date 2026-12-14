//! Error types for [`crate`] wire framing, cryptographic verification, and swarm state.

use thiserror::Error;

/// Errors returned by `rtci-swarm` framing, signing, verification, and session operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SwarmError {
    /// Wire input ended before the required header or payload bytes were available.
    #[error("truncated wire frame: expected at least {expected} bytes, got {actual}")]
    TruncatedFrame {
        /// Minimum number of bytes required.
        expected: usize,
        /// Actual number of bytes present.
        actual: usize,
    },
    /// Trailing unparsed bytes were found after a complete wire frame.
    #[error("trailing bytes in wire frame: {remaining} extra bytes")]
    TrailingBytes {
        /// Number of unexpected trailing bytes.
        remaining: usize,
    },
    /// Wire frame magic header did not match expected protocol identifier.
    #[error("invalid wire magic bytes")]
    InvalidMagic,
    /// Wire protocol version is unsupported.
    #[error("unsupported wire protocol version: {0}")]
    UnsupportedVersion(u8),
    /// Unknown or reserved media kind byte.
    #[error("invalid media kind discriminant: {0}")]
    InvalidMediaKind(u8),
    /// Unknown or reserved control message type byte.
    #[error("invalid swarm control message type: {0}")]
    InvalidMessageType(u8),
    /// Chunk payload exceeded configured safety limit.
    #[error("chunk payload too large: {actual} bytes exceeds limit {max}")]
    PayloadTooLarge {
        /// Actual payload byte length.
        actual: usize,
        /// Maximum allowed payload byte length.
        max: usize,
    },
    /// A list inside a wire control message exceeded safety bounds.
    #[error("control message item count {actual} exceeds limit {max}")]
    TooManyItems {
        /// Actual item count.
        actual: usize,
        /// Maximum allowed item count.
        max: usize,
    },
    /// Invalid Ed25519 public key bytes.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,
    /// Chunk Ed25519 signature verification failed (forged or tampered chunk).
    #[error("chunk signature verification failed")]
    InvalidSignature,
    /// Chunk belonged to a different stream than expected by the verifier or session.
    #[error("chunk stream_id {actual} does not match expected stream_id {expected}")]
    StreamMismatch {
        /// Expected stream identifier.
        expected: u32,
        /// Actual stream identifier found in the chunk header.
        actual: u32,
    },
    /// Invalid fragment metadata (e.g., `frag_count == 0` or `frag_idx >= frag_count`).
    #[error("invalid fragment index {frag_idx} for fragment count {frag_count}")]
    InvalidFragmentMetadata {
        /// Zero-based fragment index.
        frag_idx: u16,
        /// Total fragment count.
        frag_count: u16,
    },
    /// Header `payload_len` did not match `payload.len()`.
    #[error("payload length mismatch: header={header_len}, actual={actual_len}")]
    PayloadLengthMismatch {
        /// Length recorded in header.
        header_len: usize,
        /// Actual payload slice length.
        actual_len: usize,
    },
}
