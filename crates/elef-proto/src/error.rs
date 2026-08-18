//! Error type shared by every parser and encoder in this crate.

use thiserror::Error;

/// Everything that can go wrong while decoding or encoding a postgres wire
/// message.
///
/// Parsing in this crate is total: malformed input always produces a
/// `ProtoError`, never a panic.
#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum ProtoError {
    /// The message length field claimed a size larger than the configured
    /// maximum (see [`crate::frame::DEFAULT_MAX_MESSAGE_LEN`]).
    #[error("message too large: {len} bytes exceeds max {max}")]
    MessageTooLarge {
        /// The length claimed by the message's length field.
        len: u32,
        /// The configured maximum allowed length.
        max: u32,
    },

    /// A length field was negative or otherwise impossible (postgres length
    /// fields include themselves, so the minimum legal value is 4).
    #[error("invalid length field: {0}")]
    InvalidLength(i32),

    /// The buffer ended before a fixed-size field could be read.
    #[error("truncated message")]
    Truncated,

    /// A C-string field (null-terminated) never found its terminating byte
    /// within the message.
    #[error("unterminated C-string")]
    UnterminatedString,

    /// A string field was not valid UTF-8.
    #[error("invalid utf-8 in string field")]
    InvalidUtf8,

    /// A message tag byte that this crate does not recognize at all was
    /// encountered somewhere a specific tag was required.
    #[error("unknown message tag: {0:#04x}")]
    UnknownTag(u8),

    /// The client requested a startup protocol version elef does not speak.
    #[error("unsupported protocol version: {major}.{minor}")]
    UnsupportedProtocolVersion {
        /// Requested major version.
        major: u16,
        /// Requested minor version.
        minor: u16,
    },

    /// A message was structurally present but its contents violate the
    /// documented layout for its type.
    #[error("malformed message: {0}")]
    Malformed(&'static str),
}
