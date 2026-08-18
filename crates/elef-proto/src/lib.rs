//! `PostgreSQL` wire protocol v3 codec. Zero I/O — operates on `bytes`
//! buffers only.
//!
//! See `docs/DESIGN.md` ("Protocol") for which messages are deeply parsed
//! vs framed-and-relayed.
//!
//! # Layout
//!
//! - [`frame`]: incremental, zero-copy framing (tag + length + payload)
//!   over `bytes::BytesMut`.
//! - [`startup`]: the untagged startup phase — `StartupMessage`,
//!   `SSLRequest`, `GSSENCRequest`, `CancelRequest`, connection sniffing,
//!   and `NegotiateProtocolVersion`.
//! - [`backend`]: typed parsing/encoding of server-to-client messages
//!   elef inspects.
//! - [`frontend`]: typed parsing/encoding of client-to-server messages
//!   elef inspects, including the prepared-statement rename primitives.
//! - [`encode`]: a minimal text-format result-set builder for the admin
//!   console.
//! - [`error`]: the shared [`error::ProtoError`] type. Every parser in
//!   this crate is `total` — malformed input never panics.

// Every message-payload `parse(payload: Bytes) -> Result<Self, ProtoError>`
// takes ownership of `payload` by convention (some variants need it to
// build zero-copy `Bytes` sub-slices via `util::owned_slice`, others
// happen not to) — the uniform signature matters more than shaving a
// reference off the handful that don't need it.
#![allow(clippy::needless_pass_by_value)]

pub mod backend;
pub mod encode;
pub mod error;
pub mod frame;
pub mod frontend;
pub mod startup;

mod util;

pub use error::ProtoError;
pub use frame::{DEFAULT_MAX_MESSAGE_LEN, Decoder, Frame};
