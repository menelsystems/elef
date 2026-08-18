//! Incremental, zero-copy framing over `bytes::BytesMut`.
//!
//! Every postgres protocol v3 message after the startup phase is a 1-byte
//! tag followed by an i32 length (which counts itself but not the tag)
//! followed by that many payload bytes. The startup-phase packets (the
//! initial client packet, `SSLRequest`, `GSSENCRequest`, `CancelRequest`)
//! have no tag byte — see [`crate::startup`].

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::error::ProtoError;

/// Default maximum message size: 1 GiB, matching postgres's own
/// `PQ_LARGE_MESSAGE_LIMIT` behavior for non-startup messages.
pub const DEFAULT_MAX_MESSAGE_LEN: u32 = 1 << 30;

/// A single complete, tagged protocol message: a 1-byte tag and its
/// payload (the bytes after the length field).
///
/// A `Frame` is cheap to relay unchanged: [`Frame::encode_to`] reproduces
/// exactly `tag + length + payload` with no re-parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// The message tag byte (e.g. `b'Q'` for Query).
    pub tag: u8,
    /// The message payload, i.e. everything after the length field.
    pub payload: Bytes,
}

impl Frame {
    /// Constructs a frame from a tag and payload.
    #[must_use]
    pub const fn new(tag: u8, payload: Bytes) -> Self {
        Self { tag, payload }
    }

    /// The number of bytes this frame occupies on the wire, including the
    /// tag and length field.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        1 + 4 + self.payload.len()
    }

    /// Writes this frame's wire representation (`tag + length + payload`)
    /// to `out`, without copying the payload's bytes into a new
    /// allocation beyond what `BytesMut::put` requires.
    pub fn encode_to(&self, out: &mut BytesMut) {
        out.reserve(self.encoded_len());
        out.put_u8(self.tag);
        #[allow(
            clippy::cast_possible_wrap,
            clippy::cast_possible_truncation,
            reason = "payload is bounded by decoder max_len (< i32::MAX) or caller-controlled"
        )]
        let len = self.payload.len() as i32 + 4;
        out.put_i32(len);
        out.put_slice(&self.payload);
    }

    /// Returns this frame's wire representation as a freshly allocated
    /// buffer.
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        let mut out = BytesMut::with_capacity(self.encoded_len());
        self.encode_to(&mut out);
        out
    }
}

/// Incremental decoder for tagged and untagged (startup-phase) protocol
/// messages.
///
/// A `Decoder` is stateless beyond its configured maximum message length;
/// it can be reused across connections or constructed per call.
#[derive(Debug, Clone, Copy)]
pub struct Decoder {
    max_len: u32,
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            max_len: DEFAULT_MAX_MESSAGE_LEN,
        }
    }
}

impl Decoder {
    /// Creates a decoder that rejects any message whose length field
    /// (payload + length field itself, not counting the tag byte) exceeds
    /// `max_len`.
    #[must_use]
    pub const fn new(max_len: u32) -> Self {
        Self { max_len }
    }

    /// The configured maximum length-field value.
    #[must_use]
    pub const fn max_len(&self) -> u32 {
        self.max_len
    }

    const fn check_len(self, len: i32) -> Result<u32, ProtoError> {
        if len < 4 {
            return Err(ProtoError::InvalidLength(len));
        }
        #[allow(clippy::cast_sign_loss, reason = "len >= 4 was just checked above")]
        let len = len as u32;
        if len > self.max_len {
            return Err(ProtoError::MessageTooLarge {
                len,
                max: self.max_len,
            });
        }
        Ok(len)
    }

    /// Attempts to decode one tagged [`Frame`] from the front of `buf`.
    ///
    /// Returns `Ok(None)` if `buf` does not yet contain a complete
    /// message; the caller should read more bytes and call again. On
    /// success, the consumed bytes are removed from `buf` (via
    /// `split_to`/`advance`, so no payload bytes are copied).
    ///
    /// # Errors
    ///
    /// Returns an error if the length field is invalid or exceeds the
    /// configured maximum. Once an error is returned, `buf` should be
    /// treated as unrecoverable (the connection should be closed) — the
    /// decoder does not attempt resynchronization.
    pub fn decode(&self, buf: &mut BytesMut) -> Result<Option<Frame>, ProtoError> {
        if buf.len() < 5 {
            return Ok(None);
        }
        let tag = buf[0];
        let raw_len = i32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let len = self.check_len(raw_len)?;
        let total = 1 + len as usize;
        if buf.len() < total {
            buf.reserve(total - buf.len());
            return Ok(None);
        }
        buf.advance(5);
        let payload = buf.split_to(len as usize - 4).freeze();
        Ok(Some(Frame { tag, payload }))
    }

    /// Attempts to decode one untagged, length-prefixed startup-phase
    /// packet from the front of `buf`. See [`crate::startup`] for parsing
    /// the resulting payload.
    ///
    /// Returns `Ok(None)` if `buf` does not yet contain a complete packet.
    ///
    /// # Errors
    ///
    /// Returns an error if the length field is invalid or exceeds the
    /// configured maximum.
    pub fn decode_untagged(&self, buf: &mut BytesMut) -> Result<Option<Bytes>, ProtoError> {
        if buf.len() < 4 {
            return Ok(None);
        }
        let raw_len = i32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let len = self.check_len(raw_len)?;
        let total = len as usize;
        if buf.len() < total {
            buf.reserve(total - buf.len());
            return Ok(None);
        }
        buf.advance(4);
        let payload = buf.split_to(len as usize - 4).freeze();
        Ok(Some(payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tagged(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(tag);
        let len = i32::try_from(payload.len()).unwrap() + 4;
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn decodes_simple_frame() {
        let dec = Decoder::default();
        let mut buf = BytesMut::from(&tagged(b'Q', b"SELECT 1\0")[..]);
        let frame = dec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(frame.tag, b'Q');
        assert_eq!(&frame.payload[..], b"SELECT 1\0");
        assert!(buf.is_empty());
    }

    #[test]
    fn incomplete_returns_none() {
        let dec = Decoder::default();
        let full = tagged(b'Q', b"SELECT 1\0");
        let mut buf = BytesMut::from(&full[..full.len() - 1]);
        assert_eq!(dec.decode(&mut buf).unwrap(), None);
        // buf untouched
        assert_eq!(buf.len(), full.len() - 1);
    }

    #[test]
    fn feed_byte_at_a_time() {
        let dec = Decoder::default();
        let full = tagged(b'X', b"hello world");
        let mut buf = BytesMut::new();
        for (i, b) in full.iter().enumerate() {
            buf.put_u8(*b);
            let result = dec.decode(&mut buf).unwrap();
            if i + 1 < full.len() {
                assert!(result.is_none(), "should not decode until complete");
            } else {
                let frame = result.expect("should decode on final byte");
                assert_eq!(frame.tag, b'X');
                assert_eq!(&frame.payload[..], b"hello world");
            }
        }
    }

    #[test]
    fn two_frames_back_to_back() {
        let dec = Decoder::default();
        let mut buf = BytesMut::new();
        buf.extend_from_slice(&tagged(b'1', b"a"));
        buf.extend_from_slice(&tagged(b'2', b"bb"));
        let f1 = dec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(f1.tag, b'1');
        assert_eq!(&f1.payload[..], b"a");
        let f2 = dec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(f2.tag, b'2');
        assert_eq!(&f2.payload[..], b"bb");
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_negative_length() {
        let dec = Decoder::default();
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_i32(-1);
        assert_eq!(dec.decode(&mut buf), Err(ProtoError::InvalidLength(-1)));
    }

    #[test]
    fn rejects_length_below_four() {
        let dec = Decoder::default();
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_i32(3);
        assert_eq!(dec.decode(&mut buf), Err(ProtoError::InvalidLength(3)));
    }

    #[test]
    fn rejects_oversized_message() {
        let dec = Decoder::new(16);
        let mut buf = BytesMut::new();
        buf.put_u8(b'Q');
        buf.put_i32(1000);
        assert_eq!(
            dec.decode(&mut buf),
            Err(ProtoError::MessageTooLarge { len: 1000, max: 16 })
        );
    }

    #[test]
    fn encode_roundtrip_is_passthrough() {
        let dec = Decoder::default();
        let original = tagged(b'Z', b"I");
        let mut buf = BytesMut::from(&original[..]);
        let frame = dec.decode(&mut buf).unwrap().unwrap();
        let mut out = BytesMut::new();
        frame.encode_to(&mut out);
        assert_eq!(&out[..], &original[..]);
    }

    #[test]
    fn untagged_decode_roundtrip() {
        let dec = Decoder::default();
        let mut buf = BytesMut::new();
        let payload = b"hello";
        buf.put_i32(4 + i32::try_from(payload.len()).unwrap());
        buf.put_slice(payload);
        let decoded = dec.decode_untagged(&mut buf).unwrap().unwrap();
        assert_eq!(&decoded[..], payload);
        assert!(buf.is_empty());
    }

    #[test]
    fn untagged_incomplete_returns_none() {
        let dec = Decoder::default();
        let mut buf = BytesMut::new();
        buf.put_i32(9);
        buf.put_slice(b"ab");
        assert_eq!(dec.decode_untagged(&mut buf).unwrap(), None);
    }

    #[test]
    fn untagged_empty_buffer() {
        let dec = Decoder::default();
        let mut buf = BytesMut::new();
        assert_eq!(dec.decode_untagged(&mut buf).unwrap(), None);
    }
}
