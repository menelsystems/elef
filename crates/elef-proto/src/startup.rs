//! The untagged startup phase: the client's first packet, TLS/GSS
//! negotiation requests, cancel requests, and connection sniffing.

use bytes::{BufMut, Bytes, BytesMut};
use nom::IResult;
use nom::number::complete::be_i32;

use crate::error::ProtoError;
use crate::util::{build_untagged, cstr_string, nonneg_i32, put_cstr, run_all};

/// The special "protocol version" codes postgres overloads to mean
/// something other than a real protocol version. See the postgres docs,
/// "Initialization" section of the protocol chapter.
#[allow(
    clippy::decimal_bitwise_operands,
    reason = "these values are documented in decimal (1234, 5678-5680) by postgres itself"
)]
const SSL_REQUEST_CODE: i32 = (1234 << 16) | 5679;
#[allow(
    clippy::decimal_bitwise_operands,
    reason = "these values are documented in decimal (1234, 5678-5680) by postgres itself"
)]
const GSSENC_REQUEST_CODE: i32 = (1234 << 16) | 5680;
#[allow(
    clippy::decimal_bitwise_operands,
    reason = "these values are documented in decimal (1234, 5678-5680) by postgres itself"
)]
const CANCEL_REQUEST_CODE: i32 = (1234 << 16) | 5678;
/// Elef's own request code for a cancel already broadcast by a peer replica
/// (`docs/DESIGN.md` § Cancels — multi-replica broadcast). Not a postgres
/// wire-protocol code at all: `(1234, 5690)` sits adjacent to postgres's own
/// reserved trio (`CancelRequest` 5678, `SSLRequest` 5679, `GSSENCRequest`
/// 5680) but is never assigned by postgres itself, so it can never collide
/// with a real client's startup packet. Elef-to-elef only — a real postgres
/// client never sends this.
#[allow(
    clippy::decimal_bitwise_operands,
    reason = "chosen to sit next to postgres's own decimal-documented 1234/567x codes"
)]
const FORWARDED_CANCEL_REQUEST_CODE: i32 = (1234 << 16) | 5690;

/// The parsed contents of the client's first (untagged) packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupPacket {
    /// A normal `StartupMessage`: the requested protocol version plus an
    /// ordered list of parameters (`user`, `database`, `options`, and any
    /// number of arbitrary run-time parameters/GUCs).
    Startup {
        /// `(major, minor)` protocol version requested, e.g. `(3, 0)`.
        protocol: (u16, u16),
        /// Parameter name/value pairs, in the order the client sent them.
        params: Vec<(String, String)>,
    },
    /// The client requested TLS via `SSLRequest`.
    SslRequest,
    /// The client requested GSSAPI encryption via `GSSENCRequest`.
    GssEncRequest,
    /// The client wants to cancel an in-progress query on another
    /// connection identified by `(pid, key)`.
    CancelRequest {
        /// The backend process ID to cancel, as previously handed out in
        /// `BackendKeyData`.
        pid: i32,
        /// The secret key that authorizes the cancel, as previously
        /// handed out in `BackendKeyData`.
        key: i32,
    },
    /// A `CancelRequest` a peer elef replica already tried to satisfy
    /// locally and couldn't (the fabricated key wasn't one of its own
    /// clients) — forwarded here in case *this* replica owns it
    /// (`docs/DESIGN.md` § Cancels). Elef-internal only, never sent by a
    /// real postgres client. The receiving replica must look this up
    /// locally and either execute it or drop it — never forward it again,
    /// which is what keeps the broadcast loop-free.
    ForwardedCancelRequest {
        /// The fabricated backend process ID to cancel.
        pid: i32,
        /// The fabricated secret key that authorizes the cancel.
        key: i32,
    },
}

impl StartupPacket {
    /// Parses the payload of an untagged startup-phase packet (i.e. the
    /// bytes after the length field, as produced by
    /// [`crate::frame::Decoder::decode_untagged`]).
    ///
    /// # Errors
    ///
    /// Returns an error if the payload is truncated, has an unsupported
    /// protocol version, or its parameter section is malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), parse_startup_body)
    }

    /// Encodes this packet back to its untagged, length-prefixed wire
    /// form.
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        match self {
            Self::Startup { protocol, params } => encode_startup(*protocol, params),
            Self::SslRequest => encode_ssl_request(),
            Self::GssEncRequest => encode_gssenc_request(),
            Self::CancelRequest { pid, key } => encode_cancel_request(*pid, *key),
            Self::ForwardedCancelRequest { pid, key } => {
                encode_forwarded_cancel_request(*pid, *key)
            }
        }
    }
}

/// A single `name`/`value` startup parameter pair — fails (recoverably,
/// so `many0` treats it as end-of-list) on the zero byte that terminates
/// the parameter section.
fn param_pair(input: &[u8]) -> IResult<&[u8], (String, String), ProtoError> {
    if input.first() == Some(&0) {
        return Err(nom::Err::Error(ProtoError::Malformed(
            "expected a parameter pair, found the list terminator",
        )));
    }
    let (input, name) = cstr_string(input)?;
    let (input, value) = cstr_string(input)?;
    Ok((input, (name, value)))
}

/// Zero or more parameter pairs, followed by the zero byte that
/// terminates them.
fn params_list(input: &[u8]) -> IResult<&[u8], Vec<(String, String)>, ProtoError> {
    use nom::Parser as _;
    let (input, params) = nom::multi::many0(param_pair).parse(input)?;
    let (input, _) = nom::bytes::complete::tag(&[0u8][..]).parse(input)?;
    Ok((input, params))
}

/// The body of an untagged startup-phase packet, dispatched on the
/// leading `Int32` code (a real protocol version, or one of the
/// special-cased request codes).
fn parse_startup_body(input: &[u8]) -> IResult<&[u8], StartupPacket, ProtoError> {
    let (input, code) = be_i32(input)?;
    match code {
        SSL_REQUEST_CODE => Ok((input, StartupPacket::SslRequest)),
        GSSENC_REQUEST_CODE => Ok((input, StartupPacket::GssEncRequest)),
        CANCEL_REQUEST_CODE => {
            let (input, pid) = be_i32(input)?;
            let (input, key) = be_i32(input)?;
            Ok((input, StartupPacket::CancelRequest { pid, key }))
        }
        FORWARDED_CANCEL_REQUEST_CODE => {
            let (input, pid) = be_i32(input)?;
            let (input, key) = be_i32(input)?;
            Ok((input, StartupPacket::ForwardedCancelRequest { pid, key }))
        }
        _ => {
            #[allow(
                clippy::cast_sign_loss,
                reason = "protocol version halves are transmitted as unsigned 16-bit fields"
            )]
            let major = ((code >> 16) & 0xFFFF) as u16;
            #[allow(
                clippy::cast_sign_loss,
                reason = "protocol version halves are transmitted as unsigned 16-bit fields"
            )]
            let minor = (code & 0xFFFF) as u16;
            let (input, params) = params_list(input)?;
            Ok((
                input,
                StartupPacket::Startup {
                    protocol: (major, minor),
                    params,
                },
            ))
        }
    }
}

/// Builds a `StartupMessage` for dialing a postgres server.
#[must_use]
pub fn encode_startup(protocol: (u16, u16), params: &[(String, String)]) -> BytesMut {
    build_untagged(|buf| {
        let (major, minor) = protocol;
        buf.put_i32((i32::from(major) << 16) | i32::from(minor));
        for (name, value) in params {
            put_cstr(buf, name);
            put_cstr(buf, value);
        }
        buf.put_u8(0);
    })
}

/// Builds an `SSLRequest` packet.
#[must_use]
pub fn encode_ssl_request() -> BytesMut {
    build_untagged(|buf| buf.put_i32(SSL_REQUEST_CODE))
}

/// Builds a `GSSENCRequest` packet.
#[must_use]
pub fn encode_gssenc_request() -> BytesMut {
    build_untagged(|buf| buf.put_i32(GSSENC_REQUEST_CODE))
}

/// Builds a `CancelRequest` packet.
#[must_use]
pub fn encode_cancel_request(pid: i32, key: i32) -> BytesMut {
    build_untagged(|buf| {
        buf.put_i32(CANCEL_REQUEST_CODE);
        buf.put_i32(pid);
        buf.put_i32(key);
    })
}

/// Builds a `ForwardedCancelRequest` packet (elef-internal — see
/// [`StartupPacket::ForwardedCancelRequest`]).
#[must_use]
pub fn encode_forwarded_cancel_request(pid: i32, key: i32) -> BytesMut {
    build_untagged(|buf| {
        buf.put_i32(FORWARDED_CANCEL_REQUEST_CODE);
        buf.put_i32(pid);
        buf.put_i32(key);
    })
}

/// The outcome of sniffing the first bytes of a new connection, before any
/// framing has been established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniff {
    /// The first byte is `0x16` (TLS record type `handshake`): this looks
    /// like a direct TLS `ClientHello` (pg17+ direct-SSL negotiation),
    /// not a postgres startup packet at all.
    TlsClientHello,
    /// This is an `SSLRequest` packet.
    SslRequest,
    /// This is a `GSSENCRequest` packet.
    GssEncRequest,
    /// This is a `CancelRequest` packet.
    CancelRequest,
    /// This is a `ForwardedCancelRequest` packet (elef-internal — see
    /// [`StartupPacket::ForwardedCancelRequest`]).
    ForwardedCancelRequest,
    /// This is a plain `StartupMessage`.
    Startup,
    /// Not enough bytes were provided yet to make a determination; the
    /// caller should read more and sniff again.
    NeedMoreData,
}

/// Classifies the first bytes of a new connection without consuming them.
///
/// Distinguishing `SSLRequest`/`GSSENCRequest`/`CancelRequest`/
/// `ForwardedCancelRequest`/plain `Startup` requires seeing the first 8
/// bytes (length + code); a direct TLS `ClientHello` is recognized from its
/// first byte alone.
#[must_use]
pub fn sniff(buf: &[u8]) -> Sniff {
    let Some(&first) = buf.first() else {
        return Sniff::NeedMoreData;
    };
    if first == 0x16 {
        return Sniff::TlsClientHello;
    }
    if buf.len() < 8 {
        return Sniff::NeedMoreData;
    }
    let code = i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    match code {
        SSL_REQUEST_CODE => Sniff::SslRequest,
        GSSENC_REQUEST_CODE => Sniff::GssEncRequest,
        CANCEL_REQUEST_CODE => Sniff::CancelRequest,
        FORWARDED_CANCEL_REQUEST_CODE => Sniff::ForwardedCancelRequest,
        _ => Sniff::Startup,
    }
}

/// A `NegotiateProtocolVersion` backend message: sent when the server
/// doesn't support the requested minor protocol version, or doesn't
/// recognize one or more requested startup parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiateProtocolVersion {
    /// The newest minor protocol version supported by the server (for the
    /// major version the client requested).
    pub newest_minor: i32,
    /// Names of startup parameters the client sent that the server did
    /// not recognize.
    pub unrecognized_options: Vec<String>,
}

impl NegotiateProtocolVersion {
    /// Parses the payload of a `NegotiateProtocolVersion` message (tag
    /// `b'v'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the payload is truncated or malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            use nom::Parser as _;
            let (input, newest_minor) = be_i32(input)?;
            let (input, unrecognized_options) =
                nom::multi::length_count(nonneg_i32, cstr_string).parse(input)?;
            Ok((
                input,
                Self {
                    newest_minor,
                    unrecognized_options,
                },
            ))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'v'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        crate::util::build_message(b'v', |buf| {
            buf.put_i32(self.newest_minor);
            #[allow(
                clippy::cast_possible_wrap,
                clippy::cast_possible_truncation,
                reason = "option list length is bounded by realistic startup packets"
            )]
            buf.put_i32(self.unrecognized_options.len() as i32);
            for opt in &self.unrecognized_options {
                put_cstr(buf, opt);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use bytes::Buf;

    use super::*;

    #[test]
    fn parses_documented_startup_message() {
        // StartupMessage layout per postgres docs: Int32 length, Int32
        // protocol version (3.0 = 196608), then repeated
        // CString-name/CString-value pairs, terminated by a zero byte.
        let mut body = BytesMut::new();
        body.put_i32(196_608); // 3 << 16 | 0
        put_cstr(&mut body, "user");
        put_cstr(&mut body, "carter");
        put_cstr(&mut body, "database");
        put_cstr(&mut body, "elef");
        body.put_u8(0);

        let parsed = StartupPacket::parse(body.freeze()).unwrap();
        assert_eq!(
            parsed,
            StartupPacket::Startup {
                protocol: (3, 0),
                params: vec![
                    ("user".into(), "carter".into()),
                    ("database".into(), "elef".into()),
                ],
            }
        );
    }

    #[test]
    fn startup_roundtrips_through_encode() {
        let original = StartupPacket::Startup {
            protocol: (3, 0),
            params: vec![
                ("user".into(), "carter".into()),
                ("application_name".into(), "psql".into()),
            ],
        };
        let mut wire = original.encode();
        // strip the length prefix the way decode_untagged would.
        wire.advance(4);
        let reparsed = StartupPacket::parse(wire.freeze()).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn parses_ssl_request() {
        let mut body = BytesMut::new();
        body.put_i32(SSL_REQUEST_CODE);
        assert_eq!(
            StartupPacket::parse(body.freeze()).unwrap(),
            StartupPacket::SslRequest
        );
    }

    #[test]
    fn parses_gssenc_request() {
        let mut body = BytesMut::new();
        body.put_i32(GSSENC_REQUEST_CODE);
        assert_eq!(
            StartupPacket::parse(body.freeze()).unwrap(),
            StartupPacket::GssEncRequest
        );
    }

    #[test]
    fn parses_cancel_request() {
        let mut body = BytesMut::new();
        body.put_i32(CANCEL_REQUEST_CODE);
        body.put_i32(4242);
        body.put_i32(99_999);
        assert_eq!(
            StartupPacket::parse(body.freeze()).unwrap(),
            StartupPacket::CancelRequest {
                pid: 4242,
                key: 99_999,
            }
        );
    }

    #[test]
    fn parses_forwarded_cancel_request() {
        let mut body = BytesMut::new();
        body.put_i32(FORWARDED_CANCEL_REQUEST_CODE);
        body.put_i32(4242);
        body.put_i32(99_999);
        assert_eq!(
            StartupPacket::parse(body.freeze()).unwrap(),
            StartupPacket::ForwardedCancelRequest {
                pid: 4242,
                key: 99_999,
            }
        );
    }

    #[test]
    fn forwarded_cancel_request_roundtrips_through_encode() {
        let original = StartupPacket::ForwardedCancelRequest { pid: 123, key: 456 };
        let mut wire = original.encode();
        wire.advance(4);
        let reparsed = StartupPacket::parse(wire.freeze()).unwrap();
        assert_eq!(original, reparsed);
    }

    #[test]
    fn forwarded_cancel_request_code_never_collides_with_reserved_codes() {
        // docs/DESIGN.md § Cancels: the forwarded-marker code must never be
        // mistaken for CancelRequest/SSLRequest/GSSENCRequest.
        assert_ne!(FORWARDED_CANCEL_REQUEST_CODE, CANCEL_REQUEST_CODE);
        assert_ne!(FORWARDED_CANCEL_REQUEST_CODE, SSL_REQUEST_CODE);
        assert_ne!(FORWARDED_CANCEL_REQUEST_CODE, GSSENC_REQUEST_CODE);
    }

    #[test]
    fn unterminated_params_is_malformed() {
        let mut body = BytesMut::new();
        body.put_i32(196_608);
        put_cstr(&mut body, "user");
        put_cstr(&mut body, "carter");
        // no trailing zero byte
        assert!(StartupPacket::parse(body.freeze()).is_err());
    }

    #[test]
    fn sniff_empty_buffer_needs_more_data() {
        assert_eq!(sniff(&[]), Sniff::NeedMoreData);
    }

    #[test]
    fn sniff_one_byte_tls() {
        assert_eq!(sniff(&[0x16]), Sniff::TlsClientHello);
    }

    #[test]
    fn sniff_one_byte_non_tls_needs_more_data() {
        assert_eq!(sniff(&[0x00]), Sniff::NeedMoreData);
    }

    #[test]
    fn sniff_seven_bytes_needs_more_data() {
        assert_eq!(sniff(&[0, 0, 0, 8, 0, 0, 0]), Sniff::NeedMoreData);
    }

    #[test]
    fn sniff_exactly_eight_bytes_ssl_request() {
        let mut buf = BytesMut::new();
        buf.put_i32(8);
        buf.put_i32(SSL_REQUEST_CODE);
        assert_eq!(sniff(&buf), Sniff::SslRequest);
    }

    #[test]
    fn sniff_exactly_eight_bytes_cancel_request() {
        let mut buf = BytesMut::new();
        buf.put_i32(16);
        buf.put_i32(CANCEL_REQUEST_CODE);
        assert_eq!(sniff(&buf), Sniff::CancelRequest);
    }

    #[test]
    fn sniff_exactly_eight_bytes_forwarded_cancel_request() {
        let mut buf = BytesMut::new();
        buf.put_i32(16);
        buf.put_i32(FORWARDED_CANCEL_REQUEST_CODE);
        assert_eq!(sniff(&buf), Sniff::ForwardedCancelRequest);
    }

    #[test]
    fn sniff_exactly_eight_bytes_gssenc_request() {
        let mut buf = BytesMut::new();
        buf.put_i32(8);
        buf.put_i32(GSSENC_REQUEST_CODE);
        assert_eq!(sniff(&buf), Sniff::GssEncRequest);
    }

    #[test]
    fn sniff_plain_startup() {
        let mut buf = BytesMut::new();
        buf.put_i32(196_608 + 100); // arbitrary length
        buf.put_i32(196_608);
        assert_eq!(sniff(&buf), Sniff::Startup);
    }

    #[test]
    fn negotiate_protocol_version_roundtrip() {
        let msg = NegotiateProtocolVersion {
            newest_minor: 0,
            unrecognized_options: vec!["_pq_.foo".into(), "_pq_.bar".into()],
        };
        let mut wire = msg.encode();
        assert_eq!(wire[0], b'v');
        wire.advance(5); // tag + length
        let reparsed = NegotiateProtocolVersion::parse(wire.freeze()).unwrap();
        assert_eq!(msg, reparsed);
    }

    #[test]
    fn negotiate_protocol_version_no_unrecognized_options() {
        let msg = NegotiateProtocolVersion {
            newest_minor: 2,
            unrecognized_options: vec![],
        };
        let mut wire = msg.encode();
        wire.advance(5);
        assert_eq!(NegotiateProtocolVersion::parse(wire.freeze()).unwrap(), msg);
    }
}
