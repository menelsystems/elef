//! Frontend (client → server) messages that elef parses deeply.
//!
//! Anything not covered here stays an opaque [`Frame`] and is relayed
//! byte-for-byte.
//!
//! Tag `b'p'` is shared by `PasswordMessage`, `SASLInitialResponse`,
//! `SASLResponse`, and `GSSResponse` — which one it actually is depends on
//! where the connection is in its auth exchange, not on anything in the
//! bytes themselves. [`parse_frontend`] always treats it as a
//! [`PasswordMessage`] (raw bytes); callers that know from auth state that
//! it's a SASL message should call [`parse_sasl_initial_response`] or
//! [`parse_sasl_response`] directly on the frame's payload instead.

use bytes::{BufMut, Bytes, BytesMut};
use nom::number::complete::{be_i16, be_i32, u8 as nom_u8};

use crate::error::ProtoError;
use crate::frame::Frame;
use crate::util::{build_message, cstr_string, owned_slice, put_cstr, run_all};

/// `Query`: a simple-query-protocol SQL string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The SQL text.
    pub sql: String,
}

impl Query {
    /// Parses the payload of a `Query` message (tag `b'Q'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the string is unterminated or not valid UTF-8.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, sql) = cstr_string(input)?;
            Ok((input, Self { sql }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'Q'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'Q', |buf| put_cstr(buf, &self.sql))
    }
}

/// `PasswordMessage` (tag `b'p'`): raw response bytes whose interpretation
/// (plaintext password, MD5 hash, or a SASL sub-message) depends on the
/// auth exchange state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordMessage {
    /// The raw payload bytes.
    pub data: Bytes,
}

impl PasswordMessage {
    /// Encodes this message to its tagged wire form (tag `b'p'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'p', |buf| buf.put_slice(&self.data))
    }
}

/// `SASLInitialResponse` (tag `b'p'`): the client's chosen mechanism and
/// its initial response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaslInitialResponse {
    /// The chosen SASL mechanism name.
    pub mechanism: String,
    /// The initial response data, or `None` if the client sent a length
    /// of `-1` (no initial response).
    pub data: Option<Bytes>,
}

/// Parses `payload` as a `SASLInitialResponse`. Only meaningful when the
/// caller knows (from auth state) that a `b'p'`-tagged frame is a SASL
/// initial response rather than a plain password.
///
/// # Errors
///
/// Returns an error if the payload is truncated or malformed.
pub fn parse_sasl_initial_response(payload: Bytes) -> Result<SaslInitialResponse, ProtoError> {
    run_all(payload.as_ref(), |input| {
        use nom::Parser as _;
        let (input, mechanism) = cstr_string(input)?;
        let (input, len) = be_i32(input)?;
        if len < 0 {
            return Ok((
                input,
                SaslInitialResponse {
                    mechanism,
                    data: None,
                },
            ));
        }
        let n = usize::try_from(len)
            .map_err(|_| nom::Err::Error(ProtoError::Malformed("SASL response length overflow")))?;
        let (input, raw) = nom::bytes::complete::take(n).parse(input)?;
        Ok((
            input,
            SaslInitialResponse {
                mechanism,
                data: Some(owned_slice(&payload, raw)),
            },
        ))
    })
}

impl SaslInitialResponse {
    /// Encodes this message to its tagged wire form (tag `b'p'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'p', |buf| {
            put_cstr(buf, &self.mechanism);
            match &self.data {
                Some(data) => {
                    #[allow(
                        clippy::cast_possible_wrap,
                        clippy::cast_possible_truncation,
                        reason = "SASL initial response data is bounded well under i32::MAX"
                    )]
                    buf.put_i32(data.len() as i32);
                    buf.put_slice(data);
                }
                None => buf.put_i32(-1),
            }
        })
    }
}

/// `SASLResponse` (tag `b'p'`): a subsequent SASL exchange message. Unlike
/// the initial response, this is just raw data with no mechanism name or
/// length prefix — the whole payload is the response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaslResponse {
    /// The raw SASL response data.
    pub data: Bytes,
}

/// Parses `payload` as a `SASLResponse`. Only meaningful when the caller
/// knows (from auth state) that a `b'p'`-tagged frame is a SASL response.
///
/// # Errors
///
/// This never fails — it is provided for symmetry with
/// [`parse_sasl_initial_response`] and to make the "infallible" case
/// explicit at call sites.
pub const fn parse_sasl_response(payload: Bytes) -> Result<SaslResponse, ProtoError> {
    Ok(SaslResponse { data: payload })
}

impl SaslResponse {
    /// Encodes this message to its tagged wire form (tag `b'p'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'p', |buf| buf.put_slice(&self.data))
    }
}

/// `Parse`: register a prepared statement.
///
/// The parameter type OID array is kept as a raw `tail` rather than
/// parsed element-by-element, so a `Parse` can be relayed (or rewritten
/// via [`Parse::renamed`]) without touching bytes elef doesn't need to
/// inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parse {
    /// The prepared statement name (empty string = the unnamed statement).
    pub name: String,
    /// The SQL text.
    pub query: String,
    /// The number of parameter type OIDs that follow in `tail`.
    pub param_type_count: i16,
    /// The raw parameter type OID array (`param_type_count` big-endian
    /// `Int32`s), unparsed.
    pub tail: Bytes,
}

impl Parse {
    /// Parses the payload of a `Parse` message (tag `b'P'`).
    ///
    /// # Errors
    ///
    /// Returns an error if a C-string field is malformed or the count
    /// field is truncated.
    #[allow(
        clippy::self_named_constructors,
        reason = "every parseable type in this crate exposes `parse` by convention"
    )]
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, name) = cstr_string(input)?;
            let (input, query) = cstr_string(input)?;
            let (input, param_type_count) = be_i16(input)?;
            let (input, tail) = nom::combinator::rest(input)?;
            Ok((
                input,
                Self {
                    name,
                    query,
                    param_type_count,
                    tail: owned_slice(&payload, tail),
                },
            ))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'P'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'P', |buf| {
            put_cstr(buf, &self.name);
            put_cstr(buf, &self.query);
            buf.put_i16(self.param_type_count);
            buf.put_slice(&self.tail);
        })
    }

    /// Rebuilds this `Parse` message with a different statement `name`,
    /// keeping the query text and the raw parameter-type tail
    /// byte-for-byte identical. This is the prepared-statement rename
    /// primitive elef uses to give client-chosen statement names
    /// server-side aliases.
    #[must_use]
    pub fn renamed(&self, name: &str) -> BytesMut {
        build_message(b'P', |buf| {
            put_cstr(buf, name);
            put_cstr(buf, &self.query);
            buf.put_i16(self.param_type_count);
            buf.put_slice(&self.tail);
        })
    }
}

/// `Bind`: bind parameter values to a prepared statement, creating a
/// portal.
///
/// Everything after the statement name (parameter format codes, values,
/// result format codes) is kept as a raw `tail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    /// The destination portal name (empty string = the unnamed portal).
    pub portal: String,
    /// The source prepared statement name.
    pub statement: String,
    /// The raw remainder: parameter format codes, parameter values, and
    /// result format codes, unparsed.
    pub tail: Bytes,
}

impl Bind {
    /// Parses the payload of a `Bind` message (tag `b'B'`).
    ///
    /// # Errors
    ///
    /// Returns an error if either leading C-string is malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, portal) = cstr_string(input)?;
            let (input, statement) = cstr_string(input)?;
            let (input, tail) = nom::combinator::rest(input)?;
            Ok((
                input,
                Self {
                    portal,
                    statement,
                    tail: owned_slice(&payload, tail),
                },
            ))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'B'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'B', |buf| {
            put_cstr(buf, &self.portal);
            put_cstr(buf, &self.statement);
            buf.put_slice(&self.tail);
        })
    }

    /// Rebuilds this `Bind` message with a different source `statement`
    /// name, keeping the portal name and the raw tail (format codes,
    /// parameter values, result format codes) byte-for-byte identical.
    #[must_use]
    pub fn renamed(&self, statement: &str) -> BytesMut {
        build_message(b'B', |buf| {
            put_cstr(buf, &self.portal);
            put_cstr(buf, statement);
            buf.put_slice(&self.tail);
        })
    }
}

/// Which kind of object a `Describe`/`Close` message targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    /// `S`: a prepared statement.
    Statement,
    /// `P`: a portal.
    Portal,
}

impl ObjectKind {
    const fn from_byte(b: u8) -> Result<Self, ProtoError> {
        match b {
            b'S' => Ok(Self::Statement),
            b'P' => Ok(Self::Portal),
            _ => Err(ProtoError::Malformed("unknown Describe/Close kind byte")),
        }
    }

    const fn to_byte(self) -> u8 {
        match self {
            Self::Statement => b'S',
            Self::Portal => b'P',
        }
    }
}

/// `Describe`: request the parameter/result metadata of a statement or
/// portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Describe {
    /// Whether `name` refers to a statement or a portal.
    pub kind: ObjectKind,
    /// The statement or portal name.
    pub name: String,
}

impl Describe {
    /// Parses the payload of a `Describe` message (tag `b'D'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the kind byte or name string is malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, byte) = nom_u8(input)?;
            let kind = ObjectKind::from_byte(byte).map_err(nom::Err::Error)?;
            let (input, name) = cstr_string(input)?;
            Ok((input, Self { kind, name }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'D'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'D', |buf| {
            buf.put_u8(self.kind.to_byte());
            put_cstr(buf, &self.name);
        })
    }
}

/// `Close`: close a prepared statement or portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Close {
    /// Whether `name` refers to a statement or a portal.
    pub kind: ObjectKind,
    /// The statement or portal name.
    pub name: String,
}

impl Close {
    /// Parses the payload of a `Close` message (tag `b'C'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the kind byte or name string is malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, byte) = nom_u8(input)?;
            let kind = ObjectKind::from_byte(byte).map_err(nom::Err::Error)?;
            let (input, name) = cstr_string(input)?;
            Ok((input, Self { kind, name }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'C'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'C', |buf| {
            buf.put_u8(self.kind.to_byte());
            put_cstr(buf, &self.name);
        })
    }
}

/// `Execute`: execute a portal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Execute {
    /// The portal name (empty string = the unnamed portal).
    pub portal: String,
    /// Maximum number of rows to return (`0` = no limit).
    pub max_rows: i32,
}

impl Execute {
    /// Parses the payload of an `Execute` message (tag `b'E'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the portal name or row-limit field is
    /// malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, portal) = cstr_string(input)?;
            let (input, max_rows) = be_i32(input)?;
            Ok((input, Self { portal, max_rows }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'E'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'E', |buf| {
            put_cstr(buf, &self.portal);
            buf.put_i32(self.max_rows);
        })
    }
}

/// `CopyFail`: the client is aborting a `COPY FROM STDIN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyFail {
    /// The client-supplied error message.
    pub message: String,
}

impl CopyFail {
    /// Parses the payload of a `CopyFail` message (tag `b'f'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the message string is malformed.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, message) = cstr_string(input)?;
            Ok((input, Self { message }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'f'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'f', |buf| put_cstr(buf, &self.message))
    }
}

/// A fully parsed frontend message, or an opaque [`Frame`] for tags elef
/// does not deeply inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrontendMessage {
    /// `Query` (tag `Q`).
    Query(Query),
    /// `Terminate` (tag `X`).
    Terminate,
    /// `PasswordMessage` (tag `p`) — see the module docs on tag `p`
    /// ambiguity.
    PasswordMessage(PasswordMessage),
    /// `Parse` (tag `P`).
    Parse(Parse),
    /// `Bind` (tag `B`).
    Bind(Bind),
    /// `Describe` (tag `D`).
    Describe(Describe),
    /// `Execute` (tag `E`).
    Execute(Execute),
    /// `Close` (tag `C`).
    Close(Close),
    /// `Sync` (tag `S`).
    Sync,
    /// `Flush` (tag `H`).
    Flush,
    /// `CopyData` (tag `d`): a chunk of copy stream data.
    CopyData(Bytes),
    /// `CopyDone` (tag `c`).
    CopyDone,
    /// `CopyFail` (tag `f`).
    CopyFail(CopyFail),
    /// A message elef does not deeply parse; carried opaquely for
    /// relaying.
    Unknown(Frame),
}

/// Parses a [`Frame`] into a typed [`FrontendMessage`] where elef
/// recognizes the tag, or [`FrontendMessage::Unknown`] otherwise.
///
/// # Errors
///
/// Returns an error if a recognized tag's payload is malformed.
pub fn parse_frontend(frame: Frame) -> Result<FrontendMessage, ProtoError> {
    let Frame { tag, payload } = frame;
    match tag {
        b'Q' => Query::parse(payload).map(FrontendMessage::Query),
        b'X' => Ok(FrontendMessage::Terminate),
        b'p' => Ok(FrontendMessage::PasswordMessage(PasswordMessage {
            data: payload,
        })),
        b'P' => Parse::parse(payload).map(FrontendMessage::Parse),
        b'B' => Bind::parse(payload).map(FrontendMessage::Bind),
        b'D' => Describe::parse(payload).map(FrontendMessage::Describe),
        b'E' => Execute::parse(payload).map(FrontendMessage::Execute),
        b'C' => Close::parse(payload).map(FrontendMessage::Close),
        b'S' => Ok(FrontendMessage::Sync),
        b'H' => Ok(FrontendMessage::Flush),
        b'd' => Ok(FrontendMessage::CopyData(payload)),
        b'c' => Ok(FrontendMessage::CopyDone),
        b'f' => CopyFail::parse(payload).map(FrontendMessage::CopyFail),
        _ => Ok(FrontendMessage::Unknown(Frame { tag, payload })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Decoder;

    fn frame_for(tag: u8, payload: &[u8]) -> Frame {
        Frame::new(tag, Bytes::copy_from_slice(payload))
    }

    fn decode(wire: &BytesMut) -> Frame {
        Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn query_roundtrip() {
        let msg = Query {
            sql: "SELECT 1".into(),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(frame.tag, b'Q');
        assert_eq!(Query::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn password_message_roundtrip() {
        let msg = PasswordMessage {
            data: Bytes::from_static(b"hunter2\0"),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(frame.tag, b'p');
        assert_eq!(frame.payload, msg.data);
    }

    #[test]
    fn sasl_initial_response_roundtrip_with_data() {
        let msg = SaslInitialResponse {
            mechanism: "SCRAM-SHA-256".into(),
            data: Some(Bytes::from_static(b"n,,n=,r=clientnonce")),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(parse_sasl_initial_response(frame.payload).unwrap(), msg);
    }

    #[test]
    fn sasl_initial_response_roundtrip_no_data() {
        let msg = SaslInitialResponse {
            mechanism: "SCRAM-SHA-256".into(),
            data: None,
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(parse_sasl_initial_response(frame.payload).unwrap(), msg);
    }

    #[test]
    fn sasl_response_roundtrip() {
        let msg = SaslResponse {
            data: Bytes::from_static(b"c=biws,r=clientnonceservernonce,p=proof"),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(parse_sasl_response(frame.payload).unwrap(), msg);
    }

    #[test]
    fn parse_message_roundtrip_and_rename() {
        let mut tail = BytesMut::new();
        tail.put_i32(23); // one param type OID (int4)
        let msg = Parse {
            name: "stmt1".into(),
            query: "SELECT $1::int4".into(),
            param_type_count: 1,
            tail: tail.freeze(),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        let reparsed = Parse::parse(frame.payload).unwrap();
        assert_eq!(reparsed, msg);

        // rename roundtrip: only the name changes, tail preserved
        // byte-for-byte.
        let renamed_wire = msg.renamed("ELEF_42");
        let renamed_frame = decode(&renamed_wire);
        let renamed = Parse::parse(renamed_frame.payload).unwrap();
        assert_eq!(renamed.name, "ELEF_42");
        assert_eq!(renamed.query, msg.query);
        assert_eq!(renamed.param_type_count, msg.param_type_count);
        assert_eq!(renamed.tail, msg.tail);
    }

    #[test]
    fn bind_message_roundtrip_and_rename() {
        let mut tail = BytesMut::new();
        tail.put_i16(0); // 0 param format codes
        tail.put_i16(1); // 1 param
        tail.put_i32(4); // param length
        tail.put_slice(&42i32.to_be_bytes());
        tail.put_i16(0); // 0 result format codes
        let msg = Bind {
            portal: String::new(),
            statement: "stmt1".into(),
            tail: tail.freeze(),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(Bind::parse(frame.payload).unwrap(), msg);

        let renamed_wire = msg.renamed("ELEF_7");
        let renamed_frame = decode(&renamed_wire);
        let renamed = Bind::parse(renamed_frame.payload).unwrap();
        assert_eq!(renamed.statement, "ELEF_7");
        assert_eq!(renamed.portal, msg.portal);
        assert_eq!(renamed.tail, msg.tail);
    }

    #[test]
    fn describe_and_close_roundtrip() {
        for kind in [ObjectKind::Statement, ObjectKind::Portal] {
            let d = Describe {
                kind,
                name: "stmt1".into(),
            };
            let wire = d.encode();
            let frame = decode(&wire);
            assert_eq!(frame.tag, b'D');
            assert_eq!(Describe::parse(frame.payload).unwrap(), d);

            let c = Close {
                kind,
                name: "portal1".into(),
            };
            let wire = c.encode();
            let frame = decode(&wire);
            assert_eq!(frame.tag, b'C');
            assert_eq!(Close::parse(frame.payload).unwrap(), c);
        }
    }

    #[test]
    fn execute_roundtrip() {
        let msg = Execute {
            portal: "p1".into(),
            max_rows: 100,
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(Execute::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn copy_fail_roundtrip() {
        let msg = CopyFail {
            message: "client aborted".into(),
        };
        let wire = msg.encode();
        let frame = decode(&wire);
        assert_eq!(CopyFail::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn parse_frontend_dispatches_no_payload_tags() {
        assert_eq!(
            parse_frontend(frame_for(b'X', b"")).unwrap(),
            FrontendMessage::Terminate
        );
        assert_eq!(
            parse_frontend(frame_for(b'S', b"")).unwrap(),
            FrontendMessage::Sync
        );
        assert_eq!(
            parse_frontend(frame_for(b'H', b"")).unwrap(),
            FrontendMessage::Flush
        );
        assert_eq!(
            parse_frontend(frame_for(b'c', b"")).unwrap(),
            FrontendMessage::CopyDone
        );
        assert_eq!(
            parse_frontend(frame_for(b'd', b"xyz")).unwrap(),
            FrontendMessage::CopyData(Bytes::from_static(b"xyz"))
        );
    }

    #[test]
    fn parse_frontend_unknown_tag_stays_opaque() {
        let frame = frame_for(b'?', b"whatever");
        assert_eq!(
            parse_frontend(frame.clone()).unwrap(),
            FrontendMessage::Unknown(frame)
        );
    }

    #[test]
    fn malformed_never_panics() {
        assert!(parse_frontend(frame_for(b'Q', b"no_nul")).is_err());
        assert!(parse_frontend(frame_for(b'D', &[b'X', 0])).is_err());
        assert!(parse_frontend(frame_for(b'E', b"portal")).is_err()); // missing max_rows
        assert!(parse_sasl_initial_response(Bytes::from_static(b"mech\0")).is_err()); // missing length
    }
}
