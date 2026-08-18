//! Backend (server → client) messages that elef parses deeply.
//!
//! Anything not covered here stays an opaque [`Frame`] and is relayed
//! byte-for-byte.

use bytes::{BufMut, Bytes, BytesMut};
use nom::IResult;
use nom::number::complete::{be_i16, be_i32, u8 as nom_u8};

use crate::error::ProtoError;
use crate::frame::Frame;
use crate::startup::NegotiateProtocolVersion;
use crate::util::{build_message, cstr_string, nonneg_i16, owned_slice, put_cstr, run_all};

// Authentication sub-codes, sent as the first Int32 of an
// `AuthenticationXXX` (tag `R`) message.
const AUTH_OK: i32 = 0;
#[allow(
    dead_code,
    reason = "documented for readers; matched implicitly by Authentication::parse's fallback arm"
)]
const AUTH_KERBEROS_V5: i32 = 2;
const AUTH_CLEARTEXT_PASSWORD: i32 = 3;
const AUTH_MD5_PASSWORD: i32 = 5;
#[allow(
    dead_code,
    reason = "documented for readers; matched implicitly by Authentication::parse's fallback arm"
)]
const AUTH_SCM_CREDENTIAL: i32 = 6;
#[allow(
    dead_code,
    reason = "documented for readers; matched implicitly by Authentication::parse's fallback arm"
)]
const AUTH_GSS: i32 = 7;
#[allow(
    dead_code,
    reason = "documented for readers; matched implicitly by Authentication::parse's fallback arm"
)]
const AUTH_GSS_CONTINUE: i32 = 8;
#[allow(
    dead_code,
    reason = "documented for readers; matched implicitly by Authentication::parse's fallback arm"
)]
const AUTH_SSPI: i32 = 9;
const AUTH_SASL: i32 = 10;
const AUTH_SASL_CONTINUE: i32 = 11;
const AUTH_SASL_FINAL: i32 = 12;

/// The `AuthenticationXXX` family of backend messages (all share tag
/// `b'R'`, discriminated by a leading `Int32` sub-code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authentication {
    /// Authentication succeeded (`AuthenticationOk`).
    Ok,
    /// The server wants a cleartext password (`AuthenticationCleartextPassword`).
    CleartextPassword,
    /// The server wants an MD5-hashed password, salted with `salt`
    /// (`AuthenticationMD5Password`).
    Md5Password {
        /// The 4-byte salt to combine with the MD5-hashed
        /// `password || username`.
        salt: [u8; 4],
    },
    /// The server offers a choice of SASL mechanisms
    /// (`AuthenticationSASL`).
    Sasl {
        /// The offered SASL mechanism names, e.g. `SCRAM-SHA-256`.
        mechanisms: Vec<String>,
    },
    /// A SASL challenge (`AuthenticationSASLContinue`).
    SaslContinue {
        /// Opaque mechanism-specific challenge data.
        data: Bytes,
    },
    /// The final SASL exchange message (`AuthenticationSASLFinal`).
    SaslFinal {
        /// Opaque mechanism-specific outcome data.
        data: Bytes,
    },
    /// A recognized but unhandled authentication sub-message (Kerberos,
    /// SCM credential, GSS, GSS continue, or SSPI) — elef never needs to
    /// act on these, but keeps the raw sub-code and remaining data rather
    /// than failing to parse.
    Other {
        /// The Int32 sub-code identifying the authentication type.
        code: i32,
        /// Any remaining payload bytes after the sub-code.
        data: Bytes,
    },
}

/// A single SASL mechanism name — fails (recoverably, so `many0` treats
/// it as end-of-list) on the zero byte that terminates the list.
fn sasl_mechanism(input: &[u8]) -> IResult<&[u8], String, ProtoError> {
    if input.first() == Some(&0) {
        return Err(nom::Err::Error(ProtoError::Malformed(
            "expected a SASL mechanism name, found the list terminator",
        )));
    }
    cstr_string(input)
}

/// Zero or more SASL mechanism names, followed by the zero byte that
/// terminates them.
fn sasl_mechanism_list(input: &[u8]) -> IResult<&[u8], Vec<String>, ProtoError> {
    use nom::Parser as _;
    let (input, mechanisms) = nom::multi::many0(sasl_mechanism).parse(input)?;
    let (input, _) = nom::bytes::complete::tag(&[0u8][..]).parse(input)?;
    Ok((input, mechanisms))
}

impl Authentication {
    /// Parses the payload of an `AuthenticationXXX` message (tag `b'R'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the payload is truncated or a fixed-size field
    /// (like the MD5 salt) is short.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        use nom::Parser as _;
        run_all(payload.as_ref(), |input| {
            let (input, code) = be_i32(input)?;
            match code {
                AUTH_OK => Ok((input, Self::Ok)),
                AUTH_CLEARTEXT_PASSWORD => Ok((input, Self::CleartextPassword)),
                AUTH_MD5_PASSWORD => {
                    let (input, raw) = nom::bytes::complete::take(4usize).parse(input)?;
                    let mut salt = [0u8; 4];
                    salt.copy_from_slice(raw);
                    Ok((input, Self::Md5Password { salt }))
                }
                AUTH_SASL => {
                    let (input, mechanisms) = sasl_mechanism_list(input)?;
                    Ok((input, Self::Sasl { mechanisms }))
                }
                AUTH_SASL_CONTINUE => {
                    let (input, data) = nom::combinator::rest(input)?;
                    Ok((
                        input,
                        Self::SaslContinue {
                            data: owned_slice(&payload, data),
                        },
                    ))
                }
                AUTH_SASL_FINAL => {
                    let (input, data) = nom::combinator::rest(input)?;
                    Ok((
                        input,
                        Self::SaslFinal {
                            data: owned_slice(&payload, data),
                        },
                    ))
                }
                // Kerberos/SCM/GSS/GSSContinue/SSPI (see the AUTH_*
                // consts above), and anything else future postgres
                // versions might send: kept opaque rather than rejected.
                _ => {
                    let (input, data) = nom::combinator::rest(input)?;
                    Ok((
                        input,
                        Self::Other {
                            code,
                            data: owned_slice(&payload, data),
                        },
                    ))
                }
            }
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'R'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'R', |buf| match self {
            Self::Ok => buf.put_i32(AUTH_OK),
            Self::CleartextPassword => buf.put_i32(AUTH_CLEARTEXT_PASSWORD),
            Self::Md5Password { salt } => {
                buf.put_i32(AUTH_MD5_PASSWORD);
                buf.put_slice(salt);
            }
            Self::Sasl { mechanisms } => {
                buf.put_i32(AUTH_SASL);
                for mech in mechanisms {
                    put_cstr(buf, mech);
                }
                buf.put_u8(0);
            }
            Self::SaslContinue { data } => {
                buf.put_i32(AUTH_SASL_CONTINUE);
                buf.put_slice(data);
            }
            Self::SaslFinal { data } => {
                buf.put_i32(AUTH_SASL_FINAL);
                buf.put_slice(data);
            }
            Self::Other { code, data } => {
                buf.put_i32(*code);
                buf.put_slice(data);
            }
        })
    }
}

/// The transaction status byte carried by `ReadyForQuery`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxnStatus {
    /// `I`: idle, not in a transaction block.
    Idle,
    /// `T`: in a transaction block.
    InTransaction,
    /// `E`: in a failed transaction block (queries will be rejected until
    /// the block ends).
    Failed,
}

impl TxnStatus {
    fn from_byte(b: u8) -> Result<Self, ProtoError> {
        match b {
            b'I' => Ok(Self::Idle),
            b'T' => Ok(Self::InTransaction),
            b'E' => Ok(Self::Failed),
            _ => Err(ProtoError::Malformed("unknown ReadyForQuery status byte")),
        }
    }

    fn to_byte(self) -> u8 {
        match self {
            Self::Idle => b'I',
            Self::InTransaction => b'T',
            Self::Failed => b'E',
        }
    }
}

/// `BackendKeyData`: the process ID and secret key a server hands out for
/// later cancellation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendKeyData {
    /// The backend process ID.
    pub pid: i32,
    /// The cancellation secret key.
    pub key: i32,
}

impl BackendKeyData {
    /// Parses the payload of a `BackendKeyData` message (tag `b'K'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the payload is truncated.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, pid) = be_i32(input)?;
            let (input, key) = be_i32(input)?;
            Ok((input, Self { pid, key }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'K'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'K', |buf| {
            buf.put_i32(self.pid);
            buf.put_i32(self.key);
        })
    }
}

/// `ParameterStatus`: a run-time parameter (GUC) report from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterStatus {
    /// The GUC name, e.g. `client_encoding`.
    pub name: String,
    /// The current value.
    pub value: String,
}

impl ParameterStatus {
    /// Parses the payload of a `ParameterStatus` message (tag `b'S'`).
    ///
    /// # Errors
    ///
    /// Returns an error if either C-string field is unterminated or not
    /// valid UTF-8.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, name) = cstr_string(input)?;
            let (input, value) = cstr_string(input)?;
            Ok((input, Self { name, value }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'S'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'S', |buf| {
            put_cstr(buf, &self.name);
            put_cstr(buf, &self.value);
        })
    }
}

/// `ReadyForQuery`: the server is ready for a new query, in the given
/// transaction state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyForQuery {
    /// Current transaction status.
    pub status: TxnStatus,
}

impl ReadyForQuery {
    /// Parses the payload of a `ReadyForQuery` message (tag `b'Z'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the payload is empty or the status byte is not
    /// one of `I`/`T`/`E`.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, byte) = nom_u8(input)?;
            let status = TxnStatus::from_byte(byte).map_err(nom::Err::Error)?;
            Ok((input, Self { status }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'Z'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'Z', |buf| buf.put_u8(self.status.to_byte()))
    }
}

/// A single `(field code, value)` pair from an error/notice field map —
/// fails (recoverably, so `many0` treats it as end-of-list) on the zero
/// byte that terminates the field list.
fn error_field(input: &[u8]) -> IResult<&[u8], (u8, String), ProtoError> {
    if input.first() == Some(&0) {
        return Err(nom::Err::Error(ProtoError::Malformed(
            "expected an error field, found the list terminator",
        )));
    }
    let (input, code) = nom_u8(input)?;
    let (input, value) = cstr_string(input)?;
    Ok((input, (code, value)))
}

/// The parsed field map of an `ErrorResponse` or `NoticeResponse` message.
///
/// Every field is kept, in the order the server sent them, so that
/// uncommon fields (detail, hint, position, ...) survive relaying even
/// though only severity/code/message get dedicated accessors.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErrorFields {
    /// `(field code, value)` pairs in wire order. Common codes: `S`
    /// severity, `V` severity (non-localized), `C` SQLSTATE code, `M`
    /// message.
    pub fields: Vec<(u8, String)>,
}

impl ErrorFields {
    /// Builds a minimal field set with just severity, SQLSTATE code, and
    /// message — the common case for elef-originated errors.
    #[must_use]
    pub fn minimal(severity: &str, code: &str, message: &str) -> Self {
        Self {
            fields: vec![
                (b'S', severity.to_string()),
                (b'V', severity.to_string()),
                (b'C', code.to_string()),
                (b'M', message.to_string()),
            ],
        }
    }

    fn field(&self, code: u8) -> Option<&str> {
        self.fields
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| v.as_str())
    }

    /// The localized severity (field `S`), e.g. `ERROR`.
    #[must_use]
    pub fn severity(&self) -> Option<&str> {
        self.field(b'S')
    }

    /// The SQLSTATE error code (field `C`).
    #[must_use]
    pub fn code(&self) -> Option<&str> {
        self.field(b'C')
    }

    /// The primary human-readable message (field `M`).
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.field(b'M')
    }

    fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            use nom::Parser as _;
            let (input, fields) = nom::multi::many0(error_field).parse(input)?;
            let (input, _) = nom::bytes::complete::tag(&[0u8][..]).parse(input)?;
            Ok((input, Self { fields }))
        })
    }

    fn encode_fields(&self, buf: &mut BytesMut) {
        for (code, value) in &self.fields {
            buf.put_u8(*code);
            put_cstr(buf, value);
        }
        buf.put_u8(0);
    }
}

/// Parses the payload of an `ErrorResponse` message (tag `b'E'`).
///
/// # Errors
///
/// Returns an error if the field list is truncated or unterminated.
pub fn parse_error_response(payload: Bytes) -> Result<ErrorFields, ProtoError> {
    ErrorFields::parse(payload)
}

/// Parses the payload of a `NoticeResponse` message (tag `b'N'`).
///
/// # Errors
///
/// Returns an error if the field list is truncated or unterminated.
pub fn parse_notice_response(payload: Bytes) -> Result<ErrorFields, ProtoError> {
    ErrorFields::parse(payload)
}

/// Encodes an `ErrorResponse` message (tag `b'E'`) from a field map.
#[must_use]
pub fn encode_error_response(fields: &ErrorFields) -> BytesMut {
    build_message(b'E', |buf| fields.encode_fields(buf))
}

/// Encodes a `NoticeResponse` message (tag `b'N'`) from a field map.
#[must_use]
pub fn encode_notice_response(fields: &ErrorFields) -> BytesMut {
    build_message(b'N', |buf| fields.encode_fields(buf))
}

/// `CommandComplete`: the result tag of a completed SQL command (e.g.
/// `SELECT 3`, `INSERT 0 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandComplete {
    /// The command tag string.
    pub tag: String,
}

impl CommandComplete {
    /// Parses the payload of a `CommandComplete` message (tag `b'C'`).
    ///
    /// # Errors
    ///
    /// Returns an error if the tag string is unterminated or not valid
    /// UTF-8.
    pub fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            let (input, tag) = cstr_string(input)?;
            Ok((input, Self { tag }))
        })
    }

    /// Encodes this message to its tagged wire form (tag `b'C'`).
    #[must_use]
    pub fn encode(&self) -> BytesMut {
        build_message(b'C', |buf| put_cstr(buf, &self.tag))
    }
}

/// The shared payload shape of `CopyInResponse`/`CopyOutResponse`/
/// `CopyBothResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyResponse {
    /// Overall copy format: `0` for textual, `1` for binary.
    pub format: i8,
    /// Per-column format codes (`0` text, `1` binary), one per column.
    pub column_formats: Vec<i16>,
}

impl CopyResponse {
    fn parse(payload: Bytes) -> Result<Self, ProtoError> {
        run_all(payload.as_ref(), |input| {
            use nom::Parser as _;
            let (input, format_byte) = nom_u8(input)?;
            #[allow(
                clippy::cast_possible_wrap,
                reason = "format byte is documented as a single signed/unsigned byte, value space is 0/1"
            )]
            let format = format_byte as i8;
            let (input, column_formats) =
                nom::multi::length_count(nonneg_i16, be_i16).parse(input)?;
            Ok((
                input,
                Self {
                    format,
                    column_formats,
                },
            ))
        })
    }

    fn encode_body(&self, buf: &mut BytesMut) {
        #[allow(
            clippy::cast_sign_loss,
            reason = "format is documented as 0 or 1, safe to reinterpret as unsigned byte"
        )]
        buf.put_u8(self.format as u8);
        #[allow(
            clippy::cast_possible_wrap,
            clippy::cast_possible_truncation,
            reason = "column counts are bounded by realistic row widths"
        )]
        buf.put_i16(self.column_formats.len() as i16);
        for fmt in &self.column_formats {
            buf.put_i16(*fmt);
        }
    }

    /// Encodes as a `CopyInResponse` message (tag `b'G'`).
    #[must_use]
    pub fn encode_copy_in(&self) -> BytesMut {
        build_message(b'G', |buf| self.encode_body(buf))
    }

    /// Encodes as a `CopyOutResponse` message (tag `b'H'`).
    #[must_use]
    pub fn encode_copy_out(&self) -> BytesMut {
        build_message(b'H', |buf| self.encode_body(buf))
    }

    /// Encodes as a `CopyBothResponse` message (tag `b'W'`).
    #[must_use]
    pub fn encode_copy_both(&self) -> BytesMut {
        build_message(b'W', |buf| self.encode_body(buf))
    }
}

/// A fully parsed backend message, or an opaque [`Frame`] for tags elef
/// does not deeply inspect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendMessage {
    /// `AuthenticationXXX` (tag `R`).
    Authentication(Authentication),
    /// `BackendKeyData` (tag `K`).
    BackendKeyData(BackendKeyData),
    /// `ParameterStatus` (tag `S`).
    ParameterStatus(ParameterStatus),
    /// `ReadyForQuery` (tag `Z`).
    ReadyForQuery(ReadyForQuery),
    /// `ErrorResponse` (tag `E`).
    ErrorResponse(ErrorFields),
    /// `NoticeResponse` (tag `N`).
    NoticeResponse(ErrorFields),
    /// `CommandComplete` (tag `C`).
    CommandComplete(CommandComplete),
    /// `EmptyQueryResponse` (tag `I`): the query string was empty.
    EmptyQueryResponse,
    /// `ParseComplete` (tag `1`).
    ParseComplete,
    /// `BindComplete` (tag `2`).
    BindComplete,
    /// `CloseComplete` (tag `3`).
    CloseComplete,
    /// `CopyInResponse` (tag `G`).
    CopyInResponse(CopyResponse),
    /// `CopyOutResponse` (tag `H`).
    CopyOutResponse(CopyResponse),
    /// `CopyBothResponse` (tag `W`).
    CopyBothResponse(CopyResponse),
    /// `CopyData` (tag `d`): a chunk of copy stream data.
    CopyData(Bytes),
    /// `CopyDone` (tag `c`).
    CopyDone,
    /// `NegotiateProtocolVersion` (tag `v`).
    NegotiateProtocolVersion(NegotiateProtocolVersion),
    /// A message elef does not deeply parse; carried opaquely for
    /// relaying.
    Unknown(Frame),
}

/// Parses a [`Frame`] into a typed [`BackendMessage`] where elef
/// recognizes the tag, or [`BackendMessage::Unknown`] otherwise.
///
/// # Errors
///
/// Returns an error if a recognized tag's payload is malformed.
pub fn parse_backend(frame: Frame) -> Result<BackendMessage, ProtoError> {
    let Frame { tag, payload } = frame;
    match tag {
        b'R' => Authentication::parse(payload).map(BackendMessage::Authentication),
        b'K' => BackendKeyData::parse(payload).map(BackendMessage::BackendKeyData),
        b'S' => ParameterStatus::parse(payload).map(BackendMessage::ParameterStatus),
        b'Z' => ReadyForQuery::parse(payload).map(BackendMessage::ReadyForQuery),
        b'E' => parse_error_response(payload).map(BackendMessage::ErrorResponse),
        b'N' => parse_notice_response(payload).map(BackendMessage::NoticeResponse),
        b'C' => CommandComplete::parse(payload).map(BackendMessage::CommandComplete),
        b'I' => Ok(BackendMessage::EmptyQueryResponse),
        b'1' => Ok(BackendMessage::ParseComplete),
        b'2' => Ok(BackendMessage::BindComplete),
        b'3' => Ok(BackendMessage::CloseComplete),
        b'G' => CopyResponse::parse(payload).map(BackendMessage::CopyInResponse),
        b'H' => CopyResponse::parse(payload).map(BackendMessage::CopyOutResponse),
        b'W' => CopyResponse::parse(payload).map(BackendMessage::CopyBothResponse),
        b'd' => Ok(BackendMessage::CopyData(payload)),
        b'c' => Ok(BackendMessage::CopyDone),
        b'v' => {
            NegotiateProtocolVersion::parse(payload).map(BackendMessage::NegotiateProtocolVersion)
        }
        _ => Ok(BackendMessage::Unknown(Frame { tag, payload })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Decoder;

    fn frame_for(tag: u8, payload: &[u8]) -> Frame {
        Frame::new(tag, Bytes::copy_from_slice(payload))
    }

    #[test]
    fn authentication_ok_roundtrip() {
        let msg = Authentication::Ok;
        let wire = msg.encode();
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(frame.tag, b'R');
        assert_eq!(Authentication::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn authentication_md5_password_golden_bytes() {
        // AuthenticationMD5Password per docs: Byte1('R'), Int32(12),
        // Int32(5), Byte4(salt).
        let mut wire = BytesMut::new();
        wire.put_u8(b'R');
        wire.put_i32(12);
        wire.put_i32(5);
        wire.put_slice(&[1, 2, 3, 4]);
        let frame = Decoder::default().decode(&mut wire).unwrap().unwrap();
        assert_eq!(
            Authentication::parse(frame.payload).unwrap(),
            Authentication::Md5Password { salt: [1, 2, 3, 4] }
        );
    }

    #[test]
    fn authentication_sasl_roundtrip() {
        let msg = Authentication::Sasl {
            mechanisms: vec!["SCRAM-SHA-256".into(), "SCRAM-SHA-256-PLUS".into()],
        };
        let wire = msg.encode();
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(Authentication::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn authentication_sasl_continue_and_final_roundtrip() {
        let cont = Authentication::SaslContinue {
            data: Bytes::from_static(b"r=abc,s=def,i=4096"),
        };
        let wire = cont.encode();
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(Authentication::parse(frame.payload).unwrap(), cont);

        let fin = Authentication::SaslFinal {
            data: Bytes::from_static(b"v=signature"),
        };
        let wire = fin.encode();
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(Authentication::parse(frame.payload).unwrap(), fin);
    }

    #[test]
    fn backend_key_data_golden_bytes() {
        // Byte1('K'), Int32(12), Int32(pid), Int32(key).
        let mut wire = BytesMut::new();
        wire.put_u8(b'K');
        wire.put_i32(12);
        wire.put_i32(1234);
        wire.put_i32(5678);
        let frame = Decoder::default().decode(&mut wire).unwrap().unwrap();
        assert_eq!(
            BackendKeyData::parse(frame.payload).unwrap(),
            BackendKeyData {
                pid: 1234,
                key: 5678
            }
        );
    }

    #[test]
    fn parameter_status_roundtrip() {
        let msg = ParameterStatus {
            name: "client_encoding".into(),
            value: "UTF8".into(),
        };
        let wire = msg.encode();
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(ParameterStatus::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn ready_for_query_all_statuses_roundtrip() {
        for status in [TxnStatus::Idle, TxnStatus::InTransaction, TxnStatus::Failed] {
            let msg = ReadyForQuery { status };
            let wire = msg.encode();
            let frame = Decoder::default()
                .decode(&mut wire.clone())
                .unwrap()
                .unwrap();
            assert_eq!(frame.tag, b'Z');
            assert_eq!(ReadyForQuery::parse(frame.payload).unwrap(), msg);
        }
    }

    #[test]
    fn error_response_field_format_golden_bytes() {
        // Documented layout: Byte1('E'), Int32(len), repeated
        // (Byte1 code, String value), terminated by a zero byte.
        let mut body = BytesMut::new();
        body.put_u8(b'S');
        body.extend_from_slice(b"ERROR\0");
        body.put_u8(b'C');
        body.extend_from_slice(b"28P01\0");
        body.put_u8(b'M');
        body.extend_from_slice(b"password authentication failed\0");
        body.put_u8(0);

        let fields = parse_error_response(body.freeze()).unwrap();
        assert_eq!(fields.severity(), Some("ERROR"));
        assert_eq!(fields.code(), Some("28P01"));
        assert_eq!(fields.message(), Some("password authentication failed"));
    }

    #[test]
    fn error_response_minimal_roundtrip() {
        let fields = ErrorFields::minimal("FATAL", "28000", "invalid authorization");
        let wire = encode_error_response(&fields);
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(frame.tag, b'E');
        let reparsed = parse_error_response(frame.payload).unwrap();
        assert_eq!(reparsed.severity(), Some("FATAL"));
        assert_eq!(reparsed.code(), Some("28000"));
        assert_eq!(reparsed.message(), Some("invalid authorization"));
    }

    #[test]
    fn notice_response_roundtrip() {
        let fields = ErrorFields::minimal("NOTICE", "00000", "hello");
        let wire = encode_notice_response(&fields);
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(frame.tag, b'N');
        assert_eq!(parse_notice_response(frame.payload).unwrap(), fields);
    }

    #[test]
    fn command_complete_roundtrip() {
        let msg = CommandComplete {
            tag: "SELECT 3".into(),
        };
        let wire = msg.encode();
        let frame = Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap();
        assert_eq!(CommandComplete::parse(frame.payload).unwrap(), msg);
    }

    #[test]
    fn copy_responses_roundtrip() {
        let resp = CopyResponse {
            format: 0,
            column_formats: vec![0, 1, 0],
        };
        for (wire, tag) in [
            (resp.encode_copy_in(), b'G'),
            (resp.encode_copy_out(), b'H'),
            (resp.encode_copy_both(), b'W'),
        ] {
            let frame = Decoder::default()
                .decode(&mut wire.clone())
                .unwrap()
                .unwrap();
            assert_eq!(frame.tag, tag);
            assert_eq!(CopyResponse::parse(frame.payload).unwrap(), resp);
        }
    }

    #[test]
    fn parse_backend_dispatches_all_known_tags() {
        assert_eq!(
            parse_backend(frame_for(b'I', b"")).unwrap(),
            BackendMessage::EmptyQueryResponse
        );
        assert_eq!(
            parse_backend(frame_for(b'1', b"")).unwrap(),
            BackendMessage::ParseComplete
        );
        assert_eq!(
            parse_backend(frame_for(b'2', b"")).unwrap(),
            BackendMessage::BindComplete
        );
        assert_eq!(
            parse_backend(frame_for(b'3', b"")).unwrap(),
            BackendMessage::CloseComplete
        );
        assert_eq!(
            parse_backend(frame_for(b'c', b"")).unwrap(),
            BackendMessage::CopyDone
        );
        assert_eq!(
            parse_backend(frame_for(b'd', b"abc")).unwrap(),
            BackendMessage::CopyData(Bytes::from_static(b"abc"))
        );
    }

    #[test]
    fn parse_backend_unknown_tag_stays_opaque() {
        let frame = frame_for(b'?', b"whatever");
        let parsed = parse_backend(frame.clone()).unwrap();
        assert_eq!(parsed, BackendMessage::Unknown(frame));
    }

    #[test]
    fn malformed_never_panics() {
        // truncated ReadyForQuery
        assert!(parse_backend(frame_for(b'Z', b"")).is_err());
        // truncated BackendKeyData
        assert!(parse_backend(frame_for(b'K', &[0, 0])).is_err());
        // unterminated ParameterStatus
        assert!(parse_backend(frame_for(b'S', b"no_nul_here")).is_err());
        // truncated Authentication
        assert!(parse_backend(frame_for(b'R', &[])).is_err());
        // bad ReadyForQuery status byte
        assert!(parse_backend(frame_for(b'Z', b"X")).is_err());
    }
}
