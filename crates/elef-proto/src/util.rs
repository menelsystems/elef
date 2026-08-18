//! Internal helpers shared by the parsers and encoders.
//!
//! Payload grammars are written with `nom`, parsing directly over `&[u8]`
//! slices of a message's payload (the frame length is already known, so
//! every parser here uses nom's `complete` combinators — an
//! `Incomplete` result from one of those is itself a protocol error, not
//! a signal to wait for more bytes). [`ProtoError`] implements nom's
//! error traits directly, so nom's own error types never appear in this
//! crate's public API: [`run_all`] is the single place a `nom::Err<_>`
//! gets collapsed into a plain `Result<_, ProtoError>`.
//!
//! Encoders remain hand-rolled `BytesMut` builders — see
//! [`build_message`]/[`build_untagged`]/[`put_cstr`].

use bytes::{BufMut, Bytes, BytesMut};
use nom::IResult;
use nom::error::{ErrorKind, ParseError};
use nom::number::complete::{be_i16, be_i32};

use crate::error::ProtoError;

impl ParseError<&[u8]> for ProtoError {
    fn from_error_kind(_input: &[u8], kind: ErrorKind) -> Self {
        match kind {
            // nom's `complete` combinators report running out of input,
            // and `all_consuming` reports leftover input, with the same
            // `Eof` kind — both are "the byte count didn't match what
            // the message layout promised".
            ErrorKind::Eof => Self::Truncated,
            _ => Self::Malformed("malformed message"),
        }
    }

    fn append(_input: &[u8], _kind: ErrorKind, other: Self) -> Self {
        other
    }
}

impl nom::error::FromExternalError<&[u8], std::str::Utf8Error> for ProtoError {
    fn from_external_error(_input: &[u8], _kind: ErrorKind, _err: std::str::Utf8Error) -> Self {
        Self::InvalidUtf8
    }
}

/// Runs a complete nom parser over `input`, requiring it to consume every
/// byte, and collapses nom's error/incomplete machinery into a plain
/// [`ProtoError`]. This is the boundary where nom types stop existing.
pub(crate) fn run_all<'a, O>(
    input: &'a [u8],
    mut parser: impl FnMut(&'a [u8]) -> IResult<&'a [u8], O, ProtoError>,
) -> Result<O, ProtoError> {
    match parser(input) {
        Ok(([], out)) => Ok(out),
        Ok(_) => Err(ProtoError::Malformed("trailing bytes after message")),
        Err(nom::Err::Error(e) | nom::Err::Failure(e)) => Err(e),
        // Every parser in this crate operates on a fully-buffered
        // payload; a real `Incomplete` here means the message was
        // shorter than its fixed layout requires.
        Err(nom::Err::Incomplete(_)) => Err(ProtoError::Truncated),
    }
}

/// Reads a null-terminated C-string, returning the bytes before the
/// terminator (not including it). The shared primitive every C-string
/// field in the protocol is built on.
pub(crate) fn cstr(input: &[u8]) -> IResult<&[u8], &[u8], ProtoError> {
    match memchr::memchr(0, input) {
        Some(pos) => Ok((&input[pos + 1..], &input[..pos])),
        None => Err(nom::Err::Error(ProtoError::UnterminatedString)),
    }
}

/// Reads a null-terminated C-string and validates it as UTF-8.
pub(crate) fn cstr_string(input: &[u8]) -> IResult<&[u8], String, ProtoError> {
    use nom::Parser as _;
    nom::combinator::map_res(cstr, |raw: &[u8]| {
        std::str::from_utf8(raw).map(str::to_string)
    })
    .parse(input)
}

/// Reads a non-negative `Int16` count field, as `usize`. Postgres counts
/// are wire-encoded as signed integers but are never legitimately
/// negative; a negative count is a protocol error.
pub(crate) fn nonneg_i16(input: &[u8]) -> IResult<&[u8], usize, ProtoError> {
    let (rest, n) = be_i16(input)?;
    let n = usize::try_from(n)
        .map_err(|_| nom::Err::Error(ProtoError::Malformed("negative count field")))?;
    Ok((rest, n))
}

/// Reads a non-negative `Int32` count field, as `usize`.
pub(crate) fn nonneg_i32(input: &[u8]) -> IResult<&[u8], usize, ProtoError> {
    let (rest, n) = be_i32(input)?;
    let n = usize::try_from(n)
        .map_err(|_| nom::Err::Error(ProtoError::Malformed("negative count field")))?;
    Ok((rest, n))
}

/// Recovers a zero-copy [`Bytes`] view corresponding to a `&[u8]`
/// sub-slice a nom parser returned from `owner`'s bytes (e.g. the
/// remainder from [`nom::combinator::rest`]).
///
/// # Panics
///
/// Panics if `sub` is not actually a sub-slice of `owner` (a
/// programming error — nom parsers here only ever narrow the slice they
/// were given).
pub(crate) fn owned_slice(owner: &Bytes, sub: &[u8]) -> Bytes {
    owner.slice_ref(sub)
}

pub(crate) fn put_cstr(buf: &mut BytesMut, s: &str) {
    buf.put_slice(s.as_bytes());
    buf.put_u8(0);
}

/// Builds a tagged message: `tag` byte, then an i32 length (covering the
/// length field itself plus the body), then whatever `body` writes.
pub(crate) fn build_message(tag: u8, body: impl FnOnce(&mut BytesMut)) -> BytesMut {
    let mut buf = BytesMut::new();
    buf.put_u8(tag);
    buf.put_i32(0); // placeholder, patched below
    let start = buf.len();
    body(&mut buf);
    let len = i32::try_from(buf.len() - start + 4).expect("message body exceeds i32 range");
    buf[1..5].copy_from_slice(&len.to_be_bytes());
    buf
}

/// Builds an untagged (startup-phase) message: an i32 length (covering
/// itself plus the body), then whatever `body` writes.
pub(crate) fn build_untagged(body: impl FnOnce(&mut BytesMut)) -> BytesMut {
    let mut buf = BytesMut::new();
    buf.put_i32(0); // placeholder, patched below
    body(&mut buf);
    let len = i32::try_from(buf.len()).expect("message body exceeds i32 range");
    buf[0..4].copy_from_slice(&len.to_be_bytes());
    buf
}
