//! A minimal text-format result-set builder.
//!
//! This is deliberately narrow: it only supports the text wire format
//! with all-text-typed columns, which is what the admin console (`SHOW
//! ...`, simple query protocol only) needs. It is not a general
//! `RowDescription`/`DataRow` encoder for arbitrary types.

use bytes::{BufMut, BytesMut};

use crate::util::{build_message, put_cstr};

/// The `text` OID (`pg_type.typoid` for `text`), used as every column's
/// reported type in [`encode_row_description`].
const TEXT_TYPE_OID: i32 = 25;

/// Encodes a `RowDescription` message (tag `b'T'`) describing `columns`
/// as text-typed fields, in the text wire format.
#[must_use]
pub fn encode_row_description(columns: &[&str]) -> BytesMut {
    build_message(b'T', |buf| {
        #[allow(
            clippy::cast_possible_wrap,
            clippy::cast_possible_truncation,
            reason = "column counts are bounded by realistic SHOW output"
        )]
        buf.put_i16(columns.len() as i16);
        for name in columns {
            put_cstr(buf, name);
            buf.put_i32(0); // table OID: none
            buf.put_i16(0); // column attribute number: none
            buf.put_i32(TEXT_TYPE_OID);
            buf.put_i16(-1); // type size: variable
            buf.put_i32(-1); // type modifier: none
            buf.put_i16(0); // format code: text
        }
    })
}

/// Encodes a `DataRow` message (tag `b'D'`) from `values`, where `None`
/// encodes an SQL `NULL`.
#[must_use]
pub fn encode_data_row(values: &[Option<&str>]) -> BytesMut {
    build_message(b'D', |buf| {
        #[allow(
            clippy::cast_possible_wrap,
            clippy::cast_possible_truncation,
            reason = "column counts are bounded by realistic SHOW output"
        )]
        buf.put_i16(values.len() as i16);
        for value in values {
            match value {
                Some(s) => {
                    #[allow(
                        clippy::cast_possible_wrap,
                        clippy::cast_possible_truncation,
                        reason = "admin console values are short strings"
                    )]
                    buf.put_i32(s.len() as i32);
                    buf.put_slice(s.as_bytes());
                }
                None => buf.put_i32(-1),
            }
        }
    })
}

/// Encodes a `CommandComplete` message (tag `b'C'`) with the given
/// command tag string (e.g. `"SHOW"`).
#[must_use]
pub fn encode_command_complete(tag: &str) -> BytesMut {
    build_message(b'C', |buf| put_cstr(buf, tag))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendMessage, CommandComplete, parse_backend};
    use crate::frame::Decoder;

    fn decode(wire: &BytesMut) -> crate::frame::Frame {
        Decoder::default()
            .decode(&mut wire.clone())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn row_description_and_data_row_roundtrip_via_backend_parser() {
        let rd_wire = encode_row_description(&["name", "value"]);
        let rd_frame = decode(&rd_wire);
        assert_eq!(rd_frame.tag, b'T');
        // Not part of BackendMessage's deep-parse set by design (result
        // sets are relayed opaquely for normal queries); just check it
        // frames correctly and round-trips through the decoder.
        assert_eq!(rd_frame.encoded_len(), rd_wire.len());

        let row_wire = encode_data_row(&[Some("client_encoding"), None]);
        let row_frame = decode(&row_wire);
        assert_eq!(row_frame.tag, b'D');
        assert_eq!(row_frame.encoded_len(), row_wire.len());
    }

    #[test]
    fn command_complete_roundtrip() {
        let wire = encode_command_complete("SHOW");
        let frame = decode(&wire);
        let parsed = parse_backend(frame).unwrap();
        assert_eq!(
            parsed,
            BackendMessage::CommandComplete(CommandComplete { tag: "SHOW".into() })
        );
    }

    #[test]
    fn empty_result_set() {
        let rd_wire = encode_row_description(&[]);
        let frame = decode(&rd_wire);
        assert_eq!(frame.tag, b'T');
        assert_eq!(&frame.payload[..], &0i16.to_be_bytes());
    }
}
