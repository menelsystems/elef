//! Fuzzes the untagged startup-phase path: `sniff`, `Decoder::decode_untagged`,
//! and `StartupPacket::parse` over arbitrary bytes. Property under test: no
//! panic, ever.

#![no_main]

use bytes::{Bytes, BytesMut};
use elef_proto::Decoder;
use elef_proto::startup::{StartupPacket, sniff};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = sniff(data);

    let dec = Decoder::default();
    let mut buf = BytesMut::from(data);
    if let Ok(Some(payload)) = dec.decode_untagged(&mut buf) {
        let _ = StartupPacket::parse(payload);
    }

    // Also try StartupPacket::parse directly on the raw bytes (as if it
    // were already-framed payload) — cheap extra coverage of the parser
    // itself, independent of whether decode_untagged would have accepted
    // the outer framing.
    let _ = StartupPacket::parse(Bytes::copy_from_slice(data));
});
