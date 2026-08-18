//! Fuzzes `parse_frontend` over arbitrary (tag, payload) pairs. Property
//! under test: no panic, ever, for any tag byte and any payload.

#![no_main]

use arbitrary::Arbitrary;
use bytes::Bytes;
use elef_proto::Frame;
use elef_proto::frontend::parse_frontend;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    tag: u8,
    payload: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let frame = Frame::new(input.tag, Bytes::from(input.payload));
    let _ = parse_frontend(frame);
});
