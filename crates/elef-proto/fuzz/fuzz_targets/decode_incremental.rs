//! Fuzzes `Decoder::decode` fed incrementally, fragment by fragment, to
//! exercise partial-frame paths. Also exercises `decode_untagged` the
//! same way. Property under test: no panic, ever, regardless of how the
//! input is chopped up or what garbage it contains.

#![no_main]

use arbitrary::Arbitrary;
use bytes::BytesMut;
use elef_proto::Decoder;
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    data: Vec<u8>,
    // Fragment boundaries: each byte mod (remaining_len + 1) is used as a
    // chunk size so the same corpus entry can be replayed deterministically
    // while still slicing the data unpredictably.
    cuts: Vec<u8>,
}

fn feed_incrementally(data: &[u8], cuts: &[u8], untagged: bool) {
    let dec = Decoder::default();
    let mut buf = BytesMut::new();
    let mut offset = 0usize;
    let mut cut_idx = 0usize;

    while offset < data.len() {
        let remaining = data.len() - offset;
        let chunk = if cuts.is_empty() {
            remaining
        } else {
            let c = cuts[cut_idx % cuts.len()];
            cut_idx += 1;
            (usize::from(c) % remaining) + 1
        };
        buf.extend_from_slice(&data[offset..offset + chunk]);
        offset += chunk;

        loop {
            let result = if untagged {
                dec.decode_untagged(&mut buf).map(|o| o.map(|_| ()))
            } else {
                dec.decode(&mut buf).map(|o| o.map(|_| ()))
            };
            match result {
                Ok(Some(())) => continue,
                Ok(None) => break,
                Err(_) => return, // decoder error: stop, buf is unrecoverable per its own contract
            }
        }
    }
}

fuzz_target!(|input: Input| {
    feed_incrementally(&input.data, &input.cuts, false);
    feed_incrementally(&input.data, &input.cuts, true);
});
