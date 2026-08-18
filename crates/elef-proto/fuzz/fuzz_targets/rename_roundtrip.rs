//! Fuzzes the prepared-statement rename primitive (`Parse::renamed` /
//! `Bind::renamed`): parse arbitrary bytes as a frontend `Parse` or
//! `Bind` payload; on success, rename, re-encode, re-parse, and assert
//! the roundtrip is *exact* — the rename only ever changes the name
//! field, byte for byte, everything else (query text / tail bytes)
//! stays identical. This finds correctness bugs, not just panics.

#![no_main]

use arbitrary::Arbitrary;
use bytes::{Buf, Bytes};
use elef_proto::frontend::{Bind, Parse};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Arbitrary)]
struct Input {
    payload: Vec<u8>,
    new_name: String,
}

fuzz_target!(|input: Input| {
    let Input { payload, new_name } = input;

    if let Ok(parsed) = Parse::parse(Bytes::from(payload.clone())) {
        // renamed() must reject embedded NULs the same way any cstr
        // field would if round-tripped; skip names that can't possibly
        // survive a cstr encoding so we're testing the primitive, not
        // cstr's own well-known constraint.
        if !new_name.contains('\0') {
            let mut wire = parsed.renamed(&new_name);
            // strip tag(1) + length(4) the way frame decoding would.
            wire.advance(5);
            let reparsed = Parse::parse(wire.freeze()).expect("renamed Parse must re-parse");

            assert_eq!(reparsed.name, new_name, "renamed Parse: name not applied");
            assert_eq!(
                reparsed.query, parsed.query,
                "renamed Parse: query text mutated"
            );
            assert_eq!(
                reparsed.param_type_count, parsed.param_type_count,
                "renamed Parse: param_type_count mutated"
            );
            assert_eq!(
                reparsed.tail, parsed.tail,
                "renamed Parse: param type OID tail mutated"
            );
        }
    }

    if let Ok(parsed) = Bind::parse(Bytes::from(payload)) {
        if !new_name.contains('\0') {
            let mut wire = parsed.renamed(&new_name);
            wire.advance(5);
            let reparsed = Bind::parse(wire.freeze()).expect("renamed Bind must re-parse");

            assert_eq!(
                reparsed.statement, new_name,
                "renamed Bind: statement name not applied"
            );
            assert_eq!(
                reparsed.portal, parsed.portal,
                "renamed Bind: portal name mutated"
            );
            assert_eq!(reparsed.tail, parsed.tail, "renamed Bind: tail mutated");
        }
    }
});
