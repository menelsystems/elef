//! Not a fuzz target — a one-shot corpus seeder. Builds golden messages
//! with the crate's own encoders and drops them into each target's
//! `corpus/` directory so the fuzzer starts from valid protocol traffic
//! instead of pure noise. Run once via `cargo run --bin seed_gen`
//! (invoked manually, not part of `cargo fuzz run`).

use std::fs;
use std::path::Path;

use bytes::{BufMut, Bytes, BytesMut};
use elef_proto::backend::{
    Authentication, BackendKeyData, CommandComplete, ErrorFields, ParameterStatus,
    ReadyForQuery, TxnStatus, encode_error_response,
};
use elef_proto::frontend::{Bind, Close, Describe, Execute, ObjectKind, Parse, Query};
use elef_proto::startup::{NegotiateProtocolVersion, StartupPacket};

fn write(dir: &str, name: &str, bytes: &[u8]) {
    let path = Path::new("fuzz_targets").join(format!("../corpus/{dir}"));
    fs::create_dir_all(&path).expect("create corpus dir");
    fs::write(path.join(name), bytes).expect("write seed");
}

fn main() {
    // --- decode_incremental: needs the arbitrary-derived Input shape
    // (data: Vec<u8> via 4-byte-len-prefixed arbitrary encoding, cuts:
    // Vec<u8>) — arbitrary's derive for a struct just concatenates field
    // encodings, and Vec<u8> consumes a length prefix from the *end* of
    // the buffer. Simplest reliable seed: raw golden frame bytes with a
    // few trailing bytes for `cuts`; arbitrary degrades gracefully on
    // short/malformed encodings by returning fewer elements, it never
    // panics on garbage, so this is a safe-enough seed even if the
    // exact field split isn't hand-tuned.
    let query = Query {
        sql: "SELECT 1".into(),
    }
    .encode();
    let mut decode_seed = BytesMut::new();
    decode_seed.extend_from_slice(&query);
    decode_seed.extend_from_slice(&[3, 5, 1, 9, 2]); // cuts fodder
    write("decode_incremental", "query", &decode_seed);

    // --- startup: plain bytes, no arbitrary wrapper.
    let startup = StartupPacket::Startup {
        protocol: (3, 0),
        params: vec![
            ("user".into(), "carter".into()),
            ("database".into(), "elef".into()),
        ],
    }
    .encode();
    write("startup", "startup_message", &startup[4..]); // sans length prefix, as parse() expects
    write("startup", "startup_message_framed", &startup); // with length prefix, for decode_untagged path

    let mut ssl = StartupPacket::SslRequest.encode();
    write("startup", "ssl_request", &ssl);
    ssl.clear();

    let cancel = StartupPacket::CancelRequest {
        pid: 4242,
        key: 99_999,
    }
    .encode();
    write("startup", "cancel_request", &cancel);

    let npv = NegotiateProtocolVersion {
        newest_minor: 0,
        unrecognized_options: vec!["_pq_.foo".into()],
    }
    .encode();
    write("startup", "negotiate_protocol_version", &npv);

    // --- backend: (tag: u8, payload: Vec<u8>) via arbitrary derive.
    // arbitrary's derive reads fields in declaration order from the
    // front of the buffer for fixed-size types (u8), then Vec<u8> reads
    // a length-ish amount from the rest / takes-the-rest for the last
    // field in many arbitrary versions — again, exact bit-packing isn't
    // required for a *seed*, arbitrary only needs to not error out, and
    // worst case it under-fills and produces a smaller/degenerate case.
    let ready = ReadyForQuery {
        status: TxnStatus::Idle,
    }
    .encode();
    seed_backend("ready_for_query", ready[0], &ready[5..]);

    let auth_ok = Authentication::Ok.encode();
    seed_backend("auth_ok", auth_ok[0], &auth_ok[5..]);

    let key_data = BackendKeyData { pid: 1, key: 2 }.encode();
    seed_backend("backend_key_data", key_data[0], &key_data[5..]);

    let param_status = ParameterStatus {
        name: "client_encoding".into(),
        value: "UTF8".into(),
    }
    .encode();
    seed_backend("parameter_status", param_status[0], &param_status[5..]);

    let cmd_complete = CommandComplete {
        tag: "SELECT 1".into(),
    }
    .encode();
    seed_backend("command_complete", cmd_complete[0], &cmd_complete[5..]);

    let err_fields = ErrorFields::minimal("ERROR", "42601", "syntax error");
    let err = encode_error_response(&err_fields);
    seed_backend("error_response", err[0], &err[5..]);

    // --- frontend: same (tag, payload) shape.
    let q = Query {
        sql: "SELECT 1".into(),
    }
    .encode();
    seed_frontend("query", q[0], &q[5..]);

    let parse = Parse {
        name: String::new(),
        query: "SELECT $1".into(),
        param_type_count: 1,
        tail: Bytes::from_static(&[0, 0, 0, 23]),
    }
    .encode();
    seed_frontend("parse", parse[0], &parse[5..]);

    let bind = Bind {
        portal: String::new(),
        statement: "s1".into(),
        tail: Bytes::from_static(&[0, 0, 0, 0]),
    }
    .encode();
    seed_frontend("bind", bind[0], &bind[5..]);

    let describe = Describe {
        kind: ObjectKind::Statement,
        name: "s1".into(),
    }
    .encode();
    seed_frontend("describe", describe[0], &describe[5..]);

    let close = Close {
        kind: ObjectKind::Portal,
        name: String::new(),
    }
    .encode();
    seed_frontend("close", close[0], &close[5..]);

    let execute = Execute {
        portal: String::new(),
        max_rows: 0,
    }
    .encode();
    seed_frontend("execute", execute[0], &execute[5..]);

    // --- rename_roundtrip: (payload: Vec<u8>, new_name: String).
    // payload = a golden Parse/Bind *payload* (post tag+length), then a
    // NUL-free ASCII name appended so arbitrary's String field has valid
    // UTF-8 to draw from.
    let parse_payload = &parse[5..];
    let mut seed = Vec::new();
    seed.extend_from_slice(parse_payload);
    seed.extend_from_slice(b"ELEF_1");
    write("rename_roundtrip", "parse", &seed);

    let bind_payload = &bind[5..];
    let mut seed = Vec::new();
    seed.extend_from_slice(bind_payload);
    seed.extend_from_slice(b"ELEF_2");
    write("rename_roundtrip", "bind", &seed);

    println!("seeded corpora under fuzz/corpus/*");
}

fn seed_backend(name: &str, tag: u8, payload: &[u8]) {
    let mut buf = BytesMut::new();
    buf.put_u8(tag);
    buf.extend_from_slice(payload);
    write("backend", name, &buf);
}

fn seed_frontend(name: &str, tag: u8, payload: &[u8]) {
    let mut buf = BytesMut::new();
    buf.put_u8(tag);
    buf.extend_from_slice(payload);
    write("frontend", name, &buf);
}
