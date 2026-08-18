# elef-proto

PostgreSQL wire protocol v3 codec (zero-I/O).

This crate parses and encodes PostgreSQL frontend/backend protocol
messages without performing any I/O itself — callers own the byte
buffers and the network. It aims for zero-copy decoding wherever
possible, using [`bytes::Bytes`] slices into the original buffer
rather than allocating fresh copies of message payloads.
