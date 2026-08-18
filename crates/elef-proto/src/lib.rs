//! PostgreSQL wire protocol v3 codec. Zero I/O — operates on `bytes` buffers only.
//!
//! See `docs/DESIGN.md` ("Protocol") for which messages are deeply parsed vs
//! framed-and-relayed.
