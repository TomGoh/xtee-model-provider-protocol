# xtee-model-provider-protocol

Wire types, validation and stream framing for LSP/1 model-provider relays.
Use `Frame` for request and reply metadata and `LspStream` for LSP
messages, including connection admission and the credential mutation
preamble. The same implementation can be used with a mock stream, a
trusted IPC channel or another ordered byte transport.

The application opens the service and owns endpoint configuration,
cryptography, peer identity, deadlines, credential storage, resource
admission and retry policy. A failed exchange does not prove that a
request was undelivered. Discard the broken stream and resolve uncertain
mutations using the LSP operation identifier and query semantics.

The [wire examples](docs/contracts) are exercised by `cargo test`.
