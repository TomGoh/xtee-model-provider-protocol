# XTEE Model Provider Protocol

Rust types, validation and stream framing for the LSP/1 model-provider relay
protocol. A client sends credential-management and model requests over an
ordered byte stream. A provider relay responds using the same frame format.

The crate provides the wire contract. Each application owns its endpoint,
channel security, credential storage, authorization, deadlines and retry
policy. The codec works with in-memory streams, secure IPC streams and
other implementations of `Read + Write`.

[Wire format and integration guide](https://github.com/TomGoh/xtee-model-provider-protocol/blob/main/docs/wire-format.md) ·
[Request and response fixtures](https://github.com/TomGoh/xtee-model-provider-protocol/tree/main/docs/contracts)

## Get started

Add the Git dependency to your Cargo manifest. Set `rev` to a tested commit
when building a release.

```toml
[dependencies]
xtee-model-provider-protocol = { git = "https://github.com/TomGoh/xtee-model-provider-protocol.git" }
serde_json = "1"
```

`Frame::encode_request` validates metadata and produces a complete request.
`LspStream` reads or writes a complete framed message over the underlying
stream. The receiver can use `Frame::decode_request` or the borrowed
`Frame::decode_request_with_transfer` to validate and access the request.

This example round-trips a management `HELLO` through a memory stream.

```rust
use std::io::Cursor;
use xtee_model_provider_protocol::{ClientMessage, Frame, HELLO, LspStream, OK};

let hello = Frame {
    opcode: HELLO,
    request_id: [0; 16],
    call_seq: 1,
    status: OK,
    metadata: serde_json::json!({
        "role": "management",
        "supported_versions": [{"major": 1, "minor": 0}],
    }),
    payload: Vec::new(),
};

let mut stream = LspStream::new(Cursor::new(Vec::new()));
stream.send_request(&hello.encode_request()?)?;
stream.get_mut().set_position(0);

let ClientMessage::Frame(bytes) = stream.read_client()? else {
    unreachable!("HELLO is an LSP frame");
};
assert_eq!(Frame::decode_request(&bytes)?, hello);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Work with the protocol

- Begin an admitted session with `HELLO`. Check the selected version and
  required capabilities before opening a request or sending credentials.
- Use `CREDENTIAL_PUT`, `CREDENTIAL_QUERY` and `CREDENTIAL_DELETE` for
  credential operations. Use a credential reference for inference.
- Use `REQUEST_OPEN`, `BODY_CHUNK`, `BODY_COMMIT` and `STEP` for request and
  response data. Finish or cancel the request explicitly.
- Apply negotiated frame sizes to both reads and writes. Hold borrowed
  payload buffers until the corresponding write completes.
- Use an authenticated, confidential channel for credentials and request
  data. Treat delivery as uncertain after a broken exchange, and reconcile
  writes using the operation ID and the service's query semantics.

The crate version describes the Rust API. The version in the LSP frame
describes wire compatibility. Check both when choosing production dependencies.

## Build and test

CI uses Rust 1.95.0 on Ubuntu. The repository includes a dependency lock and
synthetic wire fixtures, so it can be tested as a standalone crate.

```sh
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo doc --locked --no-deps
cargo package --locked
```

[Apache-2.0 license](https://github.com/TomGoh/xtee-model-provider-protocol/blob/main/LICENSE)
