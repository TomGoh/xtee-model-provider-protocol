# LSP/1 wire format

LSP/1 defines request and reply frames, stream admission and a credential
mutation preamble. The library validates request syntax. Applications
validate the peer, reply association, session state, permissions, storage
operations and applicable resource limits.

## Operating a session

1. Establish an authenticated and confidential byte stream. If using the
   `LspStream` admission profile, the server sends one status byte.
   `0` admits the session, `1` reports busy, and `2` reports unavailable.
2. Send `HELLO` with sequence `1`, an all-zero request ID, a `role` of
   `management` or `request`, and a nonempty `supported_versions` array.
   Each version entry contains unsigned `major` and `minor` fields.
3. Validate the response and use the returned session identity and selected
   capabilities. Carry `ta_epoch` and `session_nonce` in subsequent requests.
   Keep an increasing call sequence within the session and check that each
   reply has the expected opcode, request ID and call sequence.
4. For a request session, allocate a nonzero request ID and use it throughout
   that request. Management requests use the all-zero request ID.
5. Close a stream after an incomplete or malformed exchange. After an
   interrupted mutation, use the original operation ID and a query to resolve
   the outcome before choosing a retry.

Use a single owner for each session's request/reply exchange. A buffered
writer should be flushed through `LspStream::get_mut()` before awaiting a reply.

## Frame layout

The frame consists of a 64-byte header, a JSON metadata object and optional
binary payload bytes. All multi-byte integers in the header are
little-endian. The identifier is a raw 16-byte sequence.

| Byte offset | Size | Field |
|---:|---:|---|
| 0 | 4 | ASCII magic `LSP1` |
| 4 | 2 | Wire major version, `1` |
| 6 | 2 | Wire minor version, `0` |
| 8 | 2 | Opcode |
| 10 | 2 | Flags, `0` for a request and `1` for a reply |
| 12 | 2 | Header length, `64` |
| 14 | 2 | Reserved, zero |
| 16 | 4 | Total length, including header, metadata and payload |
| 20 | 4 | Metadata length |
| 24 | 16 | Request ID |
| 40 | 8 | Call sequence, greater than zero |
| 48 | 4 | Status, zero on requests and successful replies |
| 52 | 4 | Payload length |
| 56 | 8 | Reserved, zero |

Metadata is limited to 4,096 bytes and eight levels of nesting. It uses a
closed request schema per opcode. Duplicate keys, floating-point values
and unknown request fields are rejected. Offsets, body lengths and
credential versions in metadata are canonical unsigned decimal strings.
The epoch, session nonce, operation ID and credential reference are 32
lowercase hexadecimal characters. Namespace and profile identifiers
contain up to 64 ASCII letters, digits, dots, underscores or hyphens.

`LspStream` validates the framing prefix and length before allocating a
frame. Use the decoded `Frame` to validate fields and the negotiated limits
of the exchange before executing the operation.

### Size negotiation

Limits in the table include the header and metadata. The base codec
ceiling is independent of the application's smaller negotiated limit.

| Transfer profile | Request ceiling | Reply ceiling |
|---|---|---|
| `Standard` | 60 KiB | 32 KiB |
| `Bulk` | 240 KiB for `BODY_CHUNK`, 60 KiB otherwise | 64 KiB for `BODY_COMMIT` and `STEP`, 32 KiB otherwise |
| `WideRelay` | 240 KiB for `BODY_CHUNK`, 128 KiB for `STEP`, 60 KiB otherwise | 128 KiB for `BODY_COMMIT` and `STEP`, 32 KiB otherwise |

Begin with `Standard`. A peer can advertise `tipc_bulk_transfer_v1` or
`tipc_wide_relay_v1` in its capabilities. Request a supported profile on
`REQUEST_OPEN` using `tipc_bulk_transfer: true` and, for a wide relay,
`tipc_wide_relay: true`. Apply the accepted limits on both endpoints.
Transport fragmentation is independent of these frame limits.

Use `encode_upload_prefix_with_transfer` with
`send_upload_with_limit`, or `encode_reply_prefix_with_transfer` with
`send_step_reply_with_limit`, to write a prefix and borrowed payload.
The lengths in the prefix describe the entire frame.

## Operations

| Opcode | Value | Request intent |
|---|---:|---|
| `HELLO` | `0x0001` | Establish the role and agree on supported capabilities. |
| `CREDENTIAL_PUT` | `0x0010` | Create or update a referenced credential. Use the expected version and an operation ID. |
| `CREDENTIAL_QUERY` | `0x0011` | Read credential state using its namespace and reference. |
| `CREDENTIAL_DELETE` | `0x0012` | Revoke a credential using the expected version and an operation ID. |
| `REQUEST_OPEN` | `0x0100` | Choose a provider profile, model operation, body length, timeout and response behavior. |
| `BODY_CHUNK` | `0x0101` | Send a nonempty range of the request body at `body_offset`. |
| `BODY_COMMIT` | `0x0102` | Complete upload with the body SHA-256 digest and initial relay credits. |
| `STEP` | `0x0103` | Send available TLS bytes, report network state or collect output under the supplied credits. |
| `FINISH` | `0x0104` | Mark application consumption complete. |
| `CANCEL` | `0x0105` | Cancel the active request with a reason. |
| `STATUS` | `0x0106` | Inspect the active request state. |

`CREDENTIAL_PUT` carries credential bytes in the binary payload. A metadata
update that reuses the key sets `reuse_existing_key` to `true` and sends an
empty payload. An application must authorize reuse against the referenced
credential. Temporary credentials declare a positive `ttl_ms` when
`temporary` is true.

A model call includes a credential reference and an expected version.
Authentication and routing headers are controlled by the relay. The request
metadata supports `CHAT`, `RESPONSES`, `MESSAGES`, `GENERATE`, `OLLAMA_CHAT`
and `MODELS`, with operation-specific validation for response mode, model ID
and completion policy. Consult `validate_request_metadata` and the fixtures
for the exact field rules.

With the mutation reservation profile, send `LSPI` before a put or delete.
The preamble contains four ASCII bytes `LSPI`, one byte for the namespace
length, the namespace, the 32-byte credential reference and the 32-byte
operation ID. The reply is a single status byte. `0` reserves the mutation,
`1` reports busy, and `2` rejects it. After a reservation, send the matching
`LSP1` request on the same connection. The relay owns the actual reservation,
authorization and commit policy.

A nonzero status in an LSP reply is distinct from an I/O or parsing error.
Status families cover version and framing, session state, credential
operations, capacity and body validation, and upstream TLS or HTTP
failures. Use the named constants exported by the crate and keep
application retries tied to confirmed delivery state.

[Business examples](contracts/lsp-v1-business-examples.json) ·
[Boundary and malformed input examples](contracts/lsp-v1-edge-examples.json) ·
[Codec and schema](../src/lib.rs)
