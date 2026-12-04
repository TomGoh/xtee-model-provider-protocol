// SPDX-License-Identifier: Apache-2.0

use std::io::{self, IoSlice, Read, Write};
use zeroize::Zeroizing;

use crate::{
    BODY_CHUNK, CREDENTIAL_DELETE, CREDENTIAL_PUT, Frame, HEADER_BYTES, INPUT_FRAME_MAX,
    METADATA_MAX, OUTPUT_FRAME_MAX, STEP, TIPC_BULK_UPLOAD_FRAME_MAX, TIPC_WIDE_RELAY_FRAME_MAX,
    TipcTransfer, hex, identifier, text,
};

const FRAME_MAGIC: &[u8; 4] = b"LSP1";
const INTENT_MAGIC: &[u8; 4] = b"LSPI";
const NAMESPACE_MAX: usize = 64;
const ID_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    Accepted = 0,
    Busy = 1,
    Unavailable = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentResult {
    Accepted = 0,
    Busy = 1,
    Rejected = 2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MutationIntent {
    pub namespace: String,
    pub credential_ref: String,
    pub operation_id: String,
}

impl MutationIntent {
    fn validate(&self) -> io::Result<()> {
        if identifier(&self.namespace)
            && hex(&self.credential_ref, ID_BYTES)
            && hex(&self.operation_id, ID_BYTES)
        {
            Ok(())
        } else {
            Err(invalid("invalid LSP mutation identity"))
        }
    }
}

pub enum ClientMessage {
    Frame(Zeroizing<Vec<u8>>),
    Intent(MutationIntent),
}

pub fn mutation_intent<P>(frame: &Frame<P>) -> io::Result<Option<MutationIntent>> {
    if !matches!(frame.opcode, CREDENTIAL_PUT | CREDENTIAL_DELETE) {
        return Ok(None);
    }
    let field = |name| {
        text(&frame.metadata, name)
            .map(str::to_owned)
            .map_err(|_| invalid("missing LSP mutation identity"))
    };
    let intent = MutationIntent {
        namespace: field("namespace")?,
        credential_ref: field("credential_ref")?,
        operation_id: field("operation_id")?,
    };
    intent.validate()?;
    Ok(Some(intent))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads and writes LSP messages over any ordered, bidirectional byte stream.
///
/// The caller owns deadlines and must discard the session after a failed I/O
/// exchange. A validation error before a write leaves the stream untouched.
/// If the writer buffers output, flush it through `get_mut` before reading.
pub struct LspStream<S> {
    io: S,
}

impl<S> LspStream<S> {
    pub fn new(io: S) -> Self {
        Self { io }
    }

    pub fn get_ref(&self) -> &S {
        &self.io
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
}

impl<S: Read + Write> LspStream<S> {
    fn read_status(&mut self) -> io::Result<u8> {
        let mut bytes = [0];
        self.io.read_exact(&mut bytes)?;
        Ok(bytes[0])
    }

    pub fn send_admission(&mut self, value: Admission) -> io::Result<()> {
        self.io.write_all(&[value as u8])
    }

    pub fn read_admission(&mut self) -> io::Result<Admission> {
        match self.read_status()? {
            0 => Ok(Admission::Accepted),
            1 => Ok(Admission::Busy),
            2 => Ok(Admission::Unavailable),
            _ => Err(invalid("invalid LSP admission status")),
        }
    }

    pub fn send_intent(&mut self, intent: &MutationIntent) -> io::Result<()> {
        intent.validate()?;
        let namespace = intent.namespace.as_bytes();
        let mut bytes = [0; 5 + NAMESPACE_MAX + ID_BYTES * 2];
        let refs = 5 + namespace.len();
        let operation = refs + ID_BYTES;
        let end = operation + ID_BYTES;
        bytes[..4].copy_from_slice(INTENT_MAGIC);
        bytes[4] = namespace.len() as u8;
        bytes[5..refs].copy_from_slice(namespace);
        bytes[refs..operation].copy_from_slice(intent.credential_ref.as_bytes());
        bytes[operation..end].copy_from_slice(intent.operation_id.as_bytes());
        self.io.write_all(&bytes[..end])
    }

    pub fn send_intent_result(&mut self, result: IntentResult) -> io::Result<()> {
        self.io.write_all(&[result as u8])
    }

    pub fn read_intent_result(&mut self) -> io::Result<IntentResult> {
        match self.read_status()? {
            0 => Ok(IntentResult::Accepted),
            1 => Ok(IntentResult::Busy),
            2 => Ok(IntentResult::Rejected),
            _ => Err(invalid("invalid LSP mutation admission status")),
        }
    }

    fn read_intent(&mut self) -> io::Result<MutationIntent> {
        let length = self.read_status()? as usize;
        if !(1..=NAMESPACE_MAX).contains(&length) {
            return Err(invalid("invalid LSP mutation namespace length"));
        }
        let mut bytes = [0; NAMESPACE_MAX + ID_BYTES * 2];
        self.io.read_exact(&mut bytes[..length + ID_BYTES * 2])?;
        let field = |s| {
            std::str::from_utf8(s)
                .map(str::to_owned)
                .map_err(|_| invalid("invalid LSP mutation identity encoding"))
        };
        let intent = MutationIntent {
            namespace: field(&bytes[..length])?,
            credential_ref: field(&bytes[length..length + ID_BYTES])?,
            operation_id: field(&bytes[length + ID_BYTES..length + ID_BYTES * 2])?,
        };
        intent.validate()?;
        Ok(intent)
    }

    pub fn send_request(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send_request_with_limit(bytes, INPUT_FRAME_MAX)
    }

    pub fn send_request_with_limit(&mut self, bytes: &[u8], maximum: usize) -> io::Result<()> {
        let maximum = if bytes.get(8..10) == Some(&BODY_CHUNK.to_le_bytes()) {
            maximum.min(TIPC_BULK_UPLOAD_FRAME_MAX)
        } else if bytes.get(8..10) == Some(&STEP.to_le_bytes()) {
            maximum.min(TIPC_WIDE_RELAY_FRAME_MAX)
        } else {
            maximum.min(INPUT_FRAME_MAX)
        };
        validate_frame_extent(bytes, maximum)?;
        self.io.write_all(bytes)
    }

    /// Send a serialized BODY_CHUNK prefix and its borrowed body with
    /// vectored I/O.
    pub fn send_upload_with_limit(
        &mut self,
        prefix: &[u8],
        payload: &[u8],
        maximum: usize,
    ) -> io::Result<()> {
        if prefix.get(8..10) != Some(&BODY_CHUNK.to_le_bytes()) {
            return Err(invalid("LSP upload requires BODY_CHUNK"));
        }
        self.send_prefixed_frame(prefix, payload, maximum.min(TIPC_BULK_UPLOAD_FRAME_MAX))
    }

    /// Send a large STEP reply from its encoded prefix and original payload.
    pub fn send_step_reply_with_limit(
        &mut self,
        prefix: &[u8],
        payload: &[u8],
        maximum: usize,
    ) -> io::Result<()> {
        if prefix.get(8..10) != Some(&STEP.to_le_bytes())
            || prefix.get(10..12) != Some(&1u16.to_le_bytes())
        {
            return Err(invalid("LSP reply requires a STEP reply prefix"));
        }
        self.send_prefixed_frame(prefix, payload, maximum.min(TIPC_WIDE_RELAY_FRAME_MAX))
    }

    fn send_prefixed_frame(
        &mut self,
        prefix: &[u8],
        payload: &[u8],
        maximum: usize,
    ) -> io::Result<()> {
        let length = frame_extent(prefix, maximum)?;
        let meta_len = u32::from_le_bytes(prefix[20..24].try_into().unwrap()) as usize;
        let payload_len = u32::from_le_bytes(prefix[52..56].try_into().unwrap()) as usize;
        if prefix.len() > (HEADER_BYTES + METADATA_MAX)
            || prefix.len() - HEADER_BYTES != meta_len
            || length.checked_sub(prefix.len()) != Some(payload.len())
            || payload.is_empty()
            || payload.len() != payload_len
        {
            return Err(invalid("LSP frame prefix/body mismatch"));
        }
        let mut slices = [IoSlice::new(prefix), IoSlice::new(payload)];
        let mut pending = slices.as_mut_slice();
        while !pending.is_empty() {
            match self.io.write_vectored(pending) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(written) => IoSlice::advance_slices(&mut pending, written),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub fn send_reply(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.send_reply_with_limit(bytes, OUTPUT_FRAME_MAX)
    }

    pub fn send_reply_with_limit(&mut self, bytes: &[u8], maximum: usize) -> io::Result<()> {
        validate_frame_extent(bytes, maximum.min(TIPC_WIDE_RELAY_FRAME_MAX))?;
        self.io.write_all(bytes)
    }

    pub fn read_client(&mut self) -> io::Result<ClientMessage> {
        self.read_client_with_limit(INPUT_FRAME_MAX, BODY_CHUNK)
    }

    /// Extend only the supplied opcode. All other frames retain the default
    /// ceiling, which is applied before allocating or reading the frame body.
    pub fn read_client_with_limit(
        &mut self,
        maximum: usize,
        bulk_opcode: u16,
    ) -> io::Result<ClientMessage> {
        self.read_client_with_frame_limits(|opcode| {
            if opcode == bulk_opcode {
                maximum.min(TIPC_BULK_UPLOAD_FRAME_MAX)
            } else {
                INPUT_FRAME_MAX
            }
        })
    }

    pub fn read_client_with_transfer(
        &mut self,
        transfer: TipcTransfer,
    ) -> io::Result<ClientMessage> {
        self.read_client_with_frame_limits(|opcode| transfer.request_max(opcode))
    }

    fn read_client_with_frame_limits(
        &mut self,
        maximum: impl FnOnce(u16) -> usize,
    ) -> io::Result<ClientMessage> {
        let mut prefix = [0; 4];
        self.io.read_exact(&mut prefix)?;
        match &prefix {
            FRAME_MAGIC => self
                .read_frame(|header| maximum(u16::from_le_bytes([header[8], header[9]])))
                .map(ClientMessage::Frame),
            INTENT_MAGIC => self.read_intent().map(ClientMessage::Intent),
            _ => Err(invalid("invalid LSP request prefix")),
        }
    }

    pub fn read_reply(&mut self) -> io::Result<Zeroizing<Vec<u8>>> {
        self.read_reply_with_limit(OUTPUT_FRAME_MAX)
    }

    pub fn read_reply_with_limit(&mut self, maximum: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut prefix = [0; 4];
        self.io.read_exact(&mut prefix)?;
        if &prefix != FRAME_MAGIC {
            return Err(invalid("invalid LSP reply prefix"));
        }
        self.read_frame(|_| maximum.min(TIPC_WIDE_RELAY_FRAME_MAX))
    }

    fn read_frame(
        &mut self,
        maximum: impl FnOnce(&[u8; HEADER_BYTES]) -> usize,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let mut header = [0; HEADER_BYTES];
        header[..4].copy_from_slice(FRAME_MAGIC);
        self.io.read_exact(&mut header[4..])?;
        let length = frame_extent(&header, maximum(&header))?;
        let mut frame = Zeroizing::new(Vec::new());
        frame.try_reserve_exact(length).map_err(|_| {
            io::Error::new(io::ErrorKind::OutOfMemory, "LSP frame allocation failed")
        })?;
        frame.extend_from_slice(&header);
        frame.resize(length, 0);
        self.io.read_exact(&mut frame[HEADER_BYTES..])?;
        Ok(frame)
    }
}

fn frame_extent(bytes: &[u8], maximum: usize) -> io::Result<usize> {
    if bytes.len() < HEADER_BYTES || &bytes[..4] != FRAME_MAGIC {
        return Err(invalid("invalid LSP LSP frame header"));
    }
    let length = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
    if !(HEADER_BYTES..=maximum).contains(&length) {
        return Err(invalid("invalid LSP LSP frame length"));
    }
    Ok(length)
}

fn validate_frame_extent(bytes: &[u8], maximum: usize) -> io::Result<()> {
    if frame_extent(bytes, maximum)? != bytes.len() {
        return Err(invalid("LSP frame length mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(opcode: u16, length: usize) -> Vec<u8> {
        let mut bytes = vec![0; length];
        bytes[..4].copy_from_slice(FRAME_MAGIC);
        bytes[8..10].copy_from_slice(&opcode.to_le_bytes());
        bytes[16..20].copy_from_slice(&(length as u32).to_le_bytes());
        bytes
    }

    #[test]
    fn request_and_reply_use_independent_ceilings() {
        let bytes = frame(BODY_CHUNK, INPUT_FRAME_MAX);
        let mut stream = LspStream::new(Cursor::new(bytes.clone()));
        assert!(
            matches!(stream.read_client().unwrap(), ClientMessage::Frame(received) if *received == bytes)
        );
        let mut stream = LspStream::new(Cursor::new(bytes));
        assert!(stream.read_reply().is_err());
        assert_eq!(stream.get_ref().position(), HEADER_BYTES as u64);
    }

    #[test]
    fn oversized_or_truncated_messages_cannot_look_like_complete_frames() {
        let mut oversized = frame(BODY_CHUNK, HEADER_BYTES);
        oversized[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut stream = LspStream::new(Cursor::new(oversized));
        assert_eq!(
            stream.read_client().err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(stream.get_ref().position(), HEADER_BYTES as u64);
        let mut truncated = frame(BODY_CHUNK, HEADER_BYTES + 1);
        truncated.pop();
        let mut stream = LspStream::new(Cursor::new(truncated));
        assert_eq!(
            stream.read_client().err().unwrap().kind(),
            io::ErrorKind::UnexpectedEof
        );
    }

    #[test]
    fn credential_preamble_and_status_bytes_have_a_stable_wire_encoding() {
        let intent = MutationIntent {
            namespace: "fixture".into(),
            credential_ref: "a".repeat(32),
            operation_id: "b".repeat(32),
        };
        let mut stream = LspStream::new(Cursor::new(Vec::new()));
        stream.send_admission(Admission::Busy).unwrap();
        stream.send_intent(&intent).unwrap();
        stream.send_intent_result(IntentResult::Rejected).unwrap();
        let bytes = stream.get_ref().get_ref();
        assert_eq!(&bytes[..13], b"\x01LSPI\x07fixture");
        assert_eq!(&bytes[13..45], b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(&bytes[45..77], b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        assert_eq!(bytes[77], 2);
        stream.get_mut().set_position(0);
        assert_eq!(stream.read_admission().unwrap(), Admission::Busy);
        assert!(
            matches!(stream.read_client().unwrap(), ClientMessage::Intent(received) if received == intent)
        );
        assert_eq!(stream.read_intent_result().unwrap(), IntentResult::Rejected);
        let mut stream = LspStream::new(Cursor::new(b"LSPI\x00".to_vec()));
        assert_eq!(
            stream.read_client().err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[derive(Default)]
    struct ShortWriter {
        bytes: Vec<u8>,
        interrupted: bool,
    }

    impl Read for ShortWriter {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for ShortWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let length = bytes.len().min(17);
            self.bytes.extend_from_slice(&bytes[..length]);
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn borrowed_upload_survives_short_writes_and_rejects_invalid_prefixes() {
        let payload = [0x5a; 111];
        let mut bytes = frame(BODY_CHUNK, HEADER_BYTES + payload.len());
        bytes[52..56].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes[HEADER_BYTES..].copy_from_slice(&payload);
        let mut stream = LspStream::new(ShortWriter::default());
        assert!(
            stream
                .send_upload_with_limit(&bytes[..HEADER_BYTES], &payload[..5], INPUT_FRAME_MAX,)
                .is_err()
        );
        assert!(stream.get_ref().bytes.is_empty());
        stream
            .send_upload_with_limit(&bytes[..HEADER_BYTES], &payload, INPUT_FRAME_MAX)
            .unwrap();
        assert_eq!(stream.get_ref().bytes, bytes);
    }
}
