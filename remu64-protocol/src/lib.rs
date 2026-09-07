//! Both halves of remu64's remote-memory protocol: the messages, and the
//! [`RemoteMemory`] client that speaks them as a [`remu64::memory::MemoryTrait`].
//!
//! The wire format lived here alone for a long time, with a server in
//! `remu64-tui` and no consumer anywhere — six passing round-trip tests over a
//! feature that did not exist end to end. [`client`] is the missing half; read
//! its module documentation before touching it, because the interesting part is
//! not the socket, it is what the client refuses to invent when the peer will
//! not answer.
//!
//! Serialization needs no `unsafe`, and neither does a `std::net` client, so
//! neither gets one.
#![forbid(unsafe_code)]
// Every public item carries a doc comment, and this is what keeps it that way:
// `cargo xtask gate` runs clippy with `-D warnings`, so a new `pub` item with
// nothing to say about itself fails the gate rather than accumulating quietly.
#![warn(missing_docs)]

pub mod client;
pub use client::RemoteMemory;

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Cursor, Read, Result as IoResult, Write};

/// Every message the protocol can carry: two requests and their two replies.
///
/// # What the wire format does not carry, and why that shapes the client
///
/// There is no permission query, no mapping query, no invalidation, and no
/// session or version negotiation. That is not a gap waiting to be filled by a
/// consumer's guesswork — it is the reason [`RemoteMemory`] takes its
/// declarations from its caller and treats an undeclared address as unmapped.
/// A message set this small can only be misused by inventing answers it never
/// gave, which is what [`client`] exists to refuse.
///
/// It also carries no way to say *partially*. A read is answered with bytes or
/// with prose; there is no "here are the first 12 of the 16 you asked for".
/// A peer that returns a different length than it was asked for has broken the
/// contract rather than reported a partial success, and the client treats it as
/// a dead link rather than as data.
///
/// # Requests are not idempotent from the framing's point of view
///
/// The format has no request id. Replies are matched to requests purely by
/// order on the connection, which is why [`RemoteMemory`] poisons its link the
/// moment an exchange goes wrong at the transport level: after a truncated
/// frame the *next* reply read would answer the wrong request, and one
/// address's bytes would be returned for another's. Any other consumer that
/// speaks this protocol inherits that obligation.
#[derive(Debug, Clone, PartialEq)]
pub enum ProtocolMessage {
    /// Fetch `size` bytes from `address` in the peer's address space.
    ///
    /// `size` is a `u32` and that is the protocol's hard ceiling on one read;
    /// [`RemoteMemory::read`](client::RemoteMemory) turns a longer request into
    /// [`remu64::EmulatorError::InvalidArgument`] rather than splitting it,
    /// because splitting would make one engine-level access into several
    /// non-atomic ones against a peer that is free to change underneath them.
    ReadRequest {
        /// Address in the *peer's* address space. Nothing here translates or
        /// validates it: whether it means anything is the peer's judgement,
        /// reported back as `Err` in the [`ReadResponse`](Self::ReadResponse).
        address: u64,
        /// Byte count. A server is expected to answer with exactly this many
        /// bytes or with an error — never with fewer and an `Ok`.
        size: u32,
    },
    /// The peer's answer to a [`ReadRequest`](Self::ReadRequest): the bytes, or
    /// prose saying why not.
    ///
    /// The error side is a `String` and deliberately not a structured fault
    /// class. A server writes whatever its own memory layer said; the client
    /// must not parse it back into `UnmappedMemory` or `PermissionDenied`,
    /// because those variants are instructions to the engine's repair hooks
    /// rather than descriptions — see `client::peer_refused` for the full
    /// argument.
    ReadResponse {
        /// `Ok` carries exactly the requested byte count, or the peer is
        /// wrong. `Err` carries the peer's own words, which the client
        /// preserves verbatim rather than re-classifying.
        result: Result<Vec<u8>, String>,
    },
    /// Store `data` at `address` in the peer's address space.
    ///
    /// The length travels as a `u32` derived from `data.len()`, so a
    /// `WriteRequest` holding more than `u32::MAX` bytes cannot be framed;
    /// [`RemoteMemory`] rejects one before it reaches [`serialize`] rather than
    /// letting the cast decide.
    ///
    /// [`serialize`]: ProtocolMessage::serialize
    WriteRequest {
        /// Address in the peer's address space.
        address: u64,
        /// The bytes to store. Empty is representable on the wire but the
        /// client short-circuits it without a round trip.
        data: Vec<u8>,
    },
    /// The peer's answer to a [`WriteRequest`](Self::WriteRequest).
    ///
    /// **`Ok(())` means the bytes were stored, and nothing else may produce
    /// it.** The only server in this workspace refuses every write, and the
    /// value of the client is that the caller hears the refusal instead of
    /// running a guest on stores that never happened.
    ///
    /// Framed differently from [`ReadResponse`](Self::ReadResponse) and this is
    /// the one asymmetry in the format: success here is a bare status byte with
    /// no length after it, because there is nothing to return. A hand-written
    /// peer that emits a zero length after a successful `WriteResponse` will
    /// desynchronise the stream.
    WriteResponse {
        /// `Err` carries the peer's refusal, which reaches the caller as
        /// [`remu64::EmulatorError::InternalError`] — an error the engine's
        /// fault hooks deliberately do not try to repair.
        result: Result<(), String>,
    },
}

const READ_REQUEST: u8 = 1;
const READ_RESPONSE: u8 = 2;
const WRITE_REQUEST: u8 = 3;
const WRITE_RESPONSE: u8 = 4;

const SUCCESS: u8 = 0;
const ERROR: u8 = 1;

impl ProtocolMessage {
    /// The message body, little-endian, **without the length prefix**.
    ///
    /// The prefix is [`write_message_to_stream`]'s job, and the split is what
    /// lets a server do its own framing: `remu64-tui`'s `ProtocolServer` reads
    /// non-blocking into a growing buffer and hands the body to
    /// [`deserialize`](Self::deserialize) once it has all of it, which a
    /// blocking read-the-length-then-read-the-body helper cannot do.
    ///
    /// Endianness is fixed little-endian rather than native, so a peer on a
    /// big-endian host still speaks the same protocol.
    ///
    /// The `IoResult` is a consequence of writing into a `Vec` through
    /// `byteorder`'s `Write` impl, which cannot fail; it is not a place a
    /// caller has to handle a real error.
    pub fn serialize(&self) -> IoResult<Vec<u8>> {
        let mut buf = Vec::new();

        match self {
            ProtocolMessage::ReadRequest { address, size } => {
                buf.write_u8(READ_REQUEST)?;
                buf.write_u64::<LittleEndian>(*address)?;
                buf.write_u32::<LittleEndian>(*size)?;
            }
            ProtocolMessage::ReadResponse { result } => {
                buf.write_u8(READ_RESPONSE)?;
                match result {
                    Ok(data) => {
                        buf.write_u8(SUCCESS)?;
                        buf.write_u32::<LittleEndian>(data.len() as u32)?;
                        buf.write_all(data)?;
                    }
                    Err(err) => {
                        buf.write_u8(ERROR)?;
                        let err_bytes = err.as_bytes();
                        buf.write_u32::<LittleEndian>(err_bytes.len() as u32)?;
                        buf.write_all(err_bytes)?;
                    }
                }
            }
            ProtocolMessage::WriteRequest { address, data } => {
                buf.write_u8(WRITE_REQUEST)?;
                buf.write_u64::<LittleEndian>(*address)?;
                buf.write_u32::<LittleEndian>(data.len() as u32)?;
                buf.write_all(data)?;
            }
            ProtocolMessage::WriteResponse { result } => {
                buf.write_u8(WRITE_RESPONSE)?;
                match result {
                    Ok(()) => buf.write_u8(SUCCESS)?,
                    Err(err) => {
                        buf.write_u8(ERROR)?;
                        let err_bytes = err.as_bytes();
                        buf.write_u32::<LittleEndian>(err_bytes.len() as u32)?;
                        buf.write_all(err_bytes)?;
                    }
                }
            }
        }

        Ok(buf)
    }

    /// Parse one message body — the bytes [`serialize`](Self::serialize)
    /// produced, with the length prefix already stripped.
    ///
    /// # What it does not check
    ///
    /// **Trailing bytes are ignored.** Parsing stops when the message's own
    /// fields are satisfied and the rest of `data` is discarded without
    /// complaint, so this cannot be used to validate a frame's length. That is
    /// safe only because the caller establishes the boundary first — the length
    /// prefix — and it is the reason a consumer must never hand this a
    /// concatenation of frames and expect an error.
    ///
    /// An unknown leading type byte *is* rejected, with
    /// `ErrorKind::InvalidData`, and a body too short for its declared fields
    /// fails as `UnexpectedEof` from the underlying cursor. A peer that sends
    /// either has broken framing, which is why the client poisons the link
    /// rather than retrying.
    ///
    /// A non-UTF-8 error string is decoded lossily rather than rejected: prose
    /// meant for a human is not worth failing an exchange over, and the
    /// replacement characters are visible in the message the caller receives.
    pub fn deserialize(data: &[u8]) -> IoResult<Self> {
        let mut cursor = Cursor::new(data);

        let msg_type = cursor.read_u8()?;

        match msg_type {
            READ_REQUEST => {
                let address = cursor.read_u64::<LittleEndian>()?;
                let size = cursor.read_u32::<LittleEndian>()?;
                Ok(ProtocolMessage::ReadRequest { address, size })
            }
            READ_RESPONSE => {
                let status = cursor.read_u8()?;
                let data_len = cursor.read_u32::<LittleEndian>()? as usize;

                let mut data_buf = vec![0u8; data_len];
                cursor.read_exact(&mut data_buf)?;

                let result = if status == SUCCESS {
                    Ok(data_buf)
                } else {
                    Err(String::from_utf8_lossy(&data_buf).to_string())
                };

                Ok(ProtocolMessage::ReadResponse { result })
            }
            WRITE_REQUEST => {
                let address = cursor.read_u64::<LittleEndian>()?;
                let data_len = cursor.read_u32::<LittleEndian>()? as usize;

                let mut data_buf = vec![0u8; data_len];
                cursor.read_exact(&mut data_buf)?;

                Ok(ProtocolMessage::WriteRequest {
                    address,
                    data: data_buf,
                })
            }
            WRITE_RESPONSE => {
                let status = cursor.read_u8()?;

                let result = if status == SUCCESS {
                    Ok(())
                } else {
                    let err_len = cursor.read_u32::<LittleEndian>()? as usize;
                    let mut err_buf = vec![0u8; err_len];
                    cursor.read_exact(&mut err_buf)?;
                    Err(String::from_utf8_lossy(&err_buf).to_string())
                };

                Ok(ProtocolMessage::WriteResponse { result })
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown message type: {}", msg_type),
            )),
        }
    }
}

/// Block until one whole framed message has been read.
///
/// # This allocates whatever the frame claims
///
/// The length prefix is a `u32` taken from the stream and used directly to size
/// a buffer, so a peer — or anything that can write to the socket — can make
/// this reserve up to 4 GiB before a single body byte is validated. Acceptable
/// for the loopback link this protocol serves and **not** acceptable for a
/// socket reachable from anywhere else; a consumer opening one owes it a cap of
/// its own.
///
/// # Why the only server in this workspace does not use it
///
/// It blocks, and `remu64-tui`'s `ProtocolServer` runs inside a UI event loop
/// that must not stop for a client. That server accumulates into a buffer and
/// calls [`ProtocolMessage::deserialize`] itself, which is why both halves are
/// public: this function is the convenience for a blocking peer, not the only
/// supported way in. [`RemoteMemory`] is the caller that has it, because its
/// exchange is strictly request-then-reply with a timeout on the socket.
pub fn read_message_from_stream<R: Read>(mut stream: R) -> IoResult<ProtocolMessage> {
    let msg_len = stream.read_u32::<LittleEndian>()? as usize;
    let mut msg_buf = vec![0u8; msg_len];
    stream.read_exact(&mut msg_buf)?;
    ProtocolMessage::deserialize(&msg_buf)
}

/// Frame one message — `u32` little-endian body length, then the body — and
/// flush it.
///
/// The flush is not decoration. The exchange is strictly request-then-reply, so
/// a request sitting in a buffer is a peer waiting for something that was never
/// sent, and on the client's side that becomes a timeout blamed on the peer.
/// [`RemoteMemory`] additionally disables Nagle for the same reason.
///
/// A partial write leaves a half-frame on the wire that no later read can
/// resynchronise against, because the format carries no request ids and no
/// resync marker. A caller that sees an error here must treat the connection as
/// dead rather than retrying on it — which is what `RemoteMemory`'s link
/// poisoning does.
pub fn write_message_to_stream<W: Write>(mut stream: W, message: &ProtocolMessage) -> IoResult<()> {
    let serialized = message.serialize()?;
    stream.write_u32::<LittleEndian>(serialized.len() as u32)?;
    stream.write_all(&serialized)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_request_roundtrip() {
        let msg = ProtocolMessage::ReadRequest {
            address: 0x140001000,
            size: 256,
        };

        let serialized = msg.serialize().unwrap();
        let deserialized = ProtocolMessage::deserialize(&serialized).unwrap();

        assert_eq!(msg, deserialized);
    }

    #[test]
    fn test_read_response_success_roundtrip() {
        let msg = ProtocolMessage::ReadResponse {
            result: Ok(vec![0x90, 0x90, 0x90, 0x90]),
        };

        let serialized = msg.serialize().unwrap();
        let deserialized = ProtocolMessage::deserialize(&serialized).unwrap();

        assert_eq!(msg, deserialized);
    }

    #[test]
    fn test_read_response_error_roundtrip() {
        let msg = ProtocolMessage::ReadResponse {
            result: Err("Access denied".to_string()),
        };

        let serialized = msg.serialize().unwrap();
        let deserialized = ProtocolMessage::deserialize(&serialized).unwrap();

        assert_eq!(msg, deserialized);
    }

    #[test]
    fn test_write_request_roundtrip() {
        let msg = ProtocolMessage::WriteRequest {
            address: 0x7ff00000,
            data: vec![0xeb, 0xfe], // jmp $
        };

        let serialized = msg.serialize().unwrap();
        let deserialized = ProtocolMessage::deserialize(&serialized).unwrap();

        assert_eq!(msg, deserialized);
    }

    #[test]
    fn test_write_response_success_roundtrip() {
        let msg = ProtocolMessage::WriteResponse { result: Ok(()) };

        let serialized = msg.serialize().unwrap();
        let deserialized = ProtocolMessage::deserialize(&serialized).unwrap();

        assert_eq!(msg, deserialized);
    }

    #[test]
    fn test_write_response_error_roundtrip() {
        let msg = ProtocolMessage::WriteResponse {
            result: Err("Write protected".to_string()),
        };

        let serialized = msg.serialize().unwrap();
        let deserialized = ProtocolMessage::deserialize(&serialized).unwrap();

        assert_eq!(msg, deserialized);
    }
}
