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
// A dependency this crate declares and never uses is a compile error (task
// DEPS, fix round 1). The instrument that found rdex's dead `memmap2` was
// rustc's own `unused_crate_dependencies` lint on the library target, and
// `cargo udeps` missed it because a test used the crate. Denying the lint here
// makes both clippy steps of the gate enforce it. `not(test)`: the unit-test
// build of this target also receives every dev-dependency, which the library
// is not supposed to use.
#![cfg_attr(not(test), deny(unused_crate_dependencies))]

pub mod client;
pub use client::RemoteMemory;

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
    /// `size` is a `u32` on the wire, but [`MAX_READ_BYTES`] is the ceiling
    /// that is actually enforced — a reply bigger than that could not be framed
    /// for a peer to accept, so a server refuses it before allocating.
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
    /// `WriteRequest` holding more than `u32::MAX` bytes cannot be framed at
    /// all, and one holding more than [`MAX_WRITE_BYTES`] cannot be framed
    /// *acceptably*; [`RemoteMemory`] rejects either before it reaches
    /// [`serialize`] rather than letting the cast decide.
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

/// Bytes of framing a [`ReadResponse`](ProtocolMessage::ReadResponse) carries
/// in front of its payload: the type byte, the status byte, and the `u32`
/// length.
const READ_RESPONSE_OVERHEAD: usize = 1 + 1 + 4;

/// Bytes of framing a [`WriteRequest`](ProtocolMessage::WriteRequest) carries
/// in front of its payload: the type byte, the `u64` address, and the `u32`
/// length.
const WRITE_REQUEST_OVERHEAD: usize = 1 + 8 + 4;

/// The largest message body this protocol will read off a socket — **16 MiB**,
/// which is 4096 engine pages.
///
/// # Why there has to be a number at all
///
/// The length prefix is a `u32` the *peer* chooses, and until this existed both
/// halves of the protocol sized a `Vec` from it before a single body byte was
/// validated: 13 bytes on the wire bought a 4 GiB reservation, from anything
/// that could reach the socket. The loopback bind in `remu64-tui`'s
/// `ProtocolServer` narrows who can do that to processes already on the
/// machine; it does not stop them, and it says nothing at all about the
/// *client*, which reads frames from whatever it was pointed at.
///
/// # Where the number comes from
///
/// The unit is the engine page, not a round byte count. Every consumer of this
/// protocol is a memory backing whose unit is a page:
/// [`RemoteMemory::declare_region`](client::RemoteMemory::declare_region)
/// refuses a region that is not page-aligned and a whole number of pages, and
/// [`remu64::CowMemory`] — the documented way to run a guest against a peer
/// that refuses writes — faults in exactly one page per miss. So the ceiling is
/// a page count, and the count is chosen to be generous enough that a bulk
/// consumer can still pull a whole mapped module out of a peer in one request
/// (`rdex`'s loader will map an image of up to `pe_image::MAX_IMAGE_SIZE`, and
/// 4096 pages covers the modules that loader actually sees) while capping what
/// a 13-byte request can make the other end reserve at 16 MiB rather than
/// 4 GiB.
///
/// It is a ceiling on the damage, not a promise about the traffic — the same
/// shape, and the same reasoning, as `rdex::pe_image::MAX_IMAGE_SIZE`.
///
/// # It is a refusal, never a clamp
///
/// Nothing truncates to this length. A frame that declares more is rejected
/// with `ErrorKind::InvalidData` and the message names the limit, because
/// answering a 32 MiB read with 16 MiB of bytes and an `Ok` is a wrong answer
/// the peer cannot detect — the same defect as a short read the client already
/// refuses to accept.
pub const MAX_MESSAGE_BYTES: usize = 4096 * client::DEFAULT_PAGE_SIZE as usize;

/// The largest [`ReadRequest`](ProtocolMessage::ReadRequest) that can be
/// answered: [`MAX_MESSAGE_BYTES`] minus the reply's own framing.
///
/// Derived rather than chosen. A server that allocated for a bigger read would
/// be filling a buffer it could not then send, because the
/// [`ReadResponse`](ProtocolMessage::ReadResponse) carrying it would exceed
/// what the peer's frame reader accepts — so the honest moment to refuse is
/// before the allocation, naming the limit.
pub const MAX_READ_BYTES: usize = MAX_MESSAGE_BYTES - READ_RESPONSE_OVERHEAD;

/// The largest [`WriteRequest`](ProtocolMessage::WriteRequest) payload that can
/// be framed: [`MAX_MESSAGE_BYTES`] minus the request's own framing.
///
/// Derived the same way as [`MAX_READ_BYTES`]. A client that sent more would
/// build a frame its peer is required to reject, so it fails locally instead,
/// with a message naming the number.
pub const MAX_WRITE_BYTES: usize = MAX_MESSAGE_BYTES - WRITE_REQUEST_OVERHEAD;

/// The frame is longer than [`MAX_MESSAGE_BYTES`]: refuse it, and say by how
/// much.
fn frame_too_long(declared: usize) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "frame declares {declared} bytes, over the {MAX_MESSAGE_BYTES}-byte limit; \
             refusing rather than allocating for a length the peer chose"
        ),
    )
}

/// A length field inside a frame claims more bytes than the frame holds.
///
/// Checked before the `Vec` is created, so a body that says "4 GiB follow" costs
/// a comparison rather than a reservation. The frame's own extent is the exact
/// bound here, so this needs no constant: a payload that does not fit in the
/// frame it arrived in is malformed whatever the ceiling is.
fn payload_overruns_frame(field: &str, declared: usize, available: usize) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "{field} declares {declared} bytes but only {available} remain in the frame; \
             refusing rather than allocating for a length the peer chose"
        ),
    )
}

/// Refuse a declared payload length that the frame cannot possibly hold,
/// *before* anything is allocated for it.
///
/// Without this the `read_exact` below still fails — but only after a `Vec` the
/// length asked for has already been created, which is the whole defect: the
/// error arrives after the allocation it was supposed to prevent.
fn check_payload_fits(field: &str, declared: usize, cursor: &Cursor<&[u8]>) -> IoResult<()> {
    let available = cursor
        .get_ref()
        .len()
        .saturating_sub(cursor.position() as usize);
    if declared > available {
        return Err(payload_overruns_frame(field, declared, available));
    }
    Ok(())
}

// The three fixed-width reads the wire format needs, over `std` alone.
//
// These replaced the `byteorder` crate in hardening wave 2: the format has
// exactly three integer widths and one byte order, so a dependency that
// exists to abstract over both was carrying nothing here. Each is
// `read_exact` into an array of the width plus `from_le_bytes`, and the
// error a short read produces is the same `ErrorKind::UnexpectedEof` the
// crate's `Read` extension raised, which `deserialize`'s docs promise.

fn read_u8<R: Read>(reader: &mut R) -> IoResult<u8> {
    let mut bytes = [0u8; 1];
    reader.read_exact(&mut bytes)?;
    Ok(bytes[0])
}

fn read_u32_le<R: Read>(reader: &mut R) -> IoResult<u32> {
    let mut bytes = [0u8; 4];
    reader.read_exact(&mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}

fn read_u64_le<R: Read>(reader: &mut R) -> IoResult<u64> {
    let mut bytes = [0u8; 8];
    reader.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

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
    /// The `IoResult` is a consequence of writing into a `Vec` through its
    /// `std::io::Write` impl, which cannot fail; it is not a place a caller
    /// has to handle a real error. The signature predates the removal of
    /// `byteorder` and is kept as it was.
    pub fn serialize(&self) -> IoResult<Vec<u8>> {
        let mut buf = Vec::new();

        match self {
            ProtocolMessage::ReadRequest { address, size } => {
                buf.write_all(&[READ_REQUEST])?;
                buf.write_all(&address.to_le_bytes())?;
                buf.write_all(&size.to_le_bytes())?;
            }
            ProtocolMessage::ReadResponse { result } => {
                buf.write_all(&[READ_RESPONSE])?;
                match result {
                    Ok(data) => {
                        buf.write_all(&[SUCCESS])?;
                        buf.write_all(&(data.len() as u32).to_le_bytes())?;
                        buf.write_all(data)?;
                    }
                    Err(err) => {
                        buf.write_all(&[ERROR])?;
                        let err_bytes = err.as_bytes();
                        buf.write_all(&(err_bytes.len() as u32).to_le_bytes())?;
                        buf.write_all(err_bytes)?;
                    }
                }
            }
            ProtocolMessage::WriteRequest { address, data } => {
                buf.write_all(&[WRITE_REQUEST])?;
                buf.write_all(&address.to_le_bytes())?;
                buf.write_all(&(data.len() as u32).to_le_bytes())?;
                buf.write_all(data)?;
            }
            ProtocolMessage::WriteResponse { result } => {
                buf.write_all(&[WRITE_RESPONSE])?;
                match result {
                    Ok(()) => buf.write_all(&[SUCCESS])?,
                    Err(err) => {
                        buf.write_all(&[ERROR])?;
                        let err_bytes = err.as_bytes();
                        buf.write_all(&(err_bytes.len() as u32).to_le_bytes())?;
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

        let msg_type = read_u8(&mut cursor)?;

        match msg_type {
            READ_REQUEST => {
                let address = read_u64_le(&mut cursor)?;
                let size = read_u32_le(&mut cursor)?;
                Ok(ProtocolMessage::ReadRequest { address, size })
            }
            READ_RESPONSE => {
                let status = read_u8(&mut cursor)?;
                let data_len = read_u32_le(&mut cursor)? as usize;
                check_payload_fits("a ReadResponse payload", data_len, &cursor)?;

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
                let address = read_u64_le(&mut cursor)?;
                let data_len = read_u32_le(&mut cursor)? as usize;
                check_payload_fits("a WriteRequest payload", data_len, &cursor)?;

                let mut data_buf = vec![0u8; data_len];
                cursor.read_exact(&mut data_buf)?;

                Ok(ProtocolMessage::WriteRequest {
                    address,
                    data: data_buf,
                })
            }
            WRITE_RESPONSE => {
                let status = read_u8(&mut cursor)?;

                let result = if status == SUCCESS {
                    Ok(())
                } else {
                    let err_len = read_u32_le(&mut cursor)? as usize;
                    check_payload_fits("a WriteResponse error string", err_len, &cursor)?;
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
/// # It allocates at most [`MAX_MESSAGE_BYTES`]
///
/// The length prefix is a `u32` taken from the stream, so it is a number the
/// *peer* chose; it used to size the buffer directly, which let anything that
/// could write to the socket make this reserve up to 4 GiB before a single body
/// byte was validated. It is now compared against [`MAX_MESSAGE_BYTES`] first,
/// and a longer frame is refused with `ErrorKind::InvalidData` naming the
/// limit. The refusal is fatal to the connection by the rules above — a frame
/// that was not consumed leaves the stream unsynchronised — which is correct:
/// a peer sending frames this size is not one to resynchronise with.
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
    let msg_len = read_u32_le(&mut stream)? as usize;
    if msg_len > MAX_MESSAGE_BYTES {
        return Err(frame_too_long(msg_len));
    }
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
    stream.write_all(&(serialized.len() as u32).to_le_bytes())?;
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

    /// A frame prefix is a number the peer chose, and it used to size a `Vec`
    /// before anything looked at it. The declared length here is 64 MiB with no
    /// body behind it: before the check existed this reserved all 64 MiB and
    /// *then* failed as `UnexpectedEof` from `read_exact` — the right outcome
    /// reached by exactly the wrong route. The assertion is on the route.
    ///
    /// 64 MiB rather than the 4 GiB the field can hold because the red run of
    /// this test really does perform the allocation, and a test whose failing
    /// mode is an allocator abort proves nothing about anything.
    #[test]
    fn an_oversized_frame_is_refused_before_it_is_allocated_for() {
        let mut framed = Vec::new();
        framed.extend_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());

        let err = read_message_from_stream(Cursor::new(framed))
            .expect_err("a frame over the limit must not be read");

        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "refusing an over-long frame is an InvalidData decision, not an UnexpectedEof that happens after the allocation: {err}"
        );
        assert!(
            err.to_string().contains(&MAX_MESSAGE_BYTES.to_string()),
            "the refusal must name the limit so a legitimate consumer that outgrows it can be diagnosed in one line: {err}"
        );
    }

    /// A frame at exactly the limit is still a frame, so the check is a ceiling
    /// and not an off-by-one that costs the last page.
    #[test]
    fn a_frame_at_exactly_the_limit_is_still_read() {
        let body = ProtocolMessage::ReadRequest {
            address: 0x140001000,
            size: 8,
        }
        .serialize()
        .unwrap();

        let mut framed = Vec::new();
        framed.extend_from_slice(&(MAX_MESSAGE_BYTES as u32).to_le_bytes());
        framed.extend_from_slice(&body);
        framed.resize(4 + MAX_MESSAGE_BYTES, 0);

        // `deserialize` ignores trailing bytes by design, so the padding is
        // invisible to it and what comes back is the request itself.
        let msg = read_message_from_stream(Cursor::new(framed))
            .expect("a frame of exactly MAX_MESSAGE_BYTES is legal");
        assert_eq!(
            msg,
            ProtocolMessage::ReadRequest {
                address: 0x140001000,
                size: 8,
            }
        );
    }

    /// The length fields *inside* a body had the same shape, and this one needs
    /// no ceiling to fix: the frame's own extent is the exact bound. A payload
    /// that does not fit in the frame it arrived in is malformed at any limit.
    #[test]
    fn a_payload_longer_than_its_frame_is_refused_before_it_is_allocated_for() {
        // A ReadResponse header claiming 64 MiB of payload, with none.
        let mut body = vec![READ_RESPONSE, SUCCESS];
        body.extend_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());

        let err = ProtocolMessage::deserialize(&body)
            .expect_err("a payload longer than its frame must not be read");

        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidData,
            "a payload that overruns its frame is InvalidData, not the UnexpectedEof that follows the allocation: {err}"
        );
        assert!(
            err.to_string().contains("only 0 remain in the frame"),
            "the refusal must say what the frame actually held: {err}"
        );
    }

    /// Same shape again for the write side, so a peer cannot pick whichever
    /// field was left unchecked.
    #[test]
    fn a_write_payload_longer_than_its_frame_is_refused_too() {
        let mut body = vec![WRITE_REQUEST];
        body.extend_from_slice(&0x1400_1000u64.to_le_bytes());
        body.extend_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());
        body.extend_from_slice(&[1, 2, 3, 4]);

        let err = ProtocolMessage::deserialize(&body)
            .expect_err("a payload longer than its frame must not be read");

        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
        assert!(
            err.to_string().contains("only 4 remain in the frame"),
            "the refusal must say what the frame actually held: {err}"
        );
    }

    /// `MAX_READ_BYTES` and `MAX_WRITE_BYTES` are derived, not chosen: each is
    /// the largest payload that still leaves room for its own framing inside
    /// `MAX_MESSAGE_BYTES`. This pins the derivation against the serializer
    /// rather than against a repeated constant.
    #[test]
    fn the_payload_limits_are_exactly_what_fits_in_a_frame() {
        let read_reply = ProtocolMessage::ReadResponse {
            result: Ok(vec![0u8; MAX_READ_BYTES]),
        }
        .serialize()
        .unwrap();
        assert_eq!(read_reply.len(), MAX_MESSAGE_BYTES);

        let write_request = ProtocolMessage::WriteRequest {
            address: 0,
            data: vec![0u8; MAX_WRITE_BYTES],
        }
        .serialize()
        .unwrap();
        assert_eq!(write_request.len(), MAX_MESSAGE_BYTES);
    }
}
