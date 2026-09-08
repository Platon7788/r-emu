use anyhow::Result;
use remu64::memory::MemoryTrait;
use remu64_protocol::{
    MAX_MESSAGE_BYTES, MAX_READ_BYTES, ProtocolMessage, write_message_to_stream,
};
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

/// The two socket options a freshly accepted connection needs, behind a trait
/// so the failure of either can be exercised.
///
/// Neither one fails on a healthy loopback socket, which is exactly why the
/// `set_nodelay` call here spent its life as an `.unwrap()`: the panic was
/// unreachable in every run anyone watched, and would have taken the whole TUI
/// down in the one where it was not. A seam is the only way to get a test to
/// the branch.
trait AcceptedSocket {
    /// See [`TcpStream::set_nonblocking`].
    fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()>;
    /// See [`TcpStream::set_nodelay`].
    fn set_nodelay(&self, nodelay: bool) -> std::io::Result<()>;
}

impl AcceptedSocket for TcpStream {
    fn set_nonblocking(&self, nonblocking: bool) -> std::io::Result<()> {
        TcpStream::set_nonblocking(self, nonblocking)
    }

    fn set_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        TcpStream::set_nodelay(self, nodelay)
    }
}

/// Prepare an accepted socket; `false` means it is not usable and must be
/// dropped.
///
/// The two options are **not** the same kind of failure, and treating them
/// alike is what was wrong here before.
///
/// `set_nonblocking` failing is fatal to the connection. Everything in this
/// file runs on the UI thread between frames, so a blocking socket would let
/// one peer's silence stop the whole terminal; there is no way to serve it, and
/// dropping it is the only honest answer.
///
/// `set_nodelay` failing is not fatal to anything. Nagle's algorithm staying on
/// costs a round trip's worth of latency on small frames and changes no byte
/// that arrives — `remu64_protocol::write_message_to_stream` already flushes
/// every frame, so a request is never left sitting in a buffer regardless. The
/// connection is kept and the failure is logged: dropping a peer that is
/// working perfectly, to avoid an optimisation, would be a worse answer than
/// the panic it replaced.
fn configure_accepted<S: AcceptedSocket>(stream: &S, addr: SocketAddr) -> bool {
    if let Err(e) = stream.set_nonblocking(true) {
        error!("Failed to set stream nonblocking: {}", e);
        return false;
    }
    if let Err(e) = stream.set_nodelay(true) {
        warn!(
            "Could not disable Nagle for {}: {} (serving anyway)",
            addr, e
        );
    }
    true
}

struct Connection {
    stream: TcpStream,
    read_buffer: Vec<u8>,
}

impl Connection {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            read_buffer: Vec::new(),
        }
    }

    fn try_read_message(&mut self) -> Result<Option<ProtocolMessage>, std::io::Error> {
        // Read available data into buffer
        let mut temp_buf = [0u8; 4096];
        match self.stream.read(&mut temp_buf) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "Connection closed",
                ));
            }
            Ok(n) => self.read_buffer.extend_from_slice(&temp_buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }

        if self.read_buffer.len() >= 4 {
            let expected_len =
                u32::from_le_bytes(self.read_buffer[0..4].try_into().unwrap()) as usize;
            // The length is a number the peer chose. This server never sized a
            // buffer from it — it accumulates real bytes — but a frame it will
            // never see the end of is still a connection that buffers forever
            // and can never produce a message, so it is refused for the same
            // reason `read_message_from_stream` refuses it, and with the same
            // limit. An `InvalidData` error here drops the connection, which is
            // right: the framing is not something to resynchronise with.
            if expected_len > MAX_MESSAGE_BYTES {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "peer framed {expected_len} bytes, over the \
                         {MAX_MESSAGE_BYTES}-byte limit"
                    ),
                ));
            }
            if self.read_buffer.len() >= expected_len + 4 {
                let msg = ProtocolMessage::deserialize(&self.read_buffer[4..expected_len + 4]);
                self.read_buffer.drain(0..expected_len + 4);

                match msg {
                    Ok(message) => return Ok(Some(message)),
                    Err(e) => return Err(std::io::Error::new(ErrorKind::InvalidData, e)),
                }
            }
        }
        Ok(None) // Need more data for message
    }
}

/// Serves the guest's memory over `remu64-protocol`, **read-only**.
///
/// Every `WriteRequest` is answered `Err("Write operations not supported in TUI
/// mode")`. That is not a stub: the memory being served belongs to a trace the
/// TUI is stepping through, and letting a peer mutate it would make the
/// displayed run and the executed run two different things. It is also the
/// behaviour `remu64-protocol`'s client is built around — see its module
/// documentation on why a refused write must never become `Ok(())` — so this
/// server is the reference peer that refusal is tested against.
///
/// # It never blocks, and that is what shapes it
///
/// Everything here runs on the UI thread between frames. The listener and every
/// accepted socket are non-blocking, and
/// [`process_requests`](Self::process_requests) drains what has arrived and
/// returns; there are no threads. A client is served only as often as the event
/// loop calls in, so a peer that stops being polled simply waits — which is why
/// `remu64_protocol::RemoteMemory` puts a timeout on its socket rather than
/// trusting the link to answer.
///
/// A message type it does not expect gets **no reply at all** and the
/// connection is kept; the client's timeout is what resolves that.
pub struct ProtocolServer {
    listener: TcpListener,
    connections: Vec<Connection>,
}

impl ProtocolServer {
    /// Bind a non-blocking listener on **loopback only** (`127.0.0.1:port`).
    ///
    /// Loopback and not `0.0.0.0`: the protocol has no authentication, so
    /// anything that can connect can read the whole address space of whatever
    /// is being debugged. That is an acceptable property for a socket only a
    /// local tool can reach and for no other socket.
    ///
    /// # Loopback is no longer the only thing standing between a peer and a
    /// 4 GiB allocation
    ///
    /// It used to be. A `ReadRequest`'s `u32` size sized a `Vec` before
    /// anything was checked, and the frame length did the same in
    /// `remu64_protocol::read_message_from_stream`, so 13 bytes from any local
    /// process bought a 4 GiB reservation on the UI thread. Both are now bounded
    /// by [`remu64_protocol::MAX_MESSAGE_BYTES`], which is a refusal naming the
    /// limit rather than a clamp. The bind is still the thing that decides *who
    /// may ask*, and it is still what makes an unauthenticated protocol
    /// tolerable; it is no longer what decides how much a question costs.
    ///
    /// Pass `0` to let the OS pick a free port and ask
    /// [`local_addr`](Self::local_addr) which one it was — a fixed port races
    /// every other process on the machine.
    pub fn new(port: u16) -> Result<Self> {
        let listener = TcpListener::bind(format!("127.0.0.1:{}", port))?;
        listener.set_nonblocking(true)?;

        info!("Protocol server listening on port {}", port);

        Ok(ProtocolServer {
            listener,
            connections: Vec::new(),
        })
    }

    /// The address the listener actually bound to.
    ///
    /// `new(0)` asks the operating system for a free port, and without this
    /// there is no way to learn which one it picked. That matters for anything
    /// with a test around it: a fixed port races every other process on the
    /// machine, and losing the race turns into a failure that has nothing to do
    /// with the code under test.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept whatever has connected and answer whatever has arrived, against
    /// `memory` as it stands right now.
    ///
    /// Call it once per frame. It never blocks and it never waits for a partial
    /// message: a frame that arrives in pieces stays buffered on its connection
    /// until a later call completes it.
    ///
    /// # `memory` is re-supplied every call on purpose
    ///
    /// The server holds no reference to the address space between calls, so the
    /// caller is free to seek the trace, rebuild the engine from a snapshot, or
    /// reload the config in between — each poll serves the memory of the moment
    /// rather than a stale borrow. The consequence a peer must understand is
    /// that two reads are not guaranteed to come from the same instant, which
    /// is the same reason `RemoteMemory` refuses to cache.
    ///
    /// A connection is dropped when it closes, when sending its reply fails, or
    /// when its stream produces bytes that do not parse as a message — at that
    /// point the framing is unrecoverable and reading on is how one address's
    /// bytes get returned for another's.
    pub fn process_requests<M: MemoryTrait>(&mut self, memory: &M) {
        // Accept new connections
        loop {
            match self.listener.accept() {
                Ok((stream, addr)) => {
                    debug!("New connection from {}", addr);
                    if !configure_accepted(&stream, addr) {
                        continue;
                    }
                    self.connections.push(Connection::new(stream));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => {
                    error!("Failed to accept connection: {}", e);
                    break;
                }
            }
        }

        // Process requests from existing connections
        self.connections.retain_mut(|conn| {
            loop {
                match conn.try_read_message() {
                    Ok(Some(message)) => {
                        let response = match message {
                            ProtocolMessage::ReadRequest { address, size } => {
                                // debug!("Read request: addr=0x{:x}, size={}", address, size);

                                // `size` is a `u32` off the wire, and this used
                                // to size the buffer directly: 13 bytes of
                                // request bought a 4 GiB reservation on the UI
                                // thread. The bound is not invented here — a
                                // reply longer than `MAX_READ_BYTES` is one no
                                // peer may accept, so filling the buffer could
                                // not help anyway.
                                //
                                // It refuses rather than clamping. Returning
                                // the first `MAX_READ_BYTES` of a larger read
                                // with an `Ok` would be a wrong answer the
                                // client cannot detect; the client treats a
                                // short read as a dead link precisely so that
                                // it never has to.
                                if size as usize > MAX_READ_BYTES {
                                    ProtocolMessage::ReadResponse {
                                        result: Err(format!(
                                            "Read of {size} bytes at {address:#x} refused: \
                                             over the {MAX_READ_BYTES}-byte limit one \
                                             response can carry"
                                        )),
                                    }
                                } else {
                                    let mut buffer = vec![0u8; size as usize];
                                    let result = memory.read(address, &mut buffer);

                                    match result {
                                        Ok(()) => {
                                            ProtocolMessage::ReadResponse { result: Ok(buffer) }
                                        }
                                        Err(e) => ProtocolMessage::ReadResponse {
                                            result: Err(format!("Read failed: {}", e)),
                                        },
                                    }
                                }
                            }
                            ProtocolMessage::WriteRequest { address, data } => {
                                debug!(
                                    "Write request: addr=0x{:x}, size={} (rejected - read-only)",
                                    address,
                                    data.len()
                                );

                                ProtocolMessage::WriteResponse {
                                    result: Err(
                                        "Write operations not supported in TUI mode".to_string()
                                    ),
                                }
                            }
                            _ => {
                                warn!("Unexpected message type from client");
                                break; // Keep connection
                            }
                        };

                        // Send response
                        if let Err(e) = write_message_to_stream(&mut conn.stream, &response) {
                            debug!("Failed to send response: {}", e);
                            return false; // Remove connection
                        }
                    }
                    Ok(None) => break, // No complete message yet
                    Err(e) => {
                        debug!("Connection closed: {}", e);
                        return false; // Remove connection
                    }
                };
            }
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket whose two options fail on demand.
    ///
    /// Neither `set_nonblocking` nor `set_nodelay` fails on a healthy loopback
    /// `TcpStream`, and there is no safe way to hand the accept path a broken
    /// one, so the branch is reached through the trait instead. That is the
    /// whole reason [`AcceptedSocket`] exists.
    struct FlakySocket {
        nonblocking: bool,
        nodelay: bool,
    }

    impl AcceptedSocket for FlakySocket {
        fn set_nonblocking(&self, _nonblocking: bool) -> std::io::Result<()> {
            if self.nonblocking {
                Ok(())
            } else {
                Err(std::io::Error::other("no"))
            }
        }

        fn set_nodelay(&self, _nodelay: bool) -> std::io::Result<()> {
            if self.nodelay {
                Ok(())
            } else {
                Err(std::io::Error::other("no"))
            }
        }
    }

    fn peer() -> SocketAddr {
        "127.0.0.1:9".parse().unwrap()
    }

    /// The defect: this call was `stream.set_nodelay(true).unwrap()`, four
    /// lines below a `set_nonblocking` failure that was handled. A transient
    /// `setsockopt` failure on one accepted connection took down the whole TUI,
    /// losing the trace the user was stepping through.
    ///
    /// Against that code this test does not fail an assertion, it panics inside
    /// the function under test — which is exactly the report wanted.
    #[test]
    fn a_nodelay_failure_keeps_the_connection() {
        let kept = configure_accepted(
            &FlakySocket {
                nonblocking: true,
                nodelay: false,
            },
            peer(),
        );
        assert!(
            kept,
            "Nagle staying on costs latency, not correctness, so the peer is \
             still served"
        );
    }

    /// The asymmetry is deliberate and this pins it: a socket that cannot be
    /// made non-blocking has no place in an event loop that must not block, so
    /// it is dropped rather than kept and logged.
    #[test]
    fn a_nonblocking_failure_drops_the_connection() {
        let kept = configure_accepted(
            &FlakySocket {
                nonblocking: false,
                nodelay: true,
            },
            peer(),
        );
        assert!(!kept, "a blocking socket would stall the whole UI thread");
    }

    /// And the ordinary case still succeeds, so neither branch above is reached
    /// by a socket that is fine.
    #[test]
    fn a_healthy_socket_is_kept() {
        assert!(configure_accepted(
            &FlakySocket {
                nonblocking: true,
                nodelay: true,
            },
            peer(),
        ));
    }
}
