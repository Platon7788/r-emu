use anyhow::Result;
use remu64::memory::MemoryTrait;
use remu64_protocol::{ProtocolMessage, write_message_to_stream};
use std::io::{ErrorKind, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use tracing::{debug, error, info, warn};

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
    /// Loopback and not `0.0.0.0`: the protocol has no authentication and no
    /// framing limit, so anything that can connect can read the whole address
    /// space of whatever is being debugged and can make the server allocate
    /// from a length it chose. Those are acceptable properties for a socket
    /// only a local tool can reach and for no other socket.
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
                    if let Err(e) = stream.set_nonblocking(true) {
                        error!("Failed to set stream nonblocking: {}", e);
                        continue;
                    }
                    stream.set_nodelay(true).unwrap();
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

                                let mut buffer = vec![0u8; size as usize];
                                let result = memory.read(address, &mut buffer);

                                match result {
                                    Ok(()) => ProtocolMessage::ReadResponse { result: Ok(buffer) },
                                    Err(e) => ProtocolMessage::ReadResponse {
                                        result: Err(format!("Read failed: {}", e)),
                                    },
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
