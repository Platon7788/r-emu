//! The client from `remu64-protocol` against the server that actually exists.
//!
//! `remote_memory_test.rs` compares an engine over `RemoteMemory` with an
//! engine over `OwnedMemory`, but it does so against a peer written in the same
//! file — which proves the client agrees with the test's idea of a server. This
//! closes the loop against `remu64_tui::ProtocolServer`: the same 146 lines the
//! TUI runs, including the one behaviour a remote-memory client most needs to
//! get right, which is that **every write is refused**.
//!
//! The listener binds to port 0 and the assigned port is read back, so nothing
//! here races another process for a fixed number, and every wait has a ceiling.

use remu64::memory::MemoryTrait;
use remu64::{EmulatorError, OwnedMemory, Permission};
use remu64_protocol::RemoteMemory;
use remu64_tui::ProtocolServer;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const BASE: u64 = 0x0001_4000_0000;
const PAGE: usize = 0x1000;
const DEADLINE: Duration = Duration::from_secs(20);

/// Bytes with no run of repeats, so a client that returned the wrong offset,
/// truncated, or padded would be caught rather than accidentally matching.
fn pattern() -> Vec<u8> {
    (0..PAGE)
        .map(|i| (i as u64).wrapping_mul(0x9E37_79B9) as u8 ^ (i >> 5) as u8)
        .collect()
}

#[test]
fn the_real_server_serves_reads_and_refuses_every_write() {
    let bytes = pattern();

    let mut memory = OwnedMemory::new();
    memory.map(BASE, PAGE, Permission::ALL).unwrap();
    memory.write_code(BASE, &bytes).unwrap();

    let server = ProtocolServer::new(0).expect("binds an ephemeral port");
    let addr = server.local_addr().expect("reports the assigned port");
    assert_ne!(addr.port(), 0, "port 0 must be resolved to a real one");

    // `ProtocolServer` is a poll-driven object with no thread of its own — the
    // TUI calls `process_requests` from its event loop — so the test supplies
    // the loop, with a stop flag and a sleep so it neither spins nor outlives
    // the test.
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let (started_tx, started_rx) = mpsc::channel();
    let pump = thread::spawn(move || {
        let mut server = server;
        started_tx.send(()).ok();
        while !thread_stop.load(Ordering::SeqCst) {
            server.process_requests(&memory);
            thread::sleep(Duration::from_millis(1));
        }
    });
    started_rx
        .recv_timeout(DEADLINE)
        .expect("the server loop starts");

    let mut client: RemoteMemory = RemoteMemory::connect(addr).expect("connects");
    client.declare_region(BASE, PAGE, Permission::ALL).unwrap();

    // Reads come back byte-exact, at several offsets and widths.
    for (offset, len) in [(0usize, 16usize), (0x37, 1), (0x800, 0x100), (0xFF0, 16)] {
        let mut buf = vec![0u8; len];
        client
            .read(BASE + offset as u64, &mut buf)
            .unwrap_or_else(|e| panic!("read at +{offset:#x} failed: {e}"));
        assert_eq!(
            buf,
            &bytes[offset..offset + len],
            "wrong bytes for a {len}-byte read at +{offset:#x}"
        );
    }

    // The whole point. The server says no; the caller hears it.
    let err = client
        .write(BASE, &[0xFF; 4])
        .expect_err("ProtocolServer refuses every write — that must reach the caller");
    assert!(
        err.to_string()
            .contains("Write operations not supported in TUI mode"),
        "the server's own words must survive to the caller, got: {err}"
    );
    assert!(
        !matches!(
            err,
            EmulatorError::UnmappedMemory { .. } | EmulatorError::PermissionDenied { .. }
        ),
        "a refusal must not be dressed up as a fault a hook would try to repair: {err:?}"
    );
    assert_eq!(client.remote_writes(), 0);

    // And the refusal changed nothing on the far side.
    let mut after = [0u8; 4];
    client.read(BASE, &mut after).unwrap();
    assert_eq!(after, bytes[..4], "the refused write reached memory anyway");

    // A read the server cannot satisfy comes back as an error carrying what it
    // said, not as zeros.
    client
        .declare_region(BASE + PAGE as u64, PAGE, Permission::ALL)
        .unwrap();
    let mut buf = [0xABu8; 8];
    let err = client
        .read(BASE + PAGE as u64, &mut buf)
        .expect_err("the server has nothing mapped there");
    assert!(
        err.to_string().contains("Read failed"),
        "the server's message must survive, got: {err}"
    );
    assert_eq!(buf, [0xABu8; 8], "a failed read must not touch the buffer");

    drop(client);
    stop.store(true, Ordering::SeqCst);
    let started = Instant::now();
    pump.join().expect("the server loop stops");
    assert!(
        started.elapsed() < DEADLINE,
        "the server loop took {:?} to stop",
        started.elapsed()
    );
}

/// A `ReadRequest`'s `size` is a `u32` the peer chose, and the server used to
/// size a `Vec` from it before anything was checked — 13 bytes on the wire, up
/// to 4 GiB reserved on the UI thread of whatever the user was debugging.
///
/// Driven with a raw socket rather than through `RemoteMemory`, because the
/// client now refuses to *send* such a request; the server has to refuse to
/// serve one regardless of who is speaking to it.
///
/// The size asked for here is 64 MiB and not 4 GiB deliberately: against the
/// unfixed server this test really does make the allocation, and a test whose
/// failure mode is an allocator abort proves nothing. 64 MiB is over the limit,
/// which is all the branch needs.
#[test]
fn the_real_server_refuses_a_read_larger_than_a_reply_can_carry() {
    use remu64_protocol::{
        MAX_READ_BYTES, ProtocolMessage, read_message_from_stream, write_message_to_stream,
    };
    use std::net::TcpStream;

    let mut memory = OwnedMemory::new();
    memory.map(BASE, PAGE, Permission::ALL).unwrap();

    let server = ProtocolServer::new(0).expect("binds an ephemeral port");
    let addr = server.local_addr().expect("reports the assigned port");

    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let (started_tx, started_rx) = mpsc::channel();
    let pump = thread::spawn(move || {
        let mut server = server;
        started_tx.send(()).ok();
        while !thread_stop.load(Ordering::SeqCst) {
            server.process_requests(&memory);
            thread::sleep(Duration::from_millis(1));
        }
    });
    started_rx
        .recv_timeout(DEADLINE)
        .expect("the server loop starts");

    let mut raw = TcpStream::connect(addr).expect("connects");
    raw.set_read_timeout(Some(DEADLINE)).unwrap();
    write_message_to_stream(
        &mut raw,
        &ProtocolMessage::ReadRequest {
            address: BASE,
            size: 64 * 1024 * 1024,
        },
    )
    .expect("the request goes out");

    let reply = read_message_from_stream(&mut raw).expect("the server answers rather than dying");
    let ProtocolMessage::ReadResponse { result } = reply else {
        panic!("a ReadRequest must be answered with a ReadResponse, got {reply:?}");
    };
    let message = result.expect_err("a read over the limit must be refused, not served");
    assert!(
        message.contains(&MAX_READ_BYTES.to_string()),
        "the refusal must name the limit rather than reporting whatever the \
         memory layer said about an allocation that should never have \
         happened, got: {message}"
    );

    // The connection survives the refusal: an over-large read is a bad request,
    // not broken framing, so the peer is still owed answers.
    write_message_to_stream(
        &mut raw,
        &ProtocolMessage::ReadRequest {
            address: BASE,
            size: 4,
        },
    )
    .expect("the follow-up goes out");
    let reply = read_message_from_stream(&mut raw).expect("the connection is still alive");
    assert!(
        matches!(reply, ProtocolMessage::ReadResponse { result: Ok(ref d) } if d.len() == 4),
        "a refused read must not cost the connection, got {reply:?}"
    );

    drop(raw);
    stop.store(true, Ordering::SeqCst);
    pump.join().expect("the server loop stops");
}
