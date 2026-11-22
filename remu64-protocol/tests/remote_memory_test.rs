//! The client is verified against the engine, not against its own wire format.
//!
//! `remu64-protocol` already had six tests proving its messages serialise and
//! deserialise, and every one of them passed throughout the years in which no
//! client existed. A round-trip test cannot fail for the reason that mattered,
//! so this file does not write another one.
//!
//! What it does instead is the standard `trace_delta_test.rs` set: **run the
//! same program twice — once over `OwnedMemory`, once over `RemoteMemory`
//! talking to a peer holding the same bytes — and require the engine's state to
//! be identical, register by register and flag by flag, at every instruction
//! boundary.** A client that dropped a write, padded a short read, cached
//! stale bytes or fabricated a permission cannot make the two runs agree.
//!
//! Alongside that, six properties a single-pass comparison would miss:
//!
//! 1. **The peer's refusal reaches the caller.** A store to a refusing peer
//!    fails, carrying what the peer said, and the peer's bytes do not change.
//!    (`protocol_client_against_real_server.rs` over in `remu64-tui` runs the
//!    same check against the actual `ProtocolServer` rather than the peer in
//!    this file.)
//! 2. **A refused *read* is not dressed up as a repairable fault** either, and
//!    the peer's message survives.
//! 3. **There is no cache.** The peer's bytes are changed underneath a
//!    connected client and the next read must see the change.
//! 4. **A short read is not padded.** A peer that answers fewer bytes than
//!    asked produces an error, not a half-filled buffer.
//! 5. **Nothing is invented locally.** An undeclared address faults before a
//!    request goes out; `map`/`unmap`/`protect` are refused.
//! 6. **`CowMemory` over the client is a working answer to a refusing peer** —
//!    the documented one — and it matches `CowMemory<OwnedMemory>` boundary for
//!    boundary while sending the peer no writes at all.
//!
//! Floors sit under the comparison, because a comparison that ran zero
//! instructions or made zero remote reads would satisfy "everything compared,
//! compared" perfectly. There is no bucket here for "could not compare this":
//! the number of `CpuState` fields compared is asserted exactly, and the state
//! lists must be the same length.
//!
//! Every socket in this file binds to port 0 and reads the assigned port back,
//! and every wait has a ceiling. A hung test costs the whole gate.

use iced_x86::code_asm::*;
use remu64::cpu::{CpuState, DescriptorTableRegister, SegmentDescriptor};
use remu64::memory::{MemoryTrait, PermissionSpan};
use remu64::{
    CowMemory, Engine, EngineMode, HookAction, HookManager, OwnedMemory, Permission,
    error::EmulatorError,
};
use remu64_protocol::{ProtocolMessage, RemoteMemory, write_message_to_stream};
use std::io::{ErrorKind, Read};
use std::marker::PhantomData;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CODE: u64 = 0x1000;
const DATA: u64 = 0x8000;
const STACK: u64 = 0x9000;
const PAGE: usize = 0x1000;

/// Floors. A run that executed nothing, or a client that answered everything
/// out of one cached fetch, must fail rather than pass quietly.
///
/// Measured on the program above: 44 instruction boundaries, 53 remote reads,
/// 11 remote writes, 759 bytes fetched and 79 stored. The floors sit just under
/// those, so shrinking the program past the point where it exercises anything
/// fails here rather than passing on a comparison of almost nothing.
const MIN_INSTRUCTIONS: usize = 40;
const MIN_REMOTE_READS: u64 = 40;
const MIN_REMOTE_WRITES: u64 = 10;

/// Every scalar `CpuState` compares as: 16 GPRs, 32 YMMs, 8 mask registers,
/// MXCSR, RIP, RFLAGS, 6 segment descriptors, 13 x87 fields, GDTR, IDTR, LDTR,
/// CR0, TSC. Asserted, not merely counted — a field dropped from
/// `compare_states` is a field nobody is checking.
const CPU_STATE_FIELDS: usize = 83;

/// Ceiling on anything that waits on another thread.
const DEADLINE: Duration = Duration::from_secs(20);

// ---------------------------------------------------------------------------
// The program
// ---------------------------------------------------------------------------

/// Chosen so the two runs differ if *anything* about the remote memory is
/// wrong: reads and writes of four widths, a loop so RIP goes backwards, a
/// value read back after being written (a dropped store shows up immediately),
/// a vector register, the x87 stack, MXCSR loaded from memory the guest wrote,
/// and the implicit stack traffic of PUSH/POP.
fn program() -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");

    a.mov(rax, 0x1122_3344_5566_7788u64).unwrap();
    a.mov(qword_ptr(rdi), rax).unwrap(); // write 8
    a.mov(rbx, qword_ptr(rdi)).unwrap(); // read 8 — a dropped store dies here
    a.add(rbx, 1).unwrap();
    a.xor(rcx, rcx).unwrap();

    let mut top = a.create_label();
    a.set_label(&mut top).unwrap();
    a.mov(rdx, qword_ptr(rdi + 8)).unwrap(); // read 8, x4
    a.add(rdx, rbx).unwrap();
    a.mov(qword_ptr(rdi + 8), rdx).unwrap(); // write 8, x4
    a.inc(rcx).unwrap();
    a.cmp(rcx, 4).unwrap();
    a.jb(top).unwrap();

    a.movdqu(xmm0, xmmword_ptr(rdi)).unwrap(); // read 16
    a.paddq(xmm0, xmm0).unwrap();
    a.movdqu(xmmword_ptr(rdi + 0x20), xmm0).unwrap(); // write 16

    a.rdtsc().unwrap();

    a.fld1().unwrap();
    a.fstp(qword_ptr(rdi + 0x40)).unwrap(); // write 8

    a.mov(dword_ptr(rdi + 0x50), 0x9F80).unwrap(); // write 4
    a.ldmxcsr(dword_ptr(rdi + 0x50)).unwrap(); // read 4

    a.mov(word_ptr(rdi + 0x60), 0xBEEFu32).unwrap(); // write 2
    a.movzx(r8d, word_ptr(rdi + 0x60)).unwrap(); // read 2
    a.mov(byte_ptr(rdi + 0x70), 0x5Au32).unwrap(); // write 1
    a.movzx(r9d, byte_ptr(rdi + 0x70)).unwrap(); // read 1

    a.push(rax).unwrap(); // write 8
    a.pop(rsi).unwrap(); // read 8

    a.assemble(CODE).expect("encodes")
}

/// The three regions, identical for both runs. One list, so the local and the
/// remote engine cannot drift apart in their layout.
const LAYOUT: [(u64, usize, Permission); 3] = [
    (CODE, PAGE, Permission::ALL),
    (DATA, PAGE, Permission::READ.union(Permission::WRITE)),
    (STACK, PAGE, Permission::READ.union(Permission::WRITE)),
];

fn owned_backing(code: &[u8]) -> OwnedMemory {
    let mut memory = OwnedMemory::new();
    for (addr, size, perms) in LAYOUT {
        memory.map(addr, size, perms).unwrap();
    }
    memory.write_code(CODE, code).unwrap();
    memory
}

fn prepare<M: MemoryTrait>(engine: &mut Engine<M>) {
    engine.reg_write(remu64::Register::RDI, DATA);
    engine.reg_write(remu64::Register::RSP, STACK + 0x800);
}

// ---------------------------------------------------------------------------
// A peer
// ---------------------------------------------------------------------------

/// What the peer does with a `WriteRequest`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WritePolicy {
    /// Apply it, like a debugger that owns the process.
    Accept,
    /// Refuse it, the way `remu64-tui`'s server does.
    Refuse,
}

/// How many bytes the peer returns for a read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPolicy {
    Honest,
    /// Return one byte fewer than asked, for any read of more than one byte.
    Short,
}

/// A server in a thread, holding an `OwnedMemory` the test can reach into.
///
/// Binds to port 0 and reports the port the OS assigned, so nothing here
/// depends on a fixed number or on the machine being idle. Every blocking call
/// inside has a timeout, and `stop` is checked on each of them, so the thread
/// cannot outlive the test.
struct Peer {
    addr: SocketAddr,
    memory: Arc<Mutex<OwnedMemory>>,
    // Counts decoded requests before answering them, including refusals.
    requests: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Peer {
    fn new(memory: OwnedMemory, writes: WritePolicy, reads: ReadPolicy) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("binds an ephemeral port");
        let addr = listener.local_addr().expect("has a local address");
        listener.set_nonblocking(true).unwrap();

        let memory = Arc::new(Mutex::new(memory));
        let requests = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let thread_memory = Arc::clone(&memory);
        let thread_requests = Arc::clone(&requests);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !thread_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        serve(
                            stream,
                            &thread_memory,
                            &thread_stop,
                            &thread_requests,
                            writes,
                            reads,
                        );
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            memory,
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn client(&self) -> RemoteMemory {
        let mut client = RemoteMemory::connect(self.addr).expect("connects to the peer");
        for (addr, size, perms) in LAYOUT {
            client.declare_region(addr, size, perms).unwrap();
        }
        client
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            // The thread's every blocking call has a sub-second timeout and
            // rechecks `stop`, so this join is bounded in practice; the
            // assertion is here so that if that ever stops being true the test
            // says so instead of hanging the gate.
            let started = Instant::now();
            let _ = handle.join();
            assert!(
                started.elapsed() < DEADLINE,
                "the peer thread took {:?} to stop",
                started.elapsed()
            );
        }
    }
}

/// Fill `buf` completely, tolerating an idle socket but not an unbounded wait.
///
/// `read_exact` cannot be used here and the reason is a trap worth naming: on
/// Windows an accepted socket **inherits the listener's non-blocking mode**, so
/// the streams this peer serves are non-blocking whatever the timeouts say.
/// `read_exact` on a non-blocking socket that has delivered half a frame
/// returns `WouldBlock` and *discards the bytes it already consumed* — after
/// which the next call reads the middle of a message as a length prefix and the
/// connection is silently out of step for good. That is precisely how the first
/// version of this file failed: one exchange worked, every later one timed out.
///
/// So framing is done by hand: partial progress is kept, an idle socket is
/// waited on up to `deadline`, and a frame that does not complete in time ends
/// the connection rather than resynchronising on garbage.
fn read_fully(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
    deadline: Duration,
) -> bool {
    let started = Instant::now();
    let mut filled = 0usize;

    while filled < buf.len() {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return false,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                // Idle between frames is normal; idle *inside* one is not, but
                // both are bounded so the thread can never outlive the test.
                if stop.load(Ordering::SeqCst) || started.elapsed() > deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }

    true
}

fn serve(
    stream: TcpStream,
    memory: &Arc<Mutex<OwnedMemory>>,
    stop: &Arc<AtomicBool>,
    requests: &AtomicUsize,
    writes: WritePolicy,
    reads: ReadPolicy,
) {
    stream.set_nodelay(true).unwrap();
    // Undo the non-blocking mode inherited from the listener (see
    // `read_fully`), then bound every blocking call so the thread still
    // notices `stop`.
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let mut stream = stream;

    loop {
        if stop.load(Ordering::SeqCst) {
            return;
        }

        // The length prefix may wait as long as the test does; a client that
        // has nothing to ask is not a broken one.
        let mut len_buf = [0u8; 4];
        if !read_fully(&mut stream, &mut len_buf, stop, DEADLINE) {
            return;
        }
        let len = u32::from_le_bytes(len_buf) as usize;
        // A frame this peer would never send. Refusing to allocate for it keeps
        // a desynchronised stream from turning into a multi-gigabyte `vec!`.
        if len > 1 << 20 {
            return;
        }
        // Once the prefix is in, the body is already on its way: a short ceiling.
        let mut body = vec![0u8; len];
        if !read_fully(&mut stream, &mut body, stop, Duration::from_secs(2)) {
            return;
        }
        let Ok(request) = ProtocolMessage::deserialize(&body) else {
            return;
        };
        requests.fetch_add(1, Ordering::SeqCst);

        let response = match request {
            ProtocolMessage::ReadRequest { address, size } => {
                let wanted = match reads {
                    ReadPolicy::Honest => size as usize,
                    ReadPolicy::Short => (size as usize).saturating_sub(1),
                };
                let mut buf = vec![0u8; wanted];
                let guard = memory.lock().unwrap();
                match guard.read(address, &mut buf) {
                    Ok(()) => ProtocolMessage::ReadResponse { result: Ok(buf) },
                    Err(e) => ProtocolMessage::ReadResponse {
                        result: Err(format!("Read failed: {e}")),
                    },
                }
            }
            ProtocolMessage::WriteRequest { address, data } => match writes {
                WritePolicy::Accept => {
                    let mut guard = memory.lock().unwrap();
                    match guard.write(address, &data) {
                        Ok(()) => ProtocolMessage::WriteResponse { result: Ok(()) },
                        Err(e) => ProtocolMessage::WriteResponse {
                            result: Err(format!("Write failed: {e}")),
                        },
                    }
                }
                WritePolicy::Refuse => ProtocolMessage::WriteResponse {
                    result: Err("Write operations not supported in TUI mode".to_string()),
                },
            },
            _ => return,
        };

        if write_message_to_stream(&mut stream, &response).is_err() {
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// The witness
// ---------------------------------------------------------------------------

/// Records `engine.cpu` at every instruction boundary. Generic over the
/// memory, so both runs are sampled by the same code at the same instants —
/// the one thing the two runs must share for the comparison to be about
/// anything.
struct Witness<M: MemoryTrait> {
    states: Vec<CpuState>,
    _memory: PhantomData<M>,
}

impl<M: MemoryTrait> Witness<M> {
    fn new() -> Self {
        Self {
            states: Vec::new(),
            _memory: PhantomData,
        }
    }
}

impl<M: MemoryTrait> HookManager<M> for Witness<M> {
    fn on_code(
        &mut self,
        engine: &mut Engine<M>,
        _address: u64,
        _size: usize,
    ) -> remu64::Result<HookAction> {
        self.states.push(engine.cpu.clone());
        Ok(HookAction::Continue)
    }
}

fn run<M: MemoryTrait>(memory: M, code_len: usize) -> (Engine<M>, Vec<CpuState>) {
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);
    prepare(&mut engine);

    let mut witness = Witness::new();
    engine
        .emu_start_with_hooks(CODE, CODE + code_len as u64, 0, 0, &mut witness)
        .expect("the program runs to its until-address");

    let mut states = witness.states;
    states.push(engine.context_save());
    (engine, states)
}

// ---------------------------------------------------------------------------
// Field-by-field comparison — the same 83 fields `trace_delta_test` compares
// ---------------------------------------------------------------------------

fn segments(s: &CpuState) -> [SegmentDescriptor; 6] {
    [
        s.segments.cs,
        s.segments.ds,
        s.segments.es,
        s.segments.fs,
        s.segments.gs,
        s.segments.ss,
    ]
}

fn seg_tuple(s: &SegmentDescriptor) -> (u16, u64, u32, u16) {
    (s.selector, s.base, s.limit, s.attributes)
}

fn dtr_tuple(d: &DescriptorTableRegister) -> (u64, u16) {
    (d.base, d.limit)
}

/// Compare two CPU states field by field and return how many fields were
/// compared. Panics on the first difference, naming it.
fn compare_states(label: &str, got: &CpuState, want: &CpuState) -> usize {
    let mut compared = 0usize;
    macro_rules! cmp {
        ($what:expr, $a:expr, $b:expr) => {{
            compared += 1;
            assert_eq!($a, $b, "{label}: {} differs", $what);
        }};
    }

    for i in 0..16 {
        cmp!(format!("regs[{i}]"), got.regs[i], want.regs[i]);
    }
    for i in 0..32 {
        cmp!(format!("ymm_regs[{i}]"), got.ymm_regs[i], want.ymm_regs[i]);
    }
    for i in 0..8 {
        cmp!(format!("k_regs[{i}]"), got.k_regs[i], want.k_regs[i]);
    }
    cmp!("mxcsr", got.mxcsr, want.mxcsr);
    cmp!("rip", got.rip, want.rip);
    cmp!("rflags", got.rflags.bits(), want.rflags.bits());

    let (got_segs, want_segs) = (segments(got), segments(want));
    for i in 0..6 {
        cmp!(
            format!("segments[{i}]"),
            seg_tuple(&got_segs[i]),
            seg_tuple(&want_segs[i])
        );
    }

    for i in 0..8 {
        cmp!(
            format!("fpu.st_regs[{i}]"),
            got.fpu.st_regs[i],
            want.fpu.st_regs[i]
        );
    }
    cmp!("fpu.top", got.fpu.top, want.fpu.top);
    cmp!(
        "fpu.control_word",
        got.fpu.control_word,
        want.fpu.control_word
    );
    cmp!("fpu.status_word", got.fpu.status_word, want.fpu.status_word);
    cmp!("fpu.tag_word", got.fpu.tag_word, want.fpu.tag_word);
    cmp!(
        "fpu.last_instruction_pointer",
        got.fpu.last_instruction_pointer,
        want.fpu.last_instruction_pointer
    );

    cmp!("gdtr", dtr_tuple(&got.gdtr), dtr_tuple(&want.gdtr));
    cmp!("idtr", dtr_tuple(&got.idtr), dtr_tuple(&want.idtr));
    cmp!("ldtr", got.ldtr, want.ldtr);
    cmp!("cr0", got.cr0, want.cr0);
    cmp!("tsc", got.tsc, want.tsc);

    compared
}

// ---------------------------------------------------------------------------
// The test that matters
// ---------------------------------------------------------------------------

#[test]
fn engine_over_remote_matches_engine_over_owned() {
    let code = program();

    // The local run.
    let (local_engine, local_states) = run(owned_backing(&code), code.len());

    // The remote run, against a peer holding the same bytes.
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Accept,
        ReadPolicy::Honest,
    );
    let (remote_engine, remote_states) = run(peer.client(), code.len());

    // Floors first: a comparison over nothing would otherwise pass perfectly.
    assert!(
        local_states.len() >= MIN_INSTRUCTIONS,
        "only {} instruction boundaries; the program is not exercising anything",
        local_states.len()
    );
    assert_eq!(
        local_states.len(),
        remote_states.len(),
        "the two runs did not execute the same number of instructions"
    );

    let reads = remote_engine.memory.remote_reads();
    let writes = remote_engine.memory.remote_writes();
    assert!(
        reads >= MIN_REMOTE_READS,
        "only {reads} remote reads for {} instructions — is something caching?",
        remote_states.len()
    );
    // One fetch per instruction at least: a client that served the whole run
    // from one cached fetch would sail through the state comparison, and this
    // is the assertion that stops it.
    assert!(
        reads >= remote_states.len() as u64 - 1,
        "{reads} remote reads for {} instruction boundaries — fewer than one \
         fetch per instruction means bytes came from somewhere other than the peer",
        remote_states.len()
    );
    assert!(
        writes >= MIN_REMOTE_WRITES,
        "only {writes} remote writes; the program's stores are not reaching the peer"
    );
    assert_eq!(remote_engine.memory.poisoned(), None, "the link went bad");

    // The comparison. Every boundary, every field.
    let mut compared = 0usize;
    for (i, (want, got)) in local_states.iter().zip(remote_states.iter()).enumerate() {
        compared += compare_states(&format!("boundary {i}"), got, want);
    }
    assert_eq!(
        compared,
        CPU_STATE_FIELDS * local_states.len(),
        "a field went missing from the comparison"
    );

    // And the memory the two runs left behind, read back through each backing.
    let mut local_data = vec![0u8; 0x100];
    let mut remote_data = vec![0u8; 0x100];
    local_engine.memory.read(DATA, &mut local_data).unwrap();
    remote_engine.memory.read(DATA, &mut remote_data).unwrap();
    assert_eq!(
        local_data, remote_data,
        "the two runs left different bytes in memory"
    );
    assert_ne!(
        local_data,
        vec![0u8; 0x100],
        "the program wrote nothing, so comparing what it wrote proves nothing"
    );

    drop(peer);
}

// ---------------------------------------------------------------------------
// The properties a single-pass comparison would miss
// ---------------------------------------------------------------------------

/// A peer that refuses writes must produce an error, not a silent success.
///
/// This is the whole design question of the client: the only server in this
/// workspace refuses every `WriteRequest`, and a client that reported `Ok(())`
/// would let a guest run on stores that never happened.
#[test]
fn a_refused_write_is_an_error_and_changes_nothing() {
    let code = program();
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Refuse,
        ReadPolicy::Honest,
    );
    let mut client = peer.client();

    let before = {
        let mut buf = [0u8; 8];
        client.read(DATA, &mut buf).unwrap();
        buf
    };

    let err = client
        .write(DATA, &[0xAA; 8])
        .expect_err("a refused write must not report success");
    let text = err.to_string();
    assert!(
        text.contains("Write operations not supported in TUI mode"),
        "the peer's own words must survive to the caller, got: {text}"
    );
    assert!(
        !matches!(
            err,
            EmulatorError::UnmappedMemory { .. } | EmulatorError::PermissionDenied { .. }
        ),
        "a peer refusal must not be dressed up as a repairable fault: {err:?}"
    );
    assert_eq!(
        client.remote_writes(),
        0,
        "a refused write must not be counted as one that landed"
    );

    let mut after = [0u8; 8];
    client.read(DATA, &mut after).unwrap();
    assert_eq!(
        before, after,
        "the peer's bytes changed despite the refusal"
    );

    drop(peer);
}

/// Running a whole program against the refusing peer must fail rather than
/// diverge quietly — the same defect seen from the engine's side.
#[test]
fn a_run_over_a_refusing_peer_fails_instead_of_diverging() {
    let code = program();
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Refuse,
        ReadPolicy::Honest,
    );

    let mut engine = Engine::new_memory(EngineMode::Mode64, peer.client());
    prepare(&mut engine);
    let mut witness = Witness::new();
    let result = engine.emu_start_with_hooks(CODE, CODE + code.len() as u64, 0, 0, &mut witness);

    let err = result.expect_err("a run whose stores are all refused must not report success");
    assert!(
        err.to_string()
            .contains("Write operations not supported in TUI mode"),
        "the failure must name what the peer said, got: {err}"
    );
    assert!(
        !witness.states.is_empty(),
        "the run stopped before executing anything, so it proves nothing about writes"
    );

    drop(peer);
}

/// There is no cache, and here is the test that would fail if one appeared
/// without invalidation: the peer's bytes change between two reads of the same
/// address, and the second read must see the change.
#[test]
fn reads_are_refetched_when_the_peer_changes_underneath() {
    let code = program();
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Accept,
        ReadPolicy::Honest,
    );
    let client = peer.client();

    let mut first = [0u8; 8];
    client.read(DATA, &mut first).unwrap();
    assert_eq!(first, [0u8; 8]);

    // Reach past the client entirely and change the peer's memory.
    peer.memory
        .lock()
        .unwrap()
        .write(DATA, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        .unwrap();

    let mut second = [0u8; 8];
    client.read(DATA, &mut second).unwrap();
    assert_eq!(
        second,
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        "the second read did not reach the peer — something is caching without invalidating"
    );
    assert_eq!(
        client.remote_reads(),
        2,
        "two reads of the same address must be two requests"
    );

    drop(peer);
}

/// A peer that returns fewer bytes than asked is a failure, not a partial
/// success padded out with whatever the buffer held.
#[test]
fn a_short_read_is_not_padded() {
    let code = program();
    let peer = Peer::new(owned_backing(&code), WritePolicy::Accept, ReadPolicy::Short);
    let client = peer.client();

    let mut buf = [0xCDu8; 8];
    let err = client
        .read(DATA, &mut buf)
        .expect_err("a short read must not report success");
    assert!(
        err.to_string().contains("with 7 bytes"),
        "the error must say what actually came back, got: {err}"
    );
    assert_eq!(
        buf, [0xCDu8; 8],
        "the buffer must be left alone, not partly filled"
    );
    assert!(
        client.poisoned().is_some(),
        "a broken frame length leaves the stream out of step; the link must not be reused"
    );
    assert_eq!(client.remote_reads(), 0);

    drop(peer);
}

/// Nothing is invented locally: an address the caller never declared faults
/// before any request goes out, and the three map-changing operations are
/// refused rather than faked.
#[test]
fn undeclared_memory_faults_locally_and_the_map_cannot_be_changed() {
    let code = program();
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Accept,
        ReadPolicy::Honest,
    );
    let mut client = peer.client();

    let mut buf = [0u8; 4];
    let err = client
        .read(0xDEAD_0000, &mut buf)
        .expect_err("an undeclared address must not be read");
    assert!(
        matches!(
            err,
            EmulatorError::UnmappedMemory {
                address: 0xDEAD_0000,
                size: 4,
                ..
            }
        ),
        "expected an ordinary unmapped fault, got {err:?}"
    );
    assert_eq!(
        client.remote_reads(),
        0,
        "the local declaration answered, so nothing should have gone on the wire"
    );

    // CODE is declared without WRITE only in the sense that it is ALL; use the
    // stack region, which is READ|WRITE, and a region that is not executable.
    assert!(
        !client
            .permissions(STACK)
            .unwrap()
            .contains(Permission::EXEC),
        "declared permissions must be the ones the caller declared"
    );
    assert!(client.permissions(0xDEAD_0000).is_err());

    for result in [
        client.map(0x2000, PAGE, Permission::ALL),
        client.unmap(CODE, PAGE),
        client.protect(DATA, PAGE, Permission::ALL),
    ] {
        let err = result.expect_err("the peer's map cannot be changed from here");
        assert!(
            matches!(err, EmulatorError::InvalidArgument(_)),
            "expected a refusal, got {err:?}"
        );
    }

    drop(peer);
}

/// A read the peer *refuses* must not be dressed up as a fault the engine
/// would try to repair, and the peer's own words must survive.
///
/// The address here is declared — the caller believes the peer has it — so the
/// local check passes and the request really goes out. What comes back is the
/// peer saying no, which is a different thing from "nothing is mapped there"
/// and must not be reported as if it were.
#[test]
fn a_refused_read_is_not_dressed_up_as_a_repairable_fault() {
    let code = program();
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Accept,
        ReadPolicy::Honest,
    );
    let mut client = peer.client();

    // A region the caller declares and the peer does not have.
    const GHOST: u64 = 0x2_0000;
    client.declare_region(GHOST, PAGE, Permission::ALL).unwrap();

    let mut buf = [0xEEu8; 8];
    let err = client
        .read(GHOST, &mut buf)
        .expect_err("the peer has nothing there");
    assert!(
        !matches!(
            err,
            EmulatorError::UnmappedMemory { .. } | EmulatorError::PermissionDenied { .. }
        ),
        "a peer refusal must not become a fault a hook would try to repair: {err:?}"
    );
    assert!(
        err.to_string().contains("Read failed"),
        "the peer's own message must survive to the caller, got: {err}"
    );
    assert_eq!(buf, [0xEEu8; 8], "a failed read must not touch the buffer");
    assert_eq!(client.remote_reads(), 0, "a refused read did not land");

    drop(peer);
}

/// The documented way to run a guest against a peer that refuses writes:
/// [`remu64::CowMemory`] over the client.
///
/// This is the ordinary case — the only server in this workspace refuses every
/// write — so the recommendation in the client's module docs needs a test, not
/// just a paragraph. The overlay takes the stores, the peer never sees one, and
/// the run must still match an engine over `CowMemory<OwnedMemory>` at every
/// instruction boundary.
///
/// Note what this is *not*: it is not a client pretending a write succeeded.
/// The bytes are really stored, in the overlay, and really read back — which is
/// why the states match. A client that swallowed the refusal would produce the
/// same `Ok` and a *different* run.
#[test]
fn a_cow_overlay_absorbs_the_stores_a_refusing_peer_will_not_take() {
    let code = program();

    let (_local_engine, local_states) = run(CowMemory::new(owned_backing(&code)), code.len());

    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Refuse,
        ReadPolicy::Honest,
    );
    let (remote_engine, remote_states) = run(CowMemory::new(peer.client()), code.len());

    assert!(local_states.len() >= MIN_INSTRUCTIONS);
    assert_eq!(local_states.len(), remote_states.len());

    let base = remote_engine.memory.base();
    assert_eq!(
        base.remote_writes(),
        0,
        "CowMemory must not have sent a single write to the peer"
    );
    assert!(
        base.remote_reads() > 0,
        "the pages still have to be faulted in from the peer"
    );
    assert_eq!(base.poisoned(), None);

    let mut compared = 0usize;
    for (i, (want, got)) in local_states.iter().zip(remote_states.iter()).enumerate() {
        compared += compare_states(&format!("boundary {i}"), got, want);
    }
    assert_eq!(compared, CPU_STATE_FIELDS * local_states.len());

    // And the peer's own bytes are untouched: the stores stayed in the overlay.
    let mut peer_data = vec![0u8; 0x100];
    peer.memory
        .lock()
        .unwrap()
        .read(DATA, &mut peer_data)
        .unwrap();
    assert_eq!(
        peer_data,
        vec![0u8; 0x100],
        "the peer's memory changed despite refusing every write"
    );

    drop(peer);
}

#[test]
fn permission_spans_follow_local_declarations_without_wire_requests() {
    const NO_ACCESS: u64 = 0x2_0000;
    let peer = Peer::new(
        owned_backing(&[0xC3]),
        WritePolicy::Refuse,
        ReadPolicy::Honest,
    );
    let mut client = peer.client();
    client
        .declare_region(NO_ACCESS, PAGE, Permission::empty())
        .unwrap();
    let page = PAGE as u64;

    for (at, wanted_end) in [
        (CODE - 1, CODE),
        (CODE + page, DATA),
        (STACK + page, NO_ACCESS),
        (NO_ACCESS + page, u64::MAX),
        (u64::MAX - 1, u64::MAX),
    ] {
        let answer = client.permission_span(at);
        assert!(
            matches!(answer, PermissionSpan::Unmapped { end } if end == wanted_end),
            "wrong gap at {at:#x}: {answer:?}"
        );
    }
    for (at, wanted_end, wanted_permissions) in [
        (CODE, CODE + page, Permission::ALL),
        (CODE + page - 1, CODE + page, Permission::ALL),
        (DATA + 17, STACK, Permission::READ | Permission::WRITE),
        (STACK, STACK + page, Permission::READ | Permission::WRITE),
        (NO_ACCESS, NO_ACCESS + page, Permission::empty()),
    ] {
        let answer = client.permission_span(at);
        assert!(
            matches!(answer, PermissionSpan::Mapped { end, permissions }
                if end == wanted_end && permissions.bits() == wanted_permissions.bits()),
            "wrong declaration at {at:#x}: {answer:?}"
        );
    }
    assert!(matches!(
        client.permission_span(u64::MAX),
        PermissionSpan::Unknown
    ));
    assert!(client.undeclare_region(DATA));
    assert!(
        matches!(client.permission_span(DATA), PermissionSpan::Unmapped { end } if end == STACK)
    );

    // The ordinary read is an in-order wire marker. The peer counts every
    // decoded request, including refusals that the client's counters omit.
    assert_eq!(client.read_u8(CODE).unwrap(), 0xC3);
    assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
    assert_eq!(client.remote_reads(), 1);
    assert_eq!(client.remote_writes(), 0);
}

#[test]
fn a_cow_write_copies_the_remote_page_in_one_round_trip() {
    let mut memory = owned_backing(&[0xC3]);
    memory.write_u8(DATA + 1, 0xA5).unwrap();
    let peer = Peer::new(memory, WritePolicy::Refuse, ReadPolicy::Honest);
    let mut cow = CowMemory::new(peer.client());

    cow.write_u8(DATA + 2, 0x5A).unwrap();
    assert_eq!(cow.read_u8(DATA + 1).unwrap(), 0xA5, "retain peer data");
    assert_eq!(cow.read_u8(DATA + 2).unwrap(), 0x5A, "store in the overlay");
    assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
    assert_eq!(cow.base().remote_reads(), 1);
    assert_eq!(cow.base().bytes_fetched(), PAGE as u64);
    assert_eq!(cow.base().remote_writes(), 0);
    assert_eq!(peer.memory.lock().unwrap().read_u8(DATA + 2).unwrap(), 0);
}

#[test]
fn a_peer_refusal_during_cow_copy_does_not_publish_an_overlay() {
    // A caller may declare a range the peer cannot serve. A metadata proof
    // preserves the declaration, not a promise that its bytes will arrive.
    const DECLARED_ONLY: u64 = 0x2_0000;
    let peer = Peer::new(
        owned_backing(&[0xC3]),
        WritePolicy::Refuse,
        ReadPolicy::Honest,
    );
    let mut client = peer.client();
    client
        .declare_region(DECLARED_ONLY, PAGE, Permission::ALL)
        .unwrap();
    let mut cow = CowMemory::new(client);

    let error = cow.write_u8(DECLARED_ONLY + 3, 0x5A).unwrap_err();
    assert!(
        matches!(&error, EmulatorError::InternalError(message) if message.contains("Read failed")),
        "the peer's refusal, not a fabricated guest fault: {error}"
    );
    assert!(cow.overlay_regions().next().is_none());
    assert_eq!(peer.requests.load(Ordering::SeqCst), 1);
    assert_eq!(
        cow.base().remote_reads(),
        0,
        "a refusal transferred no bytes"
    );
    assert_eq!(cow.base().bytes_fetched(), 0);
    assert_eq!(cow.base().remote_writes(), 0);
    assert_eq!(cow.base().poisoned(), None);
}

/// A declaration is checked, not trusted blindly: misaligned, empty,
/// wrapping and overlapping declarations are rejected.
#[test]
fn a_short_response_during_remote_materialization_publishes_no_overlay() {
    let code = program();
    let peer = Peer::new(owned_backing(&code), WritePolicy::Refuse, ReadPolicy::Short);
    let mut cow = CowMemory::new(peer.client());

    assert!(matches!(
        cow.write_u8(DATA, 0x91),
        Err(EmulatorError::InternalError(_))
    ));
    assert!(cow.overlay_regions().next().is_none());
    assert_eq!(cow.base().remote_reads(), 0, "no complete read succeeded");
    assert!(
        cow.base().poisoned().is_some(),
        "the short peer response poisoned the link"
    );
    assert_eq!(cow.base().remote_writes(), 0);
}

#[test]
fn declarations_are_validated() {
    let code = program();
    let peer = Peer::new(
        owned_backing(&code),
        WritePolicy::Accept,
        ReadPolicy::Honest,
    );
    let mut client = peer.client();

    assert!(
        client.declare_region(CODE, PAGE, Permission::ALL).is_err(),
        "overlap"
    );
    assert!(
        client
            .declare_region(0x2100, PAGE, Permission::ALL)
            .is_err(),
        "misaligned address"
    );
    assert!(
        client
            .declare_region(0x2000, 0x100, Permission::ALL)
            .is_err(),
        "misaligned size"
    );
    assert!(
        client.declare_region(0x2000, 0, Permission::ALL).is_err(),
        "empty"
    );
    assert!(
        client
            .declare_region(0xFFFF_FFFF_FFFF_F000, PAGE * 2, Permission::ALL)
            .is_err(),
        "wrapping"
    );
    assert!(client.declare_region(0x2000, PAGE, Permission::ALL).is_ok());
    assert!(client.undeclare_region(0x2000));
    assert!(!client.undeclare_region(0x2000));

    drop(peer);
}
