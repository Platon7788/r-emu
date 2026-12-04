//! The `handler_trace` example, executed — dump written here, handler run out
//! of it, trace serialized, parsed back, and checked against the engine.
//!
//! # Why this file exists at all
//!
//! `cargo clippy --workspace --all-targets` *compiles* every `examples/`
//! program and `cargo test` *runs* none of them. A tool that only lived in
//! `examples/` would therefore rot exactly like a feature nobody builds: it
//! would keep compiling long after the loop inside it stopped producing a
//! correct trace. So the loop is in
//! `rdex/examples/handler_trace/handler_loop.rs`, the example's `main.rs` is a
//! command line over it, and this file includes **that same module** with
//! `#[path]` and drives it. There is one implementation of the loop and this is
//! its gate.
//!
//! # The fixture is a minidump this file writes
//!
//! There is no dump checked into the repo, so the builder below emits one
//! byte-for-byte — header, stream directory, `SystemInfoStream`,
//! `ThreadListStream` with a `CONTEXT_AMD64`, `MemoryListStream` and
//! `MemoryInfoListStream` — and the tests load it through the ordinary
//! `MinidumpLoader::load`. Nothing here mocks the `minidump` crate; if its
//! parser rejects these bytes the test fails.
//!
//! It is a **second** such builder in this directory —
//! `rdex/tests/minidump_context_test.rs` has one too, and says in its own
//! module docs why: integration tests are separate crates and cannot share code
//! without a `tests/common` module that every consumer then has to declare.
//! This one is deliberately the smaller of the two: one thread, one
//! architecture, protections always present. Where they overlap they are
//! checked against the same parser, so a disagreement between them is a test
//! failure and not a silent divergence.
//!
//! Because the dump is written here, the refusal cases are constructible: a
//! stacks-only dump that does not contain the handler is nine lines away, and
//! that is the case the whole "what this tool refuses" section is about.
//!
//! # The handler
//!
//! The same VMProtect-shaped binary-operator handler that
//! `remu64/tests/vm_handler_inference.rs` uses, for a reason worth stating: the
//! consumer written there is what settled the trace schema, and running it out
//! of a **dump** rather than out of hand-mapped `OwnedMemory` is precisely the
//! seam this file exists to cross. The `ADD RSI, 8` sits before the operation
//! so that the last flag write in the handler is *not* the operation's — the
//! mistake a real lifter makes.
//!
//! # Floors
//!
//! An empty trace round-trips perfectly, because nothing round-trips. Every
//! success case below therefore asserts a floor on the number of instructions
//! recorded and on the number of memory accesses compared, and
//! [`the_trace_is_not_empty_by_construction`] states those floors in one place
//! so that a change which quietly stops recording is a failure with a number in
//! it.

use handler_loop::{HandlerRun, HandlerTrace, Refusal, RunOutcome, run};
use iced_x86::code_asm::*;
use remu64::trace::{AccessDirection, Trace};
use std::path::{Path, PathBuf};

#[path = "../examples/handler_trace/handler_loop.rs"]
mod handler_loop;

// ---------------------------------------------------------------------------
// The fixture's address space.
// ---------------------------------------------------------------------------

/// The page the handler's bytes live on, `PAGE_EXECUTE_READ` — a real image's
/// `.text` protection, not a guessed RWX.
const HANDLER_PAGE: u64 = 0x0000_0001_4000_1000;
/// The interpreter's virtual context, `PAGE_READWRITE`.
const VM_CTX: u64 = 0x0000_0001_4002_0000;
/// Where the handler publishes the flag word it produced.
const VM_FLAGS_SLOT: u64 = VM_CTX + 0x20;
/// The VM's operand stack — a band of the context, not the machine stack.
const VM_STACK_LO: u64 = VM_CTX + 0x100;
/// One past the operand band, so the consumer's address filter does real work.
const VM_STACK_HI: u64 = VM_CTX + 0x180;
/// The real machine stack, deliberately on a different page from the VM
/// context so that `PUSHFQ`'s traffic is distinguishable by address alone.
const STACK_PAGE: u64 = 0x0000_0000_0030_0000;
/// Where RSP starts: inside [`STACK_PAGE`], with room below it to push.
const STACK_POINTER: u64 = STACK_PAGE + 0x800;
/// The thread's TEB. Never dereferenced by this handler; it is here because
/// `VMContext::new` hangs GS off it and a zero TEB is a value a guest will
/// happily dereference.
const TEB: u64 = 0x0000_0000_0040_0000;
/// An address no region of the fixture covers, for the fault case.
const NOWHERE: u64 = 0x0000_7000_0000_0000;

const PAGE: usize = 0x1000;
const THREAD_ID: u32 = 0x1234;

/// The two operands the *dump itself* holds, so that a run with no `--set` and
/// no `--write` still reads real captured bytes.
const DUMP_X: u64 = 0x0000_0000_dead_beef;
const DUMP_Y: u64 = 0x0000_0000_0000_1111;

/// Operands injected through `--write`, chosen to carry into the top bit so the
/// flag word differs from the one the dump's own operands produce.
const INPUT_X: u64 = 0xffff_ffff_ffff_ffff;
const INPUT_Y: u64 = 0x0000_0000_0000_0002;

// ---------------------------------------------------------------------------
// Floors. An empty trace must not pass.
// ---------------------------------------------------------------------------

/// The handler is eight instructions and every one of them must be recorded.
const MIN_INSTRUCTIONS: usize = 8;
/// Six data accesses: two operand loads, the result store, `PUSHFQ`'s store,
/// `POP RDX`'s load, and the flag publication. Instruction fetches are not
/// memory accesses in this format and are deliberately not counted.
const MIN_ACCESSES: usize = 6;

// ---------------------------------------------------------------------------
// The handler.
// ---------------------------------------------------------------------------

/// A VMProtect-shaped binary-operator handler: load two operands off the VM
/// stack, pop a slot, add, push the result, publish the flag word.
fn handler_bytes() -> Vec<u8> {
    let mut a = CodeAssembler::new(64).expect("64-bit assembler");
    a.mov(rax, qword_ptr(rsi)).unwrap(); // x = [vsp]
    a.mov(rcx, qword_ptr(rsi + 8)).unwrap(); // y = [vsp+8]
    a.add(rsi, 8).unwrap(); // pop a slot
    a.add(rax, rcx).unwrap(); // the operation under study
    a.mov(qword_ptr(rsi), rax).unwrap(); // push the result
    a.pushfq().unwrap();
    a.pop(rdx).unwrap();
    a.mov(qword_ptr(rbx + 0x20), rdx).unwrap(); // publish the flag word
    a.assemble(HANDLER_PAGE).expect("encodes")
}

// ---------------------------------------------------------------------------
// A minidump, written byte for byte.
// ---------------------------------------------------------------------------

const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READ: u32 = 0x20;

const THREAD_LIST_STREAM: u32 = 3;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const MEMORY_INFO_LIST_STREAM: u32 = 16;

const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
const MINIDUMP_VERSION: u32 = 42899;
/// `PROCESSOR_ARCHITECTURE_AMD64`.
const ARCH_AMD64: u16 = 9;

/// `CONTEXT_AMD64_ALL`: the CPU bit (0x100000) plus control, integer, segment,
/// floating-point and debug. The parser masks this down to the CPU bit to pick
/// the `CONTEXT` flavour and refuses one whose CPU bit is missing.
const CONTEXT_AMD64_ALL: u32 = 0x0010_001F;
const CONTEXT_SIZE: usize = 1232;
const CTX_FLAGS: usize = 48;
const CTX_MXCSR: usize = 52;
const CTX_EFLAGS: usize = 68;
/// RAX, and the fifteen GPRs after it in encoding order.
const CTX_RAX: usize = 120;
const CTX_RIP: usize = 248;
const CTX_FLOAT_SAVE: usize = 256;
/// MXCSR inside the FXSAVE image.
const FXSAVE_MXCSR: usize = 24;

/// A little-endian byte-buffer builder.
#[derive(Default)]
struct Buf(Vec<u8>);

impl Buf {
    fn len(&self) -> u32 {
        self.0.len() as u32
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }
    /// Append `data` and return the RVA it landed at.
    fn place(&mut self, data: &[u8]) -> u32 {
        let rva = self.len();
        self.0.extend_from_slice(data);
        rva
    }
}

/// One captured range: where it was, what was in it, and the Win32 protection
/// the dump records for it.
struct Region {
    address: u64,
    data: Vec<u8>,
    protection: u32,
}

/// Build a `CONTEXT_AMD64` blob holding `gpr` in encoding order.
fn build_context(rip: u64, gpr: [u64; 16]) -> Vec<u8> {
    let mut ctx = vec![0u8; CONTEXT_SIZE];
    let put32 =
        |c: &mut [u8], off: usize, v: u32| c[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |c: &mut [u8], off: usize, v: u64| c[off..off + 8].copy_from_slice(&v.to_le_bytes());

    put32(&mut ctx, CTX_FLAGS, CONTEXT_AMD64_ALL);
    put32(&mut ctx, CTX_MXCSR, 0x1f80);
    // Bit 1 is hardwired to 1 on the architecture; a dump that recorded it as
    // zero would be describing a machine state that cannot exist.
    put32(&mut ctx, CTX_EFLAGS, 0x0000_0202);
    put64(&mut ctx, CTX_RIP, rip);
    for (i, value) in gpr.iter().enumerate() {
        put64(&mut ctx, CTX_RAX + i * 8, *value);
    }
    put32(&mut ctx, CTX_FLOAT_SAVE + FXSAVE_MXCSR, 0x1f80);
    ctx
}

/// Serialize a whole minidump: one AMD64 thread and `regions` captured ranges,
/// with a `MemoryInfoListStream` so that the protections below are the dump's
/// record and not this code's guess.
fn build_minidump(regions: &[Region], context: &[u8]) -> Vec<u8> {
    const STREAM_COUNT: u32 = 4;
    let dir_rva = 32u32;
    let body_start = dir_rva + STREAM_COUNT * 12;

    // Offset zero of `body` is file offset zero: the header and directory are
    // reserved up front and spliced back over at the end, so every RVA `place`
    // hands out is file-absolute.
    let mut body = Buf::default();
    body.0.resize(body_start as usize, 0);

    let context_rva = body.place(context);
    let region_rvas: Vec<u32> = regions.iter().map(|r| body.place(&r.data)).collect();

    // --- SystemInfoStream ---
    let system_info_rva = body.len();
    body.u16(ARCH_AMD64)
        .u16(6) // processor_level
        .u16(0) // processor_revision
        .bytes(&[8, 1]) // number_of_processors, product_type
        .u32(10) // major_version
        .u32(0) // minor_version
        .u32(22631) // build_number
        .u32(2) // platform_id: VER_PLATFORM_WIN32_NT
        .u32(0) // csd_version_rva
        .u16(0) // suite_mask
        .u16(0) // reserved2
        .bytes(&[0u8; 24]); // CPU_INFORMATION union
    let system_info_size = body.len() - system_info_rva;

    // --- ThreadListStream: u32 count, then 48-byte MINIDUMP_THREADs ---
    let thread_list_rva = body.len();
    body.u32(1)
        .u32(THREAD_ID)
        .u32(0) // suspend_count
        .u32(0) // priority_class
        .u32(0) // priority
        .u64(TEB)
        .u64(STACK_PAGE) // stack: start_of_memory_range
        .u32(PAGE as u32) // stack: data_size
        .u32(region_rvas[stack_region_index(regions)])
        .u32(context.len() as u32)
        .u32(context_rva);
    let thread_list_size = body.len() - thread_list_rva;

    // --- MemoryListStream: u32 count, then 16-byte descriptors ---
    let memory_list_rva = body.len();
    body.u32(regions.len() as u32);
    for (region, &rva) in regions.iter().zip(&region_rvas) {
        body.u64(region.address)
            .u32(region.data.len() as u32)
            .u32(rva);
    }
    let memory_list_size = body.len() - memory_list_rva;

    // --- MemoryInfoListStream: 16-byte header, then 48-byte entries ---
    let memory_info_rva = body.len();
    body.u32(16) // size_of_header
        .u32(48) // size_of_entry
        .u64(regions.len() as u64);
    for region in regions {
        body.u64(region.address) // base_address
            .u64(region.address) // allocation_base
            // Not `region.protection`: allocation-time and current protection
            // are different fields, and a reader that took the wrong one must
            // fail rather than coincidentally agree.
            .u32(PAGE_READONLY) // allocation_protection
            .u32(0) // __alignment1
            .u64(region.data.len() as u64) // region_size
            .u32(0x1000) // state: MEM_COMMIT
            .u32(region.protection) // protection
            .u32(0x0002_0000) // _type: MEM_PRIVATE
            .u32(0); // __alignment2
    }
    let memory_info_size = body.len() - memory_info_rva;

    // --- Header + directory ---
    let mut out = Buf::default();
    out.u32(MINIDUMP_SIGNATURE)
        .u32(MINIDUMP_VERSION)
        .u32(STREAM_COUNT)
        .u32(dir_rva)
        .u32(0) // checksum
        .u32(0) // time_date_stamp
        .u64(0); // flags
    assert_eq!(out.len(), dir_rva, "the header must be 32 bytes");

    for (ty, size, rva) in [
        (SYSTEM_INFO_STREAM, system_info_size, system_info_rva),
        (THREAD_LIST_STREAM, thread_list_size, thread_list_rva),
        (MEMORY_LIST_STREAM, memory_list_size, memory_list_rva),
        (MEMORY_INFO_LIST_STREAM, memory_info_size, memory_info_rva),
    ] {
        out.u32(ty).u32(size).u32(rva);
    }
    assert_eq!(out.len(), body_start, "the directory size must match");

    let mut file = out.0;
    file.extend_from_slice(&body.0[body_start as usize..]);
    file
}

/// Which region is the thread's stack. The thread record has to point at it,
/// and looking it up by address rather than by position keeps the two in step
/// when a fixture reorders its regions.
fn stack_region_index(regions: &[Region]) -> usize {
    regions
        .iter()
        .position(|r| r.address == STACK_PAGE)
        .expect("every fixture in this file captures the stack page")
}

/// The full fixture: handler, VM context and stack, with `x` and `y` sitting on
/// the VM stack as the *dump's own* bytes.
fn full_dump(x: u64, y: u64) -> Vec<u8> {
    let mut vm_page = vec![0u8; PAGE];
    let lo = (VM_STACK_LO - VM_CTX) as usize;
    vm_page[lo..lo + 8].copy_from_slice(&x.to_le_bytes());
    vm_page[lo + 8..lo + 16].copy_from_slice(&y.to_le_bytes());

    let mut handler_page = vec![0u8; PAGE];
    let code = handler_bytes();
    handler_page[..code.len()].copy_from_slice(&code);

    let regions = vec![
        Region {
            address: HANDLER_PAGE,
            data: handler_page,
            protection: PAGE_EXECUTE_READ,
        },
        Region {
            address: VM_CTX,
            data: vm_page,
            protection: PAGE_READWRITE,
        },
        Region {
            address: STACK_PAGE,
            data: vec![0u8; PAGE],
            protection: PAGE_READWRITE,
        },
    ];

    let context = build_context(HANDLER_PAGE, entry_registers());
    build_minidump(&regions, &context)
}

/// A dump shaped like `MiniDumpNormal`: the thread's stack and nothing else.
/// The handler's page is simply not in it, which is the case every call out of
/// such a dump dies on.
fn stacks_only_dump() -> Vec<u8> {
    let regions = vec![Region {
        address: STACK_PAGE,
        data: vec![0u8; PAGE],
        protection: PAGE_READWRITE,
    }];
    let context = build_context(HANDLER_PAGE, entry_registers());
    build_minidump(&regions, &context)
}

/// The register file the dump records: RIP at the handler, RSI on the VM
/// stack, RBX at the VM context, RSP on the machine stack. Everything else is
/// a recognisable pattern so that a value which leaked in from somewhere else
/// is visible.
fn entry_registers() -> [u64; 16] {
    let mut gpr = [0u64; 16];
    for (i, slot) in gpr.iter_mut().enumerate() {
        *slot = 0xa000_0000_0000_0000 | i as u64;
    }
    gpr[3] = VM_CTX; // RBX
    gpr[4] = STACK_POINTER; // RSP
    gpr[6] = VM_STACK_LO; // RSI
    gpr
}

/// The environment variable that keeps a fixture dump on disk instead of
/// deleting it.
///
/// The point of the example next door is that a person can run it, and a person
/// running it needs a dump. Setting this leaves each fixture behind with its
/// path printed, so
///
/// ```text
/// RDEX_HANDLER_TRACE_KEEP_DUMP=1 cargo test -p rdex --test handler_trace_loop -- --nocapture
/// cargo run -p rdex --example handler_trace -- --dump <the printed path> ///     --start 0x140001000 --stop 0x140001017 --out handler.trace
/// ```
///
/// is the whole loop by hand, against the same bytes the suite checks.
const KEEP_DUMP: &str = "RDEX_HANDLER_TRACE_KEEP_DUMP";

/// A minidump on disk, removed when it drops.
struct DumpFile(PathBuf);

impl DumpFile {
    fn new(name: &str, bytes: &[u8]) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // Two tests can read the same time.
        let serial = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "rdex-handler-trace-{}-{}-{serial}-{name}.dmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("the clock is after 1970")
                .as_nanos()
        ));
        std::fs::write(&path, bytes).expect("write the fixture dump");
        DumpFile(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        if std::env::var_os(KEEP_DUMP).is_some() {
            println!("kept fixture dump: {}", self.0.display());
            return;
        }
        let _ = std::fs::remove_file(&self.0);
    }
}

// ---------------------------------------------------------------------------
// Driving the loop.
// ---------------------------------------------------------------------------

/// A request with the handler's own start and stop filled in and no inputs.
fn request(dump: &DumpFile) -> HandlerRun {
    HandlerRun {
        dump: dump.path().to_path_buf(),
        start: HANDLER_PAGE,
        stop: HANDLER_PAGE + handler_bytes().len() as u64,
        max_instructions: 1_000,
        thread: None,
        register_inputs: Vec::new(),
        memory_inputs: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// The consumer: what a devirtualizer reads out of the trace, and nothing else.
// ---------------------------------------------------------------------------

/// What one handler run says, read from a **parsed** trace with no access to
/// the engine, the dump, or the inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Observation {
    /// The two values loaded off the VM stack, in load order.
    operands: (u64, u64),
    /// The value pushed back onto it.
    result: u64,
    /// The flag word the handler published, taken from the *memory write*.
    published_flags: u64,
    /// The flag word the trace's *state deltas* reconstruct.
    delta_flags: u64,
}

fn le_u64(data: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(data);
    u64::from_le_bytes(bytes)
}

fn in_vm_stack(address: u64) -> bool {
    (VM_STACK_LO..VM_STACK_HI).contains(&address)
}

fn observe(trace: &Trace) -> Observation {
    let loads: Vec<u64> = trace
        .accesses_in(AccessDirection::Read)
        .filter(|a| in_vm_stack(a.address) && a.data.len() == 8)
        .map(|a| le_u64(&a.data))
        .collect();
    assert_eq!(
        loads.len(),
        2,
        "a binary handler loads two operands off the VM stack; the trace shows {}",
        loads.len()
    );

    let stores: Vec<u64> = trace
        .accesses_in(AccessDirection::Write)
        .filter(|a| in_vm_stack(a.address) && a.data.len() == 8)
        .map(|a| le_u64(&a.data))
        .collect();
    assert_eq!(stores.len(), 1, "the handler pushes exactly one result");

    let published: Vec<u64> = trace
        .accesses_in(AccessDirection::Write)
        .filter(|a| a.address == VM_FLAGS_SLOT && a.data.len() == 8)
        .map(|a| le_u64(&a.data))
        .collect();
    assert_eq!(published.len(), 1, "the handler publishes one flag word");

    Observation {
        operands: (loads[0], loads[1]),
        result: stores[0],
        published_flags: published[0],
        // Reconstructed rather than scanned for: for some operand pairs `ADD`
        // sets no flag at all, so a correct delta contains *no* `Rflags`
        // record, and a lifter that took the last flag write would conclude the
        // handler does not touch flags. The absence of a delta is information.
        delta_flags: trace.replay().rflags.bits(),
    }
}

/// Serialize the trace, parse it back, and hand back what the bytes say. Every
/// assertion about the trace below goes through this, because the format — not
/// the in-memory value — is what a consumer actually receives.
fn round_trip(result: &HandlerTrace) -> Trace {
    let bytes = result.trace.to_bytes().expect("the trace serializes");
    Trace::from_bytes(&bytes).expect("the trace parses back")
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn the_loop_runs_a_handler_out_of_a_dump_and_the_trace_survives_the_format() {
    let dump = DumpFile::new("full", &full_dump(DUMP_X, DUMP_Y));
    let result = run(&request(&dump)).expect("the loop runs");

    assert_eq!(
        result.outcome,
        RunOutcome::ReachedStop,
        "the handler is straight-line code and --stop is one past its last byte"
    );
    assert_eq!(result.thread_id, THREAD_ID);
    assert!(
        !result.census.protections_are_synthetic,
        "this fixture carries a MemoryInfoListStream, so the .text page's \
         PAGE_EXECUTE_READ is the dump's record and not a guess"
    );

    let parsed = round_trip(&result);
    assert!(
        parsed.deltas.len() >= MIN_INSTRUCTIONS,
        "an empty trace round-trips perfectly because nothing round-trips: expected at least \
         {MIN_INSTRUCTIONS} instructions, got {}",
        parsed.deltas.len()
    );
    assert!(
        parsed.access_count() >= MIN_ACCESSES,
        "expected at least {MIN_ACCESSES} memory accesses, got {}",
        parsed.access_count()
    );
    assert_eq!(
        parsed.unattributed_accesses, 0,
        "every access the engine reported must belong to an instruction"
    );

    let seen = observe(&parsed);
    assert_eq!(
        seen.operands,
        (DUMP_X, DUMP_Y),
        "the operands came from the dump's own bytes"
    );
    assert_eq!(
        seen.result,
        DUMP_X.wrapping_add(DUMP_Y),
        "the handler adds, and the trace says what it added"
    );
    assert_eq!(
        seen.published_flags, seen.delta_flags,
        "the flag word reaches the trace twice — as a StateWrite::Rflags delta and as the bytes \
         of a memory write four instructions later — and the two routes must agree"
    );
}

#[test]
fn the_trace_replays_to_the_state_the_engine_ended_in() {
    let dump = DumpFile::new("replay", &full_dump(DUMP_X, DUMP_Y));
    let result = run(&request(&dump)).expect("the loop runs");
    let replayed = round_trip(&result).replay();

    // This is what makes the record checkable rather than merely plausible: the
    // deltas applied to the base state must add up to the engine's own
    // `context_save()`, register for register.
    for i in 0..16 {
        assert_eq!(
            replayed.regs[i], result.final_state.regs[i],
            "replayed GPR {i} disagrees with the engine"
        );
    }
    assert_eq!(replayed.rip, result.final_state.rip, "replayed RIP");
    assert_eq!(
        replayed.rflags.bits(),
        result.final_state.rflags.bits(),
        "replayed RFLAGS"
    );
    assert_eq!(
        result.final_state.regs[0],
        DUMP_X.wrapping_add(DUMP_Y),
        "and the engine itself agrees about the sum"
    );
}

#[test]
fn inputs_reach_the_guest_and_never_reach_the_dump_file() {
    let image = full_dump(DUMP_X, DUMP_Y);
    let dump = DumpFile::new("inputs", &image);

    let mut req = request(&dump);
    req.memory_inputs = vec![
        (VM_STACK_LO, INPUT_X.to_le_bytes().to_vec()),
        (VM_STACK_LO + 8, INPUT_Y.to_le_bytes().to_vec()),
    ];
    let result = run(&req).expect("the loop runs");
    assert_eq!(result.outcome, RunOutcome::ReachedStop);

    let seen = observe(&round_trip(&result));
    assert_eq!(
        seen.operands,
        (INPUT_X, INPUT_Y),
        "the injected operands, not the dump's"
    );
    assert_eq!(seen.result, INPUT_X.wrapping_add(INPUT_Y));
    assert_eq!(seen.published_flags, seen.delta_flags);
    assert_ne!(
        seen.published_flags,
        {
            let clean = run(&request(&dump)).expect("the loop runs");
            observe(&round_trip(&clean)).published_flags
        },
        "INPUT_X + INPUT_Y carries out of the top bit and DUMP_X + DUMP_Y does not, so the two \
         runs must publish different flag words — otherwise this test would pass against a \
         handler that never computed anything"
    );

    assert_eq!(
        std::fs::read(dump.path()).expect("the dump is still there"),
        image,
        "the guest's writes land in the copy-on-write overlay; the dump file is read-only input \
         and must come back byte-identical"
    );
}

#[test]
fn a_run_that_never_reached_the_end_condition_says_which_happened() {
    let dump = DumpFile::new("capped", &full_dump(DUMP_X, DUMP_Y));
    let mut req = request(&dump);
    req.max_instructions = 3;

    let result = run(&req).expect("a capped run is not an error");
    assert_eq!(
        result.outcome,
        RunOutcome::InstructionLimit {
            cap: 3,
            rip: HANDLER_PAGE + 11,
        },
        "three instructions of this handler are 3 + 4 + 4 bytes"
    );
    assert!(!result.outcome.reached_stop());

    // The point of reporting it separately: the bytes cannot say it. A capped
    // trace parses exactly like a complete one.
    let parsed = round_trip(&result);
    assert_eq!(parsed.deltas.len(), 3);
    assert!(
        parsed.access_count() >= 2,
        "the first two instructions are the operand loads"
    );
}

#[test]
fn a_fault_is_reported_as_a_fault_and_nothing_is_invented_to_avoid_it() {
    let dump = DumpFile::new("fault", &full_dump(DUMP_X, DUMP_Y));
    let mut req = request(&dump);
    // The handler's very first instruction now loads from a page the dump never
    // captured.
    req.register_inputs = vec![(remu64::Register::RSI, NOWHERE)];

    let result = run(&req).expect("a faulting run is not an error of the loop's");
    match &result.outcome {
        RunOutcome::Faulted { rip, error } => {
            assert_eq!(*rip, HANDLER_PAGE, "it died on the first instruction");
            assert!(
                error.contains("not mapped") && error.contains(&format!("{NOWHERE:#x}")),
                "the engine's own account of the fault — which page, and how wide the access was — has to reach the caller rather than being flattened to \"it failed\": {error}"
            );
        }
        other => panic!("expected a fault, got {other:?}"),
    }
    assert!(!result.outcome.reached_stop());
    assert!(
        result.synthesized_pages.is_empty(),
        "zero-fill is off, so a page the dump never captured must stay a fault rather than \
         becoming eight bytes of invented zero: {:?}",
        result.synthesized_pages
    );
}

#[test]
fn zero_fill_is_off_and_that_is_measured_and_not_assumed() {
    let dump = DumpFile::new("nofill", &full_dump(DUMP_X, DUMP_Y));
    let result = run(&request(&dump)).expect("the loop runs");
    assert!(
        result.synthesized_pages.is_empty(),
        "synthesized_pages() must be empty at the end of every run: {:?}",
        result.synthesized_pages
    );
}

#[test]
fn a_dump_without_the_handler_in_it_is_refused_by_name() {
    let image = stacks_only_dump();
    let dump = DumpFile::new("stacks-only", &image);

    let error = run(&request(&dump)).expect_err("a dump without the handler must be refused");
    let refusal = error
        .downcast_ref::<Refusal>()
        .unwrap_or_else(|| panic!("expected a Refusal, got {error:#}"));

    match refusal {
        Refusal::StartNotCaptured {
            start,
            regions,
            bytes,
        } => {
            assert_eq!(*start, HANDLER_PAGE);
            assert_eq!(*regions, 1, "a stacks-only dump captured just the stack");
            assert_eq!(*bytes, PAGE as u64);
        }
        other => panic!("expected StartNotCaptured, got {other:?}"),
    }

    let message = refusal.to_string();
    for expected in ["MiniDumpNormal", "MiniDumpWithFullMemory"] {
        assert!(
            message.contains(expected),
            "the refusal has to name {expected} — a caller who reads only \"unmapped memory at \
             0x140001000\" learns the address and not the reason. Message: {message}"
        );
    }

    assert!(
        image.len() < 8 * PAGE,
        "the fixture should be the shape the refusal describes: a stacks-only dump is tiny \
         ({} bytes here; this project's own MiniDumpNormal join fixture measured 14,839)",
        image.len()
    );
}

#[test]
fn a_stop_address_of_zero_is_refused_rather_than_silently_disabled() {
    let dump = DumpFile::new("nostop", &full_dump(DUMP_X, DUMP_Y));
    let mut req = request(&dump);
    req.stop = 0;

    let error = run(&req).expect_err("zero is not a stop condition");
    assert_eq!(
        error.downcast_ref::<Refusal>(),
        Some(&Refusal::NoStopCondition),
        "remu64 reads a zero `until` as \"no stop address\", so accepting it would turn the \
         instruction cap into the only end condition"
    );
}

#[test]
fn an_input_the_process_could_not_have_stored_is_refused() {
    let dump = DumpFile::new("readonly", &full_dump(DUMP_X, DUMP_Y));
    let mut req = request(&dump);
    // The handler's own page is PAGE_EXECUTE_READ in this dump.
    req.memory_inputs = vec![(HANDLER_PAGE, vec![0x90])];

    let error = run(&req).expect_err("an input onto a read-only page must be refused");
    match error.downcast_ref::<Refusal>() {
        Some(Refusal::InputNotWritable {
            address, length, ..
        }) => {
            assert_eq!(*address, HANDLER_PAGE);
            assert_eq!(*length, 1);
        }
        other => panic!("expected InputNotWritable, got {other:?}"),
    }
}

#[test]
fn the_trace_is_not_empty_by_construction() {
    // The floors, stated as a test of their own so that lowering one is a
    // deliberate edit to a named constant rather than a quiet `>= 0`.
    // Const blocks, so lowering either floor is a *compile* error and not a
    // test that quietly stops asserting anything.
    const { assert!(MIN_INSTRUCTIONS >= 8) };
    const { assert!(MIN_ACCESSES >= 6) };
    assert_eq!(
        handler_bytes().len(),
        23,
        "the handler this file traces is eight instructions and 23 bytes; if that changes, the \
         floors above and the cap test's expected RIP have to be looked at again"
    );
}

// Only the final byte of this synthetic code page executes: a single NOP.
// A trace delta exists for it but not for a later fetch that cannot decode.
fn report_page_end() -> (DumpFile, HandlerRun) {
    let next_page = HANDLER_PAGE + PAGE as u64;
    let mut code = vec![0; PAGE];
    code[PAGE - 1] = 0x90;
    let regions = [
        Region {
            address: HANDLER_PAGE,
            data: code,
            protection: PAGE_EXECUTE_READ,
        },
        Region {
            address: STACK_PAGE,
            data: vec![0; PAGE],
            protection: PAGE_READWRITE,
        },
    ];
    let context = build_context(next_page - 1, entry_registers());
    let dump = DumpFile::new("report-one-nop", &build_minidump(&regions, &context));
    let mut req = request(&dump);
    req.start = next_page - 1;
    req.stop = next_page + 1;
    (dump, req)
}

#[test]
fn reporting_fetch_fault_does_not_blame_the_last_completed_instruction() {
    let (_dump, mut req) = report_page_end();
    req.max_instructions = 2;
    let result = run(&req).unwrap();
    let next = req.start + 1;
    assert_eq!(result.trace.deltas.len(), 1);
    assert_eq!(result.trace.deltas[0].rip, req.start);
    assert_eq!(result.final_state.rip, next);
    match result.outcome {
        RunOutcome::Faulted { rip, .. } => {
            assert_eq!(rip, next, "fault happened before the next decode")
        }
        other => panic!("expected a fetch error, got {other:?}"),
    }
}

#[test]
fn reporting_same_rip_and_trace_length_do_not_identify_the_stop() {
    let (_dump, mut req) = report_page_end();
    req.max_instructions = 1;
    let next = req.start + 1;
    let capped = run(&req).unwrap();
    req.stop = next;
    let at_address = run(&req).unwrap();
    assert_eq!(capped.final_state.rip, next);
    assert_eq!(at_address.final_state.rip, next);
    assert_eq!(
        capped.trace.to_bytes().unwrap(),
        at_address.trace.to_bytes().unwrap()
    );
    assert_eq!(
        capped.outcome,
        RunOutcome::InstructionLimit { cap: 1, rip: next }
    );
    assert_eq!(at_address.outcome, RunOutcome::ReachedStop);
}
