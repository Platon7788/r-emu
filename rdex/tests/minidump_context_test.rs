//! End-to-end tests for what `rdex` recovers from a minidump: the thread's
//! CONTEXT, the real page protections, and the opt-in zero-fill for pages the
//! dump never captured — and, at the end of the file, for *calling a function
//! out of one*, which is the join the rest of the suite leaves untested.
//!
//! Those last tests live here rather than in a file of their own because the
//! synthetic-dump builder below is the only one there is: integration tests do
//! not share code without a `tests/common` module, and duplicating three
//! hundred lines of minidump serialisation to get a second copy of it would be
//! worse than the topical stretch.
//!
//! There is no minidump fixture checked into the repo, so these tests build
//! one. The builder below emits a real minidump byte-for-byte — header, stream
//! directory, `SystemInfoStream`, `ThreadListStream` with an AMD64 CONTEXT,
//! `MemoryListStream`, and `MemoryInfoListStream` — and the tests then load it
//! through the ordinary `MinidumpLoader::load` path. Nothing here mocks the
//! `minidump` crate; if the crate's parser rejects the bytes, the test fails.
//!
//! The dump is written to a temporary file because `MinidumpMemory` borrows
//! from an `MmapMinidump`, which only comes from a path.

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use rdex::minidump_loader::MinidumpLoader;
use rdex::minidump_memory::MinidumpMemory;
use rdex::process_trait::ProcessTrait;
use rdex::thread_context::apply_thread_context;
use rdex::zero_fill::ZeroPageFiller;
use rdex::{ArgumentType, FunctionExecutor};
use remu64::memory::{CowMemory, MemoryTrait};
use remu64::{
    AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, HookManager, Permission, Register,
};

// ---------------------------------------------------------------------------
// Win32 memory-protection constants used by the fixture.
// ---------------------------------------------------------------------------

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;

// ---------------------------------------------------------------------------
// Minidump stream type ids (MINIDUMP_STREAM_TYPE).
// ---------------------------------------------------------------------------

const THREAD_LIST_STREAM: u32 = 3;
const MEMORY_LIST_STREAM: u32 = 5;
const SYSTEM_INFO_STREAM: u32 = 7;
const MEMORY_INFO_LIST_STREAM: u32 = 16;

const MINIDUMP_SIGNATURE: u32 = 0x504d_444d;
const MINIDUMP_VERSION: u32 = 42899;

/// `PROCESSOR_ARCHITECTURE_AMD64`.
const ARCH_AMD64: u16 = 9;
/// `PROCESSOR_ARCHITECTURE_INTEL` — used by the "wrong architecture" test.
const ARCH_INTEL: u16 = 0;

/// `CONTEXT_AMD64_ALL`: the CPU bit (0x100000) plus control/integer/segment/
/// floating-point/debug. The parser masks this down to the CPU bit to pick the
/// CONTEXT flavour, and rejects a context whose CPU bit is missing.
const CONTEXT_AMD64_ALL: u32 = 0x0010_001F;

/// Size of `CONTEXT_AMD64`.
const CONTEXT_SIZE: usize = 1232;

// Byte offsets within `CONTEXT_AMD64`. Six 8-byte `pN_home` fields come first.
const CTX_FLAGS: usize = 48;
const CTX_MXCSR: usize = 52;
const CTX_EFLAGS: usize = 68;
const CTX_RAX: usize = 120;
const CTX_RIP: usize = 248;
const CTX_FLOAT_SAVE: usize = 256;
/// MXCSR inside the FXSAVE image.
const FXSAVE_MXCSR: usize = 24;
/// XMM0 inside the FXSAVE image.
const FXSAVE_XMM: usize = 160;
/// The XSAVE extension area — deliberately poisoned by the fixture so a reader
/// that mistakes it for the XMM file is caught.
const CTX_VECTOR_REGISTER: usize = 768;

// ---------------------------------------------------------------------------
// A tiny little-endian byte-buffer builder.
// ---------------------------------------------------------------------------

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

/// One memory range in the fixture: its address, contents, and Win32
/// protection.
struct Region {
    address: u64,
    data: Vec<u8>,
    protection: u32,
}

/// What the fixture should contain.
struct DumpSpec {
    arch: u16,
    regions: Vec<Region>,
    /// When false, the `MemoryInfoListStream` is omitted entirely — the case
    /// where a dump carries no protection information at all.
    with_memory_info: bool,
    /// When true the `SystemInfoStream` is left out of the directory entirely —
    /// a dump that never says which machine the process ran on.
    omit_system_info: bool,
    thread_id: u32,
    teb: u64,
    /// The thread's `CONTEXT` blob, byte for byte.
    ///
    /// A `Vec` rather than `[u8; CONTEXT_SIZE]` because a `CONTEXT_X86` is 716
    /// bytes and a `CONTEXT_AMD64` is 1232: the *size* the thread list
    /// advertises is part of what the parser reads, so a fixture that could
    /// only be one length could not describe a 32-bit thread at all.
    context: Vec<u8>,
}

/// Build a `CONTEXT_AMD64` blob with recognisable values.
fn build_context(rip: u64, stack_pointer: u64, eflags: u32, mxcsr: u32) -> Vec<u8> {
    let mut ctx = vec![0u8; CONTEXT_SIZE];
    let put32 =
        |c: &mut [u8], off: usize, v: u32| c[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |c: &mut [u8], off: usize, v: u64| c[off..off + 8].copy_from_slice(&v.to_le_bytes());

    put32(&mut ctx, CTX_FLAGS, CONTEXT_AMD64_ALL);
    put32(&mut ctx, CTX_MXCSR, mxcsr);
    put32(&mut ctx, CTX_EFLAGS, eflags);
    put64(&mut ctx, CTX_RIP, rip);

    // GPRs in CONTEXT order: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15.
    let gprs: [u64; 16] = [
        0xa000_0000_0000_0001, // rax
        0xa000_0000_0000_0002, // rcx
        0xa000_0000_0000_0003, // rdx
        0xa000_0000_0000_0004, // rbx
        stack_pointer,         // rsp
        0xa000_0000_0000_0006, // rbp
        0xa000_0000_0000_0007, // rsi
        0xa000_0000_0000_0008, // rdi
        0xa000_0000_0000_0009, // r8
        0xa000_0000_0000_000a, // r9
        0xa000_0000_0000_000b, // r10
        0xa000_0000_0000_000c, // r11
        0xa000_0000_0000_000d, // r12
        0xa000_0000_0000_000e, // r13
        0xa000_0000_0000_000f, // r14
        0xa000_0000_0000_0010, // r15
    ];
    for (i, v) in gprs.iter().enumerate() {
        put64(&mut ctx, CTX_RAX + i * 8, *v);
    }

    // FXSAVE image inside float_save.
    put32(&mut ctx, CTX_FLOAT_SAVE + FXSAVE_MXCSR, mxcsr);
    for i in 0..16 {
        let value: u128 = 0xc0de_0000_0000_0000_0000_0000_0000_0000 | (i as u128 + 1);
        let off = CTX_FLOAT_SAVE + FXSAVE_XMM + i * 16;
        ctx[off..off + 16].copy_from_slice(&value.to_le_bytes());
    }

    // Poison the XSAVE extension area: the XMM registers must not come from
    // here.
    for i in 0..26 {
        let off = CTX_VECTOR_REGISTER + i * 16;
        ctx[off..off + 16].copy_from_slice(&[0xbb; 16]);
    }

    ctx
}

/// Size of `CONTEXT_X86`, measured against a real WoW64 dump: the thread list
/// in one advertises exactly this.
const CONTEXT_X86_SIZE: usize = 716;

/// `CONTEXT_i386` plus CONTROL, INTEGER, SEGMENTS, FLOATING_POINT,
/// DEBUG_REGISTERS and EXTENDED_REGISTERS — the value a real WoW64 dump's
/// threads carry, read out of one rather than assembled from a header.
const CONTEXT_X86_ALL: u32 = 0x0001_003F;

// Byte offsets within `CONTEXT_X86`: flags, six debug registers, the 112-byte
// `FLOATING_SAVE_AREA`, six segment registers, then the GPRs.
const X86_CTX_FLAGS: usize = 0;
const X86_CTX_FLOAT_SAVE: usize = 28;
const X86_CTX_EDI: usize = 156;
const X86_CTX_EIP: usize = 184;
const X86_CTX_EFLAGS: usize = 192;
const X86_CTX_ESP: usize = 196;
const X86_CTX_EXTENDED: usize = 204;

/// Build a `CONTEXT_X86` blob with recognisable values.
///
/// The XMM file goes in `extended_registers` and **not** in `float_save`,
/// which is filled with a different pattern so that a reader that confused the
/// two is caught rather than accidentally right — Stage 6.4's named defect.
fn build_context_x86(eip: u32, stack_pointer: u32, eflags: u32, mxcsr: u32) -> Vec<u8> {
    let mut ctx = vec![0u8; CONTEXT_X86_SIZE];
    let put32 =
        |c: &mut [u8], off: usize, v: u32| c[off..off + 4].copy_from_slice(&v.to_le_bytes());

    put32(&mut ctx, X86_CTX_FLAGS, CONTEXT_X86_ALL);
    put32(&mut ctx, X86_CTX_EIP, eip);
    put32(&mut ctx, X86_CTX_EFLAGS, eflags);
    put32(&mut ctx, X86_CTX_ESP, stack_pointer);

    // `CONTEXT_X86` stores the GPRs as EDI, ESI, EBX, EDX, ECX, EAX, EBP —
    // which is *not* encoding order, and is the reason a reader has to go
    // through a table rather than copy the struct.
    for (i, value) in [
        0xb000_0001u32, // edi
        0xb000_0002,    // esi
        0xb000_0003,    // ebx
        0xb000_0004,    // edx
        0xb000_0005,    // ecx
        0xb000_0006,    // eax
        0xb000_0007,    // ebp
    ]
    .into_iter()
    .enumerate()
    {
        put32(&mut ctx, X86_CTX_EDI + i * 4, value);
    }

    // The x87 save area, filled with something that is nobody's XMM register.
    for byte in &mut ctx[X86_CTX_FLOAT_SAVE..X86_CTX_FLOAT_SAVE + 112] {
        *byte = 0xcc;
    }

    put32(&mut ctx, X86_CTX_EXTENDED + FXSAVE_MXCSR, mxcsr);
    for i in 0..8 {
        let value: u128 = 0xf00d_0000_0000_0000_0000_0000_0000_0000 | (i as u128 + 1);
        let off = X86_CTX_EXTENDED + FXSAVE_XMM + i * 16;
        ctx[off..off + 16].copy_from_slice(&value.to_le_bytes());
    }

    ctx
}

/// Serialize `spec` into a complete minidump file image.
fn build_minidump(spec: &DumpSpec) -> Vec<u8> {
    let stream_count: u32 =
        2 + u32::from(spec.with_memory_info) + u32::from(!spec.omit_system_info);

    // Header (32 bytes) then the directory, then everything else.
    let dir_rva = 32u32;
    let dir_size = stream_count * 12;
    let body_start = dir_rva + dir_size;

    // Build the body in a separate buffer whose offset zero is `body_start`.
    let mut body = Buf::default();
    // `place`/`len` must report file-absolute RVAs, so pre-pad the body with
    // the header+directory and strip it back off at the end.
    body.0.resize(body_start as usize, 0);

    let context_rva = body.place(&spec.context);
    let region_rvas: Vec<u32> = spec.regions.iter().map(|r| body.place(&r.data)).collect();

    // --- SystemInfoStream (56 bytes) ---
    let system_info_rva = body.len();
    body.u16(spec.arch) // processor_architecture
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
        .bytes(&[0u8; 24]); // cpu (CPU_INFORMATION union)
    let system_info_size = body.len() - system_info_rva;

    // --- ThreadListStream: u32 count, then 48-byte MINIDUMP_THREADs ---
    let thread_list_rva = body.len();
    body.u32(1) // thread count
        .u32(spec.thread_id)
        .u32(0) // suspend_count
        .u32(0) // priority_class
        .u32(0) // priority
        .u64(spec.teb)
        // stack: MINIDUMP_MEMORY_DESCRIPTOR — start, then (size, rva)
        .u64(0)
        .u32(0)
        .u32(0)
        // thread_context: MINIDUMP_LOCATION_DESCRIPTOR
        .u32(spec.context.len() as u32)
        .u32(context_rva);
    let thread_list_size = body.len() - thread_list_rva;

    // --- MemoryListStream: u32 count, then 16-byte descriptors ---
    let memory_list_rva = body.len();
    body.u32(spec.regions.len() as u32);
    for (region, &rva) in spec.regions.iter().zip(&region_rvas) {
        body.u64(region.address)
            .u32(region.data.len() as u32)
            .u32(rva);
    }
    let memory_list_size = body.len() - memory_list_rva;

    // --- MemoryInfoListStream: 16-byte header, then 48-byte entries ---
    //
    // The header is declared as { u32 size_of_header, u32 size_of_entry,
    // u64 number_of_entries } but the crate's parser reads the count as a u32
    // and then skips forward to `size_of_header`, so 16/48/count works for
    // both readings.
    let memory_info_rva = body.len();
    if spec.with_memory_info {
        body.u32(16) // size_of_header
            .u32(48) // size_of_entry
            .u64(spec.regions.len() as u64); // number_of_entries
        for region in &spec.regions {
            body.u64(region.address) // base_address
                .u64(region.address) // allocation_base
                // Deliberately *not* `region.protection`: the protection at
                // allocation time and the current protection are different
                // fields, and a reader that picked the wrong one must fail
                // rather than coincidentally agree.
                .u32(PAGE_NOACCESS) // allocation_protection
                .u32(0) // __alignment1
                .u64(region.data.len() as u64) // region_size
                .u32(0x1000) // state: MEM_COMMIT
                .u32(region.protection) // protection
                .u32(0x0002_0000) // _type: MEM_PRIVATE
                .u32(0); // __alignment2
        }
    }
    let memory_info_size = body.len() - memory_info_rva;

    // --- Header + directory ---
    let mut out = Buf::default();
    out.u32(MINIDUMP_SIGNATURE)
        .u32(MINIDUMP_VERSION)
        .u32(stream_count)
        .u32(dir_rva)
        .u32(0) // checksum
        .u32(0) // time_date_stamp
        .u64(0); // flags
    assert_eq!(out.len(), dir_rva, "header must be 32 bytes");

    let dir_entry = |ty: u32, size: u32, rva: u32, out: &mut Buf| {
        out.u32(ty).u32(size).u32(rva);
    };
    if !spec.omit_system_info {
        dir_entry(
            SYSTEM_INFO_STREAM,
            system_info_size,
            system_info_rva,
            &mut out,
        );
    }
    dir_entry(
        THREAD_LIST_STREAM,
        thread_list_size,
        thread_list_rva,
        &mut out,
    );
    dir_entry(
        MEMORY_LIST_STREAM,
        memory_list_size,
        memory_list_rva,
        &mut out,
    );
    if spec.with_memory_info {
        dir_entry(
            MEMORY_INFO_LIST_STREAM,
            memory_info_size,
            memory_info_rva,
            &mut out,
        );
    }
    assert_eq!(out.len(), body_start, "directory size must match");

    // Splice: header+directory, then the body past the space reserved for them.
    let mut file = out.0;
    file.extend_from_slice(&body.0[body_start as usize..]);
    file
}

/// A minidump file on disk, deleted when dropped.
struct DumpFile(std::path::PathBuf);

impl DumpFile {
    fn new(name: &str, bytes: &[u8]) -> Self {
        Self(Self::write_unique(name, bytes))
    }

    fn write_unique(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir();
        let pid = std::process::id();
        Self::write_first_available(
            bytes,
            std::iter::repeat_with(|| {
                let id = NEXT.fetch_add(1, Ordering::Relaxed);
                root.join(format!("rdex-test-{pid}-{id}-{name}.dmp"))
            }),
        )
    }

    fn write_first_available(
        bytes: &[u8],
        candidates: impl IntoIterator<Item = std::path::PathBuf>,
    ) -> std::path::PathBuf {
        use std::io::{ErrorKind, Write};
        for path in candidates {
            // A counter separates concurrent callers. Exclusive creation also
            // protects an existing fixture left by an earlier process with this PID.
            let mut file = match std::fs::File::create_new(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("creating fixture {}: {e}", path.display()),
            };
            let result = file.write_all(bytes);
            drop(file);
            if let Err(e) = result {
                let _ = std::fs::remove_file(&path);
                panic!("writing fixture {}: {e}", path.display());
            }
            return path;
        }
        panic!("no unused dump fixture path");
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for DumpFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn two_dump_fixtures_cannot_overwrite_or_remove_each_other() {
    // Reserve a real candidate, then deliberately offer it to a second writer.
    // No scheduler timing or clock precision is needed to exercise the retry.
    let first = DumpFile::new("collision", b"first");
    let spare = DumpFile::new("collision", b"spare");
    let next = spare.path().to_owned();
    drop(spare);
    let second = DumpFile(DumpFile::write_first_available(
        b"second",
        [first.path().to_owned(), next.clone()],
    ));
    assert_eq!(second.path(), next);
    assert_eq!(std::fs::read(first.path()).unwrap(), b"first");
    assert_eq!(std::fs::read(second.path()).unwrap(), b"second");
    drop(second);
    assert!(!next.try_exists().unwrap());
    assert_eq!(std::fs::read(first.path()).unwrap(), b"first");
}

const CODE_BASE: u64 = 0x0001_0000;
const RODATA_BASE: u64 = 0x0002_0000;
const STACK_BASE: u64 = 0x0003_0000;
const NEVER_CAPTURED: u64 = 0x0009_0000;
/// The page after [`NEVER_CAPTURED`], also absent from the dump: an access
/// straddling the boundary between the two needs both.
const NEVER_CAPTURED_NEXT: u64 = NEVER_CAPTURED + 0x1000;
/// A window a triage dump captured around some register value: **not**
/// page-aligned, and entirely inside a page that is otherwise absent. Only
/// [`triage_spec`] includes it.
const TRIAGE_WINDOW: u64 = 0x0005_0800;
const TRIAGE_WINDOW_SIZE: usize = 0x200;
const TRIAGE_PAGE: u64 = 0x0005_0000;
const RIP: u64 = CODE_BASE + 0x40;
const RSP: u64 = STACK_BASE + 0x800;
const TEB: u64 = 0x7ff7_1234_0000;
const THREAD_ID: u32 = 0x1a2b;
/// CF | RESERVED1 | PF | ZF.
const EFLAGS: u32 = 0x47;
/// Deliberately **not** `CpuState::default()`'s `0x1f80`: this is that value
/// plus FTZ (bit 15) and DAZ (bit 6), the flush-to-zero pair a `/fp:fast`
/// build leaves in MXCSR. Nothing in the engine produces it by accident.
///
/// With the default here every MXCSR assertion in this file — including the
/// one in `the_dumps_thread_context_reaches_the_engine_the_call_then_runs_on`,
/// which is the only check that the dumped value survives all the way to the
/// call — passes whether or not `apply_thread_context` writes MXCSR at all.
///
/// Read it through [`dumped_mxcsr`], not directly, wherever the comparison is
/// against engine state.
const MXCSR: u32 = 0x9fc0;

/// [`MXCSR`], having first checked it is still distinguishable from what a
/// fresh engine holds.
///
/// Every assertion comparing *engine state* against the fixture's MXCSR goes
/// through here, and that is the whole point: the guard cannot be attached to
/// one test and forgotten at the other, which is what a copy-pasted
/// `assert_ne!` invites. If the constant is ever moved back toward
/// `CpuState::default().mxcsr`, every such site fails loudly, instead of one
/// failing while the other quietly passes against an `apply_thread_context`
/// that never wrote MXCSR at all.
///
/// A `const` assertion would be tidier, but `CpuState::default()` is not a
/// `const fn`, so the check has to run at run time — hence a function each
/// user calls rather than a `const _: () = assert!(..)`.
fn dumped_mxcsr() -> u32 {
    assert_ne!(
        MXCSR,
        remu64::CpuState::default().mxcsr,
        "the fixture's MXCSR must differ from the engine's default, or every assertion made \
         against it holds whether or not the dumped value ever reaches the engine"
    );
    MXCSR
}

fn standard_spec(arch: u16, with_memory_info: bool) -> DumpSpec {
    DumpSpec {
        arch,
        with_memory_info,
        omit_system_info: false,
        thread_id: THREAD_ID,
        teb: TEB,
        context: build_context(RIP, RSP, EFLAGS, MXCSR),
        regions: vec![
            Region {
                address: CODE_BASE,
                data: vec![0xcc; 0x1000],
                protection: PAGE_EXECUTE_READ,
            },
            Region {
                address: RODATA_BASE,
                data: vec![0xaa; 0x1000],
                protection: PAGE_READONLY,
            },
            Region {
                address: STACK_BASE,
                data: vec![0x00; 0x1000],
                protection: PAGE_READWRITE,
            },
        ],
    }
}

/// The standard fixture plus a captured window that is **not** page-aligned —
/// what a dump short of `MiniDumpWithFullMemory` (say
/// `MiniDumpWithIndirectlyReferencedMemory`) actually looks like.
fn triage_spec() -> DumpSpec {
    let mut spec = standard_spec(ARCH_AMD64, true);
    spec.regions.push(Region {
        address: TRIAGE_WINDOW,
        data: vec![0x5a; TRIAGE_WINDOW_SIZE],
        protection: PAGE_READWRITE,
    });
    spec
}

/// The byte ranges the dump at `path` really captured, straight out of
/// [`MinidumpMemory::memory_ranges`] — what a caller must hand the filler.
fn captured_ranges(path: &std::path::Path) -> Vec<(u64, u64)> {
    let dump = minidump::Minidump::read_path(path).unwrap();
    MinidumpMemory::new(&dump).memory_ranges()
}

// ---------------------------------------------------------------------------
// The fixture itself must be trustworthy.
// ---------------------------------------------------------------------------

#[test]
fn the_fixture_is_a_dump_the_minidump_crate_accepts() {
    let file = DumpFile::new("sanity", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).expect("the fixture must parse");
    assert_eq!(loader.get_memory_regions().len(), 3);
    assert_eq!(loader.get_teb_address().unwrap(), TEB);
}

// ---------------------------------------------------------------------------
// Requirement 1 — the thread CONTEXT.
// ---------------------------------------------------------------------------

#[test]
fn the_thread_context_round_trips_out_of_the_dump() {
    let file = DumpFile::new("ctx", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    assert_eq!(loader.thread_ids(), vec![THREAD_ID]);

    let ctx = loader.get_thread_context(THREAD_ID).unwrap();
    assert_eq!(ctx.thread_id, THREAD_ID);
    assert_eq!(ctx.rip, RIP);
    assert_eq!(ctx.rsp(), RSP);
    assert_eq!(ctx.gpr[4], RSP, "RSP is gpr[4] in encoding order");
    assert_eq!(ctx.gpr[0], 0xa000_0000_0000_0001, "rax");
    assert_eq!(ctx.gpr[1], 0xa000_0000_0000_0002, "rcx");
    assert_eq!(ctx.gpr[2], 0xa000_0000_0000_0003, "rdx");
    assert_eq!(ctx.gpr[3], 0xa000_0000_0000_0004, "rbx");
    assert_eq!(ctx.gpr[15], 0xa000_0000_0000_0010, "r15");
    assert_eq!(ctx.rflags, u64::from(EFLAGS));
    assert_eq!(ctx.mxcsr, MXCSR);
    assert_eq!(ctx.teb, TEB);

    for (i, &xmm) in ctx.xmm.iter().enumerate() {
        let expected: u128 = 0xc0de_0000_0000_0000_0000_0000_0000_0000 | (i as u128 + 1);
        assert_eq!(xmm, expected, "xmm{i} must come from the FXSAVE area");
    }

    // The main-thread shortcut must agree with the by-id lookup.
    assert_eq!(loader.main_thread_context().unwrap(), ctx);
}

#[test]
fn applying_the_dumped_context_sets_up_an_engine() {
    let file = DumpFile::new("apply", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let ctx = loader.main_thread_context().unwrap();

    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);
    apply_thread_context(&mut engine, &ctx);

    assert_eq!(engine.reg_read(Register::RIP), RIP);
    assert_eq!(engine.reg_read(Register::RSP), RSP);
    assert_eq!(engine.reg_read(Register::RAX), 0xa000_0000_0000_0001);
    assert_eq!(engine.reg_read(Register::RCX), 0xa000_0000_0000_0002);
    assert_eq!(engine.reg_read(Register::RDX), 0xa000_0000_0000_0003);
    assert_eq!(engine.reg_read(Register::RBX), 0xa000_0000_0000_0004);
    assert_eq!(engine.reg_read(Register::R15), 0xa000_0000_0000_0010);
    assert_eq!(engine.xmm_read(Register::XMM0), ctx.xmm[0]);
    assert_eq!(engine.xmm_read(Register::XMM15), ctx.xmm[15]);
    assert_eq!(engine.cpu.mxcsr, dumped_mxcsr());
    // On x86-64 Windows the TEB is the GS base.
    assert_eq!(engine.cpu.segments.gs.base, TEB);

    let flags = engine.flags_read();
    assert!(flags.contains(remu64::Flags::CF));
    assert!(flags.contains(remu64::Flags::PF));
    assert!(flags.contains(remu64::Flags::ZF));
    assert!(!flags.contains(remu64::Flags::SF));
}

#[test]
fn process_trait_offers_the_context_through_its_new_method() {
    let file = DumpFile::new("trait", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    let via_trait = ProcessTrait::get_thread_context(&loader).unwrap();
    assert_eq!(via_trait, Some(loader.main_thread_context().unwrap()));
}

/// A dump whose system info and whose CONTEXT blob disagree is refused.
///
/// The fixture says `PROCESSOR_ARCHITECTURE_INTEL` and then hands the thread a
/// 1232-byte `CONTEXT_AMD64`. The flavour of a CONTEXT is not self-describing —
/// the system-info stream is the only thing that says which struct the bytes
/// are — so the parser reads it as a `CONTEXT_X86` and finds it does not fit.
/// The refusal is what must happen; a register file recovered from a struct of
/// the wrong shape would be plausible values at every offset.
#[test]
fn a_dump_whose_context_does_not_match_its_architecture_is_refused() {
    let file = DumpFile::new("x86", &build_minidump(&standard_spec(ARCH_INTEL, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    let err = loader.get_thread_context(THREAD_ID).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("no usable CPU context"),
        "the refusal must say the context could not be read, but said: {text}"
    );
}

/// Stage 6.4, end to end and without a Windows host: an x86 dump carrying a
/// real-shaped `CONTEXT_X86` produces a 32-bit [`ThreadContext`], and applying
/// it puts the TEB in **FS**.
///
/// `rdex/tests/wow64_host_oracle.rs` does this against a `CONTEXT_X86` Windows
/// itself wrote, which is the check that matters; this one runs everywhere and
/// covers the *join* — system info picks the flavour, the flavour picks the
/// reader, the reader picks the segment.
#[test]
fn an_x86_dump_yields_a_32_bit_context_whose_teb_lands_in_fs() {
    const EIP: u32 = 0x0040_1234;
    const ESP: u32 = 0x0019_f000;
    const TEB32: u64 = 0x0011_e000;

    let mut spec = standard_spec(ARCH_INTEL, true);
    spec.context = build_context_x86(EIP, ESP, EFLAGS, MXCSR);
    spec.teb = TEB32;
    let file = DumpFile::new("x86ctx", &build_minidump(&spec));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    assert_eq!(
        ProcessTrait::get_architecture(&loader),
        rdex::ProcessArchitecture::X86
    );

    let ctx = loader.get_thread_context(THREAD_ID).unwrap();
    assert_eq!(ctx.architecture(), rdex::ProcessArchitecture::X86);
    assert_eq!(ctx.rip, u64::from(EIP));
    assert_eq!(ctx.rsp(), u64::from(ESP));
    assert_eq!(ctx.teb, TEB32);
    assert_eq!(
        ctx.gprs(),
        // Encoding order: EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI.
        [
            0xb000_0006,
            0xb000_0005,
            0xb000_0004,
            0xb000_0003,
            u64::from(ESP),
            0xb000_0007,
            0xb000_0002,
            0xb000_0001
        ]
    );
    assert_eq!(ctx.xmms().len(), 8);
    assert_eq!(
        ctx.xmms()[0],
        0xf00d_0000_0000_0000_0000_0000_0000_0001,
        "XMM comes from ExtendedRegisters; the FLOATING_SAVE_AREA is 0xcc-filled"
    );
    assert_eq!(ctx.mxcsr, MXCSR);

    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode32, memory);
    apply_thread_context(&mut engine, &ctx);
    assert_eq!(engine.reg_read(Register::RIP), u64::from(EIP));
    assert_eq!(engine.reg_read(Register::RAX), 0xb000_0006);
    assert_eq!(engine.cpu.segments.fs.base, TEB32);
    assert_eq!(
        engine.cpu.segments.gs.base, 0,
        "32-bit Windows puts the TEB on FS, and the x64 line would have put it on GS without \
         reporting anything"
    );
}

/// Stage 6.1: `get_architecture` is a read of the dump's system-info stream,
/// not a constant.
///
/// Before this it returned `X64` for every dump ever loaded, so the dump above
/// — whose `processor_architecture` is `PROCESSOR_ARCHITECTURE_INTEL` — called
/// itself x86-64 and every decision taken from that was taken on a value nobody
/// had checked.
#[test]
fn the_architecture_comes_out_of_the_dumps_system_info_stream() {
    let intel = DumpFile::new(
        "arch-x86",
        &build_minidump(&standard_spec(ARCH_INTEL, true)),
    );
    let amd64 = DumpFile::new(
        "arch-x64",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );

    assert_eq!(
        MinidumpLoader::load(intel.path())
            .unwrap()
            .get_architecture(),
        rdex::ProcessArchitecture::X86,
        "a dump whose system-info stream says INTEL is a 32-bit process"
    );
    assert_eq!(
        MinidumpLoader::load(amd64.path())
            .unwrap()
            .get_architecture(),
        rdex::ProcessArchitecture::X64
    );
}

/// A dump that does not say what machine it came from is refused at load.
///
/// The alternative is a default, and the default would decide the decoder's
/// bitness and every synthetic address in the run. This is the same argument
/// the truncated-dump refusal makes one stream over.
#[test]
fn a_dump_with_no_system_info_stream_is_refused_rather_than_assumed_to_be_x64() {
    let mut spec = standard_spec(ARCH_AMD64, true);
    spec.omit_system_info = true;
    let file = DumpFile::new("nosysinfo", &build_minidump(&spec));

    let text = match MinidumpLoader::load(file.path()) {
        Ok(_) => panic!("a dump that does not name its architecture cannot be given a default"),
        Err(error) => error.to_string(),
    };
    assert!(
        text.contains("system-info"),
        "the refusal must name the missing stream, but said: {text}"
    );
}

#[test]
fn an_unknown_thread_id_is_an_error() {
    let file = DumpFile::new(
        "nothread",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );
    let loader = MinidumpLoader::load(file.path()).unwrap();

    let err = loader.get_thread_context(0xdead).unwrap_err();
    assert!(
        err.to_string().contains("no thread with id"),
        "unexpected error: {err}"
    );
}

// ---------------------------------------------------------------------------
// Requirement 2 — real page protections.
// ---------------------------------------------------------------------------

/// `Permission` is a `bitflags` type with no `PartialEq`; compare raw bits.
#[track_caller]
fn assert_perms(memory: &MinidumpMemory<'_>, address: u64, expected: Permission) {
    let got = MemoryTrait::permissions(memory, address).expect("region must be mapped");
    assert_eq!(
        got.bits(),
        expected.bits(),
        "at {address:#x}: got {got:?}, expected {expected:?}"
    );
}

#[test]
fn protections_come_from_the_dumps_memory_info_stream() {
    let file = DumpFile::new("prot", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    let memory = MinidumpMemory::new(&dump);

    assert!(
        !memory.protections_are_synthetic(),
        "the dump has a memory-info stream, so nothing was guessed"
    );
    assert!(memory.guessed_protection_regions().is_empty());

    assert_perms(&memory, RODATA_BASE, Permission::READ);
    assert_perms(&memory, CODE_BASE, Permission::READ | Permission::EXEC);
    assert_perms(&memory, STACK_BASE, Permission::READ | Permission::WRITE);
}

#[test]
fn a_dump_without_a_memory_info_stream_says_its_protections_are_guessed() {
    let file = DumpFile::new("noinfo", &build_minidump(&standard_spec(ARCH_AMD64, false)));
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    let memory = MinidumpMemory::new(&dump);

    assert!(
        memory.protections_are_synthetic(),
        "with no memory-info stream every protection is invented"
    );

    // The historical behaviour is preserved — but now it is labelled.
    let rwx = Permission::READ | Permission::WRITE | Permission::EXEC;
    assert_perms(&memory, CODE_BASE, rwx);
    assert_perms(&memory, RODATA_BASE, rwx);
    assert_perms(&memory, STACK_BASE, rwx);
}

#[test]
fn a_read_only_region_refuses_a_write_through_the_engine() {
    let file = DumpFile::new("ro", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());

    // The read-only page reads fine...
    let mut buf = [0u8; 4];
    memory.read(RODATA_BASE, &mut buf).unwrap();
    assert_eq!(buf, [0xaa; 4]);

    // ...and refuses a write, which is the whole point of recovering the
    // protections. Before this change every page was RWX and this succeeded.
    let err = memory.write(RODATA_BASE, &[0u8; 4]).unwrap_err();
    assert!(
        matches!(err, remu64::EmulatorError::PermissionDenied { .. }),
        "expected PermissionDenied, got {err:?}"
    );

    // The writable stack page still works.
    memory.write(STACK_BASE, &[1, 2, 3, 4]).unwrap();
}

// ---------------------------------------------------------------------------
// Requirement 3 — opt-in zero fill for pages the dump never captured.
// ---------------------------------------------------------------------------

#[test]
fn an_uncaptured_page_is_an_error_when_the_fill_is_off() {
    let file = DumpFile::new("nofill", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);

    let mut filler = ZeroPageFiller::new();
    assert!(!filler.is_enabled(), "the fill must be off by default");

    let mut buf = [0u8; 8];
    let err = engine.memory.read(NEVER_CAPTURED, &mut buf).unwrap_err();
    assert!(
        matches!(err, remu64::EmulatorError::UnmappedMemory { .. }),
        "expected UnmappedMemory, got {err:?}"
    );

    // The hook declines, so the engine would propagate that error.
    let outcome = HookManager::on_mem_fault(
        &mut filler,
        &mut engine,
        AccessKind::Read,
        NEVER_CAPTURED,
        8,
    )
    .unwrap();
    assert_eq!(outcome, FaultOutcome::Declined);
    assert!(filler.synthesized_pages().is_empty());
}

#[test]
fn an_uncaptured_page_reads_as_zeroes_when_the_fill_is_on_and_is_recorded() {
    let file = DumpFile::new("fill", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);

    let mut filler = ZeroPageFiller::new().enabled(true);

    // A mid-page address, as a real faulting access would give.
    let address = NEVER_CAPTURED + 0x123;
    let outcome =
        HookManager::on_mem_fault(&mut filler, &mut engine, AccessKind::Read, address, 8).unwrap();
    assert_eq!(
        outcome,
        FaultOutcome::Handled,
        "the fill must service the fault"
    );

    // The retry the engine would perform now succeeds, and reads zeroes.
    let mut buf = [0xffu8; 8];
    engine.memory.read(address, &mut buf).unwrap();
    assert_eq!(buf, [0u8; 8]);

    // And the lie is on the record, page-aligned.
    assert_eq!(filler.synthesized_pages(), &[(NEVER_CAPTURED, 0x1000)]);
}

#[test]
fn the_fill_never_invents_a_page_over_one_the_dump_captured() {
    let file = DumpFile::new("overlap", &build_minidump(&standard_spec(ARCH_AMD64, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);

    let mut filler = ZeroPageFiller::new()
        .enabled(true)
        .captured_ranges_from(captured_ranges(file.path()));
    let outcome = filler.fill_page(&mut engine, RODATA_BASE, 8).unwrap();

    assert_eq!(
        outcome,
        FaultOutcome::Declined,
        "a captured page must not be overwritten"
    );
    assert!(filler.synthesized_pages().is_empty());
    assert_eq!(filler.declined_pages(), &[RODATA_BASE]);

    // The dump's real bytes are untouched.
    let mut buf = [0u8; 4];
    engine.memory.read(RODATA_BASE, &mut buf).unwrap();
    assert_eq!(buf, [0xaa; 4]);
}

/// Finding 2, the case the page-aligned fixture above cannot reach.
///
/// Declaring the captured window lets the filler record a policy refusal;
/// backing overlap detection alone cannot supply that diagnostic.
#[test]
fn the_fill_refuses_a_page_holding_a_captured_window_that_is_not_page_aligned() {
    let file = DumpFile::new("triage", &build_minidump(&triage_spec()));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);

    // Sanity: the window really is captured, and the byte the fault would
    // target really is not.
    let mut real = [0u8; 4];
    engine.memory.read(TRIAGE_WINDOW, &mut real).unwrap();
    assert_eq!(real, [0x5a; 4]);
    assert!(engine.memory.read(TRIAGE_PAGE + 0x10, &mut real).is_err());

    let mut filler = ZeroPageFiller::new()
        .enabled(true)
        .captured_ranges_from(captured_ranges(file.path()));

    let outcome = filler
        .fill_page(&mut engine, TRIAGE_PAGE + 0x10, 8)
        .unwrap();

    assert_eq!(
        outcome,
        FaultOutcome::Declined,
        "the page holds captured bytes; inventing over it would shadow them"
    );
    assert!(filler.synthesized_pages().is_empty());
    assert_eq!(filler.declined_pages(), &[TRIAGE_PAGE]);

    // The whole point: the dump's real bytes still read back.
    let mut after = [0u8; 4];
    engine.memory.read(TRIAGE_WINDOW, &mut after).unwrap();
    assert_eq!(
        after, [0x5a; 4],
        "a synthesized page must never shadow captured data"
    );
}

/// Without a range list, the filler cannot name a policy refusal. The
/// minidump backing must still keep even a partial captured page intact.
#[test]
fn without_the_captured_ranges_the_backing_still_preserves_the_window() {
    let file = DumpFile::new("triage-blind", &build_minidump(&triage_spec()));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);

    let mut filler = ZeroPageFiller::new().enabled(true);
    assert!(
        filler.captured_ranges().is_empty(),
        "this exercises the backing without a filler-side range list"
    );

    let outcome = filler
        .fill_page(&mut engine, TRIAGE_PAGE + 0x10, 8)
        .unwrap();

    assert_eq!(outcome, FaultOutcome::Declined);
    assert!(
        filler.declined_pages().is_empty(),
        "no declared range triggered a policy refusal"
    );
    assert!(filler.synthesized_pages().is_empty());
    let mut bytes = [0; TRIAGE_WINDOW_SIZE];
    engine.memory.read(TRIAGE_WINDOW, &mut bytes).unwrap();
    assert_eq!(
        bytes, [0x5a; TRIAGE_WINDOW_SIZE],
        "keep the entire captured window"
    );
    assert!(
        engine.memory.read_u8(TRIAGE_PAGE + 0x10).is_err(),
        "leave the hole a hole"
    );
}

// ---------------------------------------------------------------------------
// Requirement 3, through the engine.
//
// The tests above drive `on_mem_fault` by hand. These run real instructions
// through `emu_start_with_hooks`, which is the only place the engine's
// retry-exactly-once contract is actually exercised.
// ---------------------------------------------------------------------------

/// `movdqu xmm0, [rax]` — a 16-byte load, the shortest way to straddle a page.
const MOVDQU_XMM0_RAX: [u8; 4] = [0xf3, 0x0f, 0x6f, 0x00];

/// Build an engine over the fixture with `code` planted at [`RIP`] and `rax`
/// pointing at `data_address`.
///
/// `write_code` rather than `write`: the code page is `READ | EXEC` now that
/// the real protections are recovered, so an ordinary write would be denied.
fn engine_running(
    loader: &MinidumpLoader<'static>,
    code: &[u8],
    data_address: u64,
) -> Engine<CowMemory<rdex::process_trait::VmMemory>> {
    let memory = CowMemory::new(ProcessTrait::create_memory(loader).unwrap());
    let mut engine = Engine::new_memory(EngineMode::Mode64, memory);
    apply_thread_context(&mut engine, &loader.main_thread_context().unwrap());
    engine.memory.write_code(RIP, code).unwrap();
    engine.reg_write(Register::RAX, data_address);
    engine
}

#[test]
fn the_engine_runs_an_instruction_over_a_page_the_fill_invented() {
    let file = DumpFile::new(
        "run-fill",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut engine = engine_running(&loader, &MOVDQU_XMM0_RAX, NEVER_CAPTURED + 0x40);

    let mut filler = ZeroPageFiller::new()
        .enabled(true)
        .captured_ranges_from(captured_ranges(file.path()));

    engine
        .emu_start_with_hooks(RIP, RIP + MOVDQU_XMM0_RAX.len() as u64, 0, 0, &mut filler)
        .expect("the fill must carry the run past an uncaptured page");

    assert_eq!(engine.xmm_read(Register::XMM0), 0);
    assert_eq!(filler.synthesized_pages(), &[(NEVER_CAPTURED, 0x1000)]);
}

/// Finding 1, through the engine — the test that actually proves the fix.
///
/// The load starts 8 bytes before a page boundary, so it wants bytes from two
/// uncaptured pages. The engine retries **exactly once**, so a fill that
/// repaired only the page holding the faulting address would fault again on the
/// next page and the run would die at the very address the fill was enabled to
/// cover.
#[test]
fn the_engine_survives_a_load_straddling_two_uncaptured_pages() {
    let file = DumpFile::new(
        "run-straddle",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut engine = engine_running(&loader, &MOVDQU_XMM0_RAX, NEVER_CAPTURED_NEXT - 8);

    let mut filler = ZeroPageFiller::new()
        .enabled(true)
        .captured_ranges_from(captured_ranges(file.path()));

    engine
        .emu_start_with_hooks(RIP, RIP + MOVDQU_XMM0_RAX.len() as u64, 0, 0, &mut filler)
        .expect("a straddling access needs every page of the fault, not just the first");

    assert_eq!(engine.xmm_read(Register::XMM0), 0);
    assert_eq!(
        filler.synthesized_pages(),
        &[(NEVER_CAPTURED, 0x1000), (NEVER_CAPTURED_NEXT, 0x1000)],
        "both pages of the straddling access must be invented, and both recorded"
    );
}

#[test]
fn the_engine_still_dies_on_an_uncaptured_page_when_the_fill_is_off() {
    let file = DumpFile::new(
        "run-nofill",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut engine = engine_running(&loader, &MOVDQU_XMM0_RAX, NEVER_CAPTURED_NEXT - 8);

    let mut filler = ZeroPageFiller::new();
    let err = engine
        .emu_start_with_hooks(RIP, RIP + MOVDQU_XMM0_RAX.len() as u64, 0, 0, &mut filler)
        .unwrap_err();

    assert!(
        matches!(err, remu64::EmulatorError::UnmappedMemory { .. }),
        "expected UnmappedMemory, got {err:?}"
    );
    assert!(filler.synthesized_pages().is_empty());
}

/// Finding 2, through the engine: a refused page must leave the run dead rather
/// than quietly zeroing the dump's captured window.
#[test]
fn an_engine_run_never_shadows_a_captured_window_with_zeroes() {
    let file = DumpFile::new("run-triage", &build_minidump(&triage_spec()));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut engine = engine_running(&loader, &MOVDQU_XMM0_RAX, TRIAGE_PAGE + 0x10);

    let mut filler = ZeroPageFiller::new()
        .enabled(true)
        .captured_ranges_from(captured_ranges(file.path()));

    let err = engine
        .emu_start_with_hooks(RIP, RIP + MOVDQU_XMM0_RAX.len() as u64, 0, 0, &mut filler)
        .unwrap_err();

    assert!(
        matches!(err, remu64::EmulatorError::UnmappedMemory { .. }),
        "expected UnmappedMemory, got {err:?}"
    );
    assert!(filler.synthesized_pages().is_empty());
    assert_eq!(filler.declined_pages(), &[TRIAGE_PAGE]);

    let mut after = [0u8; 4];
    engine.memory.read(TRIAGE_WINDOW, &mut after).unwrap();
    assert_eq!(after, [0x5a; 4]);
}

// ---------------------------------------------------------------------------
// Finding 3 — an unrecognised protection is a guess, and says so.
// ---------------------------------------------------------------------------

#[test]
fn a_blank_protection_field_is_recorded_as_a_guess() {
    let mut spec = standard_spec(ARCH_AMD64, true);
    // A dump writer that emitted a memory-info stream but never filled the
    // protection in. The region is denied all access, which is defensible; the
    // caller must be able to find out that we chose that, not the dump.
    spec.regions[1].protection = 0;

    let file = DumpFile::new("blankprot", &build_minidump(&spec));
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    let memory = MinidumpMemory::new(&dump);

    assert!(
        !memory.protections_are_synthetic(),
        "the stream is present; only this one entry is unusable"
    );
    assert_eq!(
        memory.guessed_protection_regions(),
        &[(RODATA_BASE, 0x1000)],
        "an unrecognised protection must not be silent"
    );

    assert_perms(&memory, RODATA_BASE, Permission::NONE);
    // The entries that *were* usable are unaffected.
    assert_perms(&memory, CODE_BASE, Permission::READ | Permission::EXEC);
    assert_perms(&memory, STACK_BASE, Permission::READ | Permission::WRITE);
}

#[test]
fn a_deliberate_page_noaccess_is_not_reported_as_a_guess() {
    let mut spec = standard_spec(ARCH_AMD64, true);
    spec.regions[1].protection = PAGE_NOACCESS;

    let file = DumpFile::new("noaccess", &build_minidump(&spec));
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    let memory = MinidumpMemory::new(&dump);

    assert_perms(&memory, RODATA_BASE, Permission::NONE);
    assert!(
        memory.guessed_protection_regions().is_empty(),
        "PAGE_NOACCESS is what the dump said, not something we invented"
    );
}

// ---------------------------------------------------------------------------
// The join: load a dump, then call a function out of it.
//
// Everything above stops at the engine's edge — it loads a dump and steps raw
// instructions. `win64_abi_test.rs` and `winapi_test.rs` start at the other
// edge — they call functions through `FunctionExecutor`, but over a
// hand-written bare process with no dump behind it. Each half is well tested
// against a stub of the other, and the seam between them — a real
// `MinidumpLoader` handed to a real `FunctionExecutor`, with a real callee
// living in the dump's own read-only executable pages — is what these tests
// cover. Nothing here writes the callee into the engine: the bytes come out of
// the minidump file, through `CowMemory`, as they would from a real dump.
// ---------------------------------------------------------------------------

/// Where the planted callee sits. Offset from [`CODE_BASE`] so it is visibly
/// distinct from the [`RIP`] the fixture's CONTEXT carries.
const CALLEE: u64 = CODE_BASE + 0x100;
/// A writable region standing in for an import address table: the test fills it
/// with real trampoline addresses after the Windows environment is installed,
/// exactly as a loader would.
const IAT_BASE: u64 = 0x0004_0000;
/// How much of the TEB the fixture backs. A real dump captures it; this one has
/// to as well, because `VMContext` points GS there.
const TEB_SIZE: usize = 0x2000;

/// Assemble a body positioned at [`CALLEE`].
fn assemble_callee(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
    let mut assembler = CodeAssembler::new(64).unwrap();
    build(&mut assembler).unwrap();
    assembler.assemble(CALLEE).unwrap()
}

/// The standard fixture with `callee` planted in the executable region, an
/// import table beside it, and the TEB the thread points at.
///
/// The code region keeps its `PAGE_EXECUTE_READ` protection, so the callee runs
/// out of pages that are genuinely not writable — the same shape a dumped
/// function has.
fn callable_spec(callee: &[u8]) -> DumpSpec {
    let mut spec = standard_spec(ARCH_AMD64, true);

    let code = &mut spec.regions[0];
    assert_eq!(code.address, CODE_BASE, "region 0 is the executable one");
    let at = (CALLEE - CODE_BASE) as usize;
    assert!(
        at + callee.len() <= code.data.len(),
        "the callee overruns the captured code page"
    );
    code.data[at..at + callee.len()].copy_from_slice(callee);

    spec.regions.push(Region {
        address: IAT_BASE,
        data: vec![0u8; 0x1000],
        protection: PAGE_READWRITE,
    });
    // A captured TEB names itself (`NtTib.Self`, +0x30 in a TEB64), as every
    // real one does: since task PEB-TEB64 a captured page that does not is
    // refused rather than handed to GS as a TEB.
    let mut teb = vec![0u8; TEB_SIZE];
    teb[0x30..0x38].copy_from_slice(&TEB.to_le_bytes());
    spec.regions.push(Region {
        address: TEB,
        data: teb,
        protection: PAGE_READWRITE,
    });
    spec
}

/// A `PAGE_EXECUTE` region is a region a dumped function can be called out of.
///
/// x86-64 has no execute-only paging without EPT/MBEC, so a Windows
/// `PAGE_EXECUTE` page *is* readable on the hardware the dump came from.
/// Translating it to `EXEC` alone made such a region unfetchable here:
/// `check_executable` passes, because EXEC is exactly what it asks for, and
/// then the fetch that follows needs READ and is denied. `ExecutionHooks`
/// implements no `on_prot_fault`, so there was no repair path in tree either —
/// the region was simply uncallable, which described this emulator's
/// translation rather than the dumped process's memory.
#[test]
fn a_function_in_a_page_execute_region_runs() {
    let body = assemble_callee(|a| {
        a.mov(rax, rcx)?;
        a.add(rax, rdx)?;
        a.ret()
    });

    let mut spec = callable_spec(&body);
    spec.regions[0].protection = PAGE_EXECUTE;

    let file = DumpFile::new("page-execute", &build_minidump(&spec));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut executor = FunctionExecutor::new(&loader).unwrap();

    executor
        .execute_function(
            CALLEE,
            vec![ArgumentType::Integer(40), ArgumentType::Integer(2)],
        )
        .expect("a PAGE_EXECUTE region is readable on x86-64, so its bytes can be fetched");

    assert_eq!(executor.get_return_value(), 42);
}

#[test]
fn a_function_living_in_a_dump_is_called_with_a_mixed_integer_and_double_signature() {
    // The stage's whole point in one test: bytes come out of a minidump file
    // and run as a function, with arguments marshalled per the Microsoft x64
    // ABI, and the answer comes back.
    //
    // `(int, double, int, double, int, double)`. Positions 0-3 are register
    // arguments — RCX, XMM1, R8, XMM3, chosen by position and not by a running
    // float count — and positions 4 and 5 are *stack* arguments at [RSP+0x28]
    // and [RSP+0x30], one of each class. Powers of two, so a misplaced argument
    // cannot coincidentally sum to the right total.
    let body = assemble_callee(|a| {
        a.mov(rax, rcx)?; // 1
        a.add(rax, r8)?; // + 4
        a.add(rax, qword_ptr(rsp + 0x28))?; // + 16    -> 21
        a.addsd(xmm1, xmm3)?; // 2.0 + 8.0
        a.addsd(xmm1, qword_ptr(rsp + 0x30))?; // + 32.0 -> 42.0
        a.cvttsd2si(rdx, xmm1)?;
        a.add(rax, rdx)?; // 21 + 42
        a.ret()
    });

    let file = DumpFile::new("callable", &build_minidump(&callable_spec(&body)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut executor = FunctionExecutor::new(&loader).unwrap();

    executor
        .execute_function(
            CALLEE,
            vec![
                ArgumentType::Integer(1),
                ArgumentType::Float(2.0),
                ArgumentType::Integer(4),
                ArgumentType::Float(8.0),
                ArgumentType::Integer(16),
                ArgumentType::Float(32.0),
            ],
        )
        .expect("a function planted in the dump must run to its `ret`");

    assert_eq!(
        executor.get_return_value(),
        63,
        "21 from the integers (RCX + R8 + [RSP+0x28]) plus 42 from the doubles (XMM1 + XMM3 + \
         [RSP+0x30]); any other total means an argument landed in the wrong place"
    );
}

#[test]
fn a_function_living_in_a_dump_calls_heapalloc_through_its_import_table() {
    // The other half of the stage, joined to the first: the dumped function
    // does not just compute, it calls out to Windows. It reaches the emulated
    // imports the way compiled code does — an indirect `call` through a slot in
    // its import table — rather than through an address baked into the
    // assembly, because the trampoline addresses do not exist until the
    // environment is installed. Filling those slots afterwards is what a loader
    // does, and it also proves the dump's `PAGE_READWRITE` region really is
    // writable through the copy-on-write overlay.
    //
    // GetProcessHeap -> HeapAlloc(32) -> store 0x5a -> read it back ->
    // HeapFree -> return the byte. A wrong heap handle, a null allocation, or a
    // pointer the heap does not recognise each fails the run rather than
    // quietly returning something else.
    let body = assemble_callee(|a| {
        // Entry RSP % 16 == 8; 0x48 brings the call sites to 0 and leaves four
        // 8-byte locals above the 32-byte shadow space this callee owes.
        a.sub(rsp, 0x48)?;
        a.mov(rax, IAT_BASE)?;
        a.mov(qword_ptr(rsp + 0x20), rax)?; // the IAT itself

        a.call(qword_ptr(rax))?; // GetProcessHeap()
        a.mov(qword_ptr(rsp + 0x28), rax)?; // hHeap

        a.mov(rcx, rax)?;
        a.xor(edx, edx)?;
        a.mov(r8d, 32u32)?;
        a.mov(rax, qword_ptr(rsp + 0x20))?;
        a.call(qword_ptr(rax + 8))?; // HeapAlloc(hHeap, 0, 32)
        a.mov(qword_ptr(rsp + 0x30), rax)?; // the block

        a.mov(byte_ptr(rax), 0x5au32)?;
        a.movzx(eax, byte_ptr(rax))?;
        a.mov(qword_ptr(rsp + 0x38), rax)?; // the byte, read back

        a.mov(rcx, qword_ptr(rsp + 0x28))?;
        a.xor(edx, edx)?;
        a.mov(r8, qword_ptr(rsp + 0x30))?;
        a.mov(rax, qword_ptr(rsp + 0x20))?;
        a.call(qword_ptr(rax + 0x10))?; // HeapFree(hHeap, 0, block)

        a.mov(rax, qword_ptr(rsp + 0x38))?;
        a.add(rsp, 0x48)?;
        a.ret()
    });

    let file = DumpFile::new("callable-imports", &build_minidump(&callable_spec(&body)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut executor = FunctionExecutor::new(&loader).unwrap();

    let environment = executor.install_windows_environment().unwrap();
    let imports: Vec<u64> = ["GetProcessHeap", "HeapAlloc", "HeapFree"]
        .iter()
        .map(|name| {
            environment
                .trampoline(name)
                .unwrap_or_else(|| panic!("`{name}` is part of the default API set"))
        })
        .collect();

    // Bind the import table, as a loader would. This is a write into a page the
    // dump captured read/write, so it goes through the copy-on-write overlay.
    for (index, address) in imports.iter().enumerate() {
        executor
            .vm_context
            .engine
            .memory
            .write(IAT_BASE + 8 * index as u64, &address.to_le_bytes())
            .unwrap();
    }

    executor
        .execute_function(CALLEE, vec![])
        .expect("the dumped function's calls into the emulated Windows must all succeed");

    assert_eq!(
        executor.get_return_value(),
        0x5a,
        "the byte the function stored in its own heap block must survive the round trip"
    );
}

#[test]
fn the_dumps_thread_context_reaches_the_engine_the_call_then_runs_on() {
    // `get_thread_context` and `apply_thread_context` have no non-test caller,
    // so nothing else checks that what the dump recovers is what a called
    // function actually sees. RBX is the witness: callee-saved, so
    // `setup_fastcall` never touches it, and the fixture's CONTEXT puts a
    // recognisable value there.
    let body = assemble_callee(|a| {
        a.mov(rax, rbx)?;
        a.ret()
    });

    let file = DumpFile::new("callable-context", &build_minidump(&callable_spec(&body)));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let mut executor = FunctionExecutor::new(&loader).unwrap();

    // The call-site RSP the executor set up, captured only so the assertion
    // below can check that `reset_call_stack` puts exactly it back.
    let call_site_rsp = executor.vm_context.engine.reg_read(Register::RSP);

    let context = ProcessTrait::get_thread_context(&loader)
        .unwrap()
        .expect("the fixture's thread has a CONTEXT");
    apply_thread_context(&mut executor.vm_context.engine, &context);

    // Applying the context faithfully overwrites RSP with the dumped thread's
    // stack pointer, which points into the dump's stack and not into the region
    // this executor mapped. Everything else the context carries is what the
    // call should run under; only RSP has to be taken back, and
    // `reset_call_stack` is the executor telling us where its own call site is.
    // This used to be a hand-rolled save/restore here, which is a second copy
    // of `setup_stack`'s arithmetic and a second thing to drift.
    assert_ne!(
        executor.vm_context.engine.reg_read(Register::RSP),
        call_site_rsp,
        "the fixture must actually move RSP, or this test proves nothing"
    );
    executor.reset_call_stack();
    assert_eq!(
        executor.vm_context.engine.reg_read(Register::RSP),
        call_site_rsp,
        "reset_call_stack must reproduce the RSP the executor started with"
    );

    executor.execute_function(CALLEE, vec![]).unwrap();

    assert_eq!(
        executor.get_return_value(),
        0xa000_0000_0000_0004,
        "the callee must see the RBX the dump's CONTEXT carried, not a zeroed register"
    );
    // `dumped_mxcsr()`, not `MXCSR`: this assertion is only worth anything if
    // the fixture's value is one the engine would not already be holding, and
    // that check lives with the constant so every engine-facing MXCSR
    // assertion in this file gets it rather than just this one.
    assert_eq!(
        executor.vm_context.engine.cpu.mxcsr,
        dumped_mxcsr(),
        "the recovered MXCSR must still be the one the call ran under"
    );
}

// ---------------------------------------------------------------------------
// What the crate already knows, a caller no longer has to rediscover.
// ---------------------------------------------------------------------------

/// A `ProcessTrait` implementor that overrides nothing optional — the shape of
/// a non-minidump process source, and the witness that the additions to the
/// trait have usable defaults instead of forcing every implementor to answer.
struct BareProcess;

impl ProcessTrait for BareProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<rdex::ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<rdex::ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
        Ok(std::sync::Arc::new(remu64::OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0)
    }
    fn get_architecture(&self) -> rdex::ProcessArchitecture {
        rdex::ProcessArchitecture::X64
    }
}

#[test]
fn the_process_reports_the_ranges_the_dump_captured() {
    // The zero-page filler needs these and could not fetch them: by the time
    // the engine holds the memory it is a `CowMemory<Arc<dyn MemoryTrait>>` with
    // the `MinidumpMemory` erased. The process is the way through, so what the
    // process answers must be exactly what the memory would have said.
    let file = DumpFile::new("ranges", &build_minidump(&triage_spec()));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    let from_the_process = ProcessTrait::captured_ranges(&loader);
    assert_eq!(
        from_the_process,
        captured_ranges(file.path()),
        "captured_ranges() must return what MinidumpMemory::memory_ranges() does"
    );
    assert!(
        !from_the_process.is_empty(),
        "the fixture captures memory, so an empty answer would make the \
         comparison above vacuous"
    );
}

#[test]
fn a_process_that_knows_nothing_extra_gets_empty_defaults() {
    // The three additions are defaulted so an existing implementor keeps
    // compiling. Empty/false is the honest "I have nothing to declare".
    let bare = BareProcess;
    assert_eq!(ProcessTrait::captured_ranges(&bare), Vec::new());
    assert!(!ProcessTrait::protections_are_synthetic(&bare));
    assert_eq!(
        ProcessTrait::guessed_protection_regions(&bare),
        Vec::<(u64, usize)>::new()
    );
}

#[test]
fn enabling_the_fill_from_the_process_configures_it_exactly_as_the_hand_form() {
    // The convenience must be the explicit call with the ranges filled in, not
    // a second policy: same enable, same ranges after whatever normalisation
    // the filler does. If these two ever diverge, the safety property the
    // ranges exist for — never invent a page over captured bytes — would hold
    // for one caller and not the other.
    let file = DumpFile::new("fill-from-process", &build_minidump(&triage_spec()));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    let mut fetched = FunctionExecutor::new(&loader).unwrap();
    fetched.enable_zero_fill_from_process();

    let mut by_hand = FunctionExecutor::new(&loader).unwrap();
    by_hand.enable_zero_fill(captured_ranges(file.path()));

    assert!(fetched.is_zero_fill_enabled());
    assert_eq!(
        fetched.zero_fill.captured_ranges(),
        by_hand.zero_fill.captured_ranges()
    );
    assert!(
        !fetched.zero_fill.captured_ranges().is_empty(),
        "an empty range list is what the filler reads as \"nothing is \
         protected\"; the fixture has captured memory, so this must not be it"
    );
}

#[test]
fn the_process_passes_on_what_the_dump_will_not_say_about_protections() {
    let described = DumpFile::new(
        "prot-through",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );
    let loader = MinidumpLoader::load(described.path()).unwrap();
    let executor = FunctionExecutor::new(&loader).unwrap();
    assert!(
        !ProcessTrait::protections_are_synthetic(&loader),
        "this dump has a memory-info stream"
    );
    assert!(
        !executor.protections_are_synthetic(),
        "and the executor must report the same thing its process does"
    );
    assert!(
        ProcessTrait::guessed_protection_regions(&loader).is_empty(),
        "every protection in this fixture is a value we recognise"
    );

    let blind = DumpFile::new(
        "prot-through-blind",
        &build_minidump(&standard_spec(ARCH_AMD64, false)),
    );
    let loader = MinidumpLoader::load(blind.path()).unwrap();
    assert!(
        ProcessTrait::protections_are_synthetic(&loader),
        "a dump with no memory-info stream must say so through the process too"
    );
    assert!(
        ProcessTrait::guessed_protection_regions(&loader).is_empty(),
        "when every region is a guess the flag says so and the list stays empty"
    );
}

#[test]
fn a_guessed_protection_reaches_a_caller_holding_only_the_process() {
    // The three assertions above are all satisfied by a stub returning an
    // empty `Vec`: the described fixture has nothing to report and the blind
    // one is correctly empty. This is the case that is not — a dump that *does*
    // carry a memory-info stream, with one entry whose protection value means
    // nothing, so exactly one region is a guess. `a_blank_protection_field_is_
    // recorded_as_a_guess` pins the same value at the `MinidumpMemory` level;
    // the point here is that it survives the trip out through `ProcessTrait`
    // and the executor, which is where the `CowMemory<Arc<dyn MemoryTrait>>`
    // erasure used to lose it.
    let mut spec = standard_spec(ARCH_AMD64, true);
    spec.regions[1].protection = 0;

    let file = DumpFile::new("guessed-through", &build_minidump(&spec));
    let loader = MinidumpLoader::load(file.path()).unwrap();
    let executor = FunctionExecutor::new(&loader).unwrap();

    assert!(
        !ProcessTrait::protections_are_synthetic(&loader),
        "the stream is present; only this one entry is unusable"
    );
    assert_eq!(
        ProcessTrait::guessed_protection_regions(&loader),
        vec![(RODATA_BASE, 0x1000)],
        "the one region whose protection we chose must be named through the \
         process, not just inside MinidumpMemory"
    );
    assert_eq!(
        executor.guessed_protection_regions(),
        vec![(RODATA_BASE, 0x1000)],
        "and a caller holding only the executor must get the same answer"
    );
}

// ---------------------------------------------------------------------------
// The mapping is owned, not leaked.
// ---------------------------------------------------------------------------

/// Open `path` denying all sharing — succeeds only when nothing else in the
/// system holds the file, a live mmap section included.
///
/// This is the probe that actually distinguishes "the mapping was released"
/// from "the mapping is still there". Deleting is *not*: current Windows
/// unlinks with POSIX semantics, so `remove_file` happily removes the name of a
/// file that still has a section over it, and the data lives on until the last
/// mapping goes. (Which is worth knowing — the leak's most-quoted symptom, a
/// temp directory filling with undeletable `.dmp` files, does not reproduce on
/// a current Windows and Rust. The leak was still entirely real: an
/// `MmapMinidump` per `load`, never freed.)
#[cfg(windows)]
fn open_denying_all_sharing(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(path)
}

#[test]
fn the_mapping_lives_exactly_as_long_as_the_things_that_use_it() {
    // `load` used to `Box::leak` the whole `MmapMinidump` to manufacture the
    // `'static` borrow the `ProcessTrait` impl wants — on every call, in
    // library code, so a process that loaded dumps in a loop mapped every one
    // of them until it exited. The fix is for the loader to own the mapping;
    // this pins both halves of "own", because getting either wrong is a bug:
    // released too late is the leak back again, released too early is a
    // dangling slice in a memory view (`MinidumpMemory` holds slices straight
    // into the mapping, and `create_memory` hands one out in an `Rc` that may
    // outlive the loader).
    //
    // Deliberately not a `DumpFile`: this test owns the file's lifetime.
    let path = DumpFile::write_unique("owned", &build_minidump(&standard_spec(ARCH_AMD64, true)));

    let memory = {
        let loader = MinidumpLoader::load(&path).unwrap();

        #[cfg(windows)]
        assert!(
            open_denying_all_sharing(&path).is_err(),
            "a loaded dump must be mapped — if this passes, the probe below \
             proves nothing about the mapping being released"
        );

        ProcessTrait::create_memory(&loader).unwrap()
    };

    // The loader is gone but its memory view is not, and that view's region
    // slices point into the mapping. It must therefore still be held.
    #[cfg(windows)]
    assert!(
        open_denying_all_sharing(&path).is_err(),
        "a memory view outliving its loader must keep the mapping alive; \
         releasing it here would leave the view's slices dangling"
    );

    drop(memory);

    // Nothing refers to the mapping any more, so it must be gone.
    #[cfg(windows)]
    open_denying_all_sharing(&path).expect(
        "with the loader and its memory view both dropped nothing should hold \
         the dump; if this fails, the mapping is still alive and `load` is \
         still leaking",
    );

    std::fs::remove_file(&path).expect("and the dump file itself must be removable");
}

#[test]
fn a_memory_view_outlives_the_loader_that_made_it() {
    // `create_memory` returns an `Arc<dyn MemoryTrait + 'static>` a caller may
    // keep past the loader. The view therefore has to keep the mapping alive on
    // its own account rather than borrowing the loader's — and every region
    // slice inside it points straight into that mapping, so if it did not, this
    // read would be a use-after-free rather than a compile error. Reading the
    // dump's own bytes back after the loader is gone is the check.
    let file = DumpFile::new(
        "outlives",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );

    let memory = {
        let loader = MinidumpLoader::load(file.path()).unwrap();
        ProcessTrait::create_memory(&loader).unwrap()
    };

    let mut buffer = [0u8; 4];
    memory
        .read(CODE_BASE, &mut buffer)
        .expect("the dump's code page must still be readable after the loader is dropped");
    assert_eq!(
        buffer, [0xcc; 4],
        "and must still hold the dump's bytes, not freed memory"
    );
}

// ---------------------------------------------------------------------------
// `MinidumpMemory` as a `MemoryTrait`: the mapping half of the trait.
//
// Everything above reads a dump. Nothing exercised the three operations that
// *modify* the map, and a mutation run said so: `protect`'s whole body, its
// `addr + size` end computation and both halves of its overlap test could all
// be changed without a test failing, and `map`/`unmap` — which exist to
// **refuse**, because a dump has no pages to hand out — could each be replaced
// by `Ok(())`, so a caller would be told its mapping had succeeded.
// ---------------------------------------------------------------------------

/// A `MinidumpMemory` over the standard fixture, and the file that backs it.
///
/// The `DumpFile` is returned alongside because the dump borrows the mapping
/// and the mapping borrows the path; dropping the file first unmaps underneath
/// the view.
fn standard_dump() -> (DumpFile, minidump::Minidump<'static, memmap2::Mmap>) {
    let file = DumpFile::new(
        "memtrait",
        &build_minidump(&standard_spec(ARCH_AMD64, true)),
    );
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    (file, dump)
}

#[test]
fn a_dump_backed_memory_refuses_to_map_or_unmap() {
    let (_file, dump) = standard_dump();
    let mut memory = MinidumpMemory::new(&dump);

    // Silently answering `Ok(())` here would tell a caller it now has a page at
    // an address the dump never captured.
    let mapped = MemoryTrait::map(&mut memory, NEVER_CAPTURED, 0x1000, Permission::ALL);
    assert!(
        matches!(&mapped, Err(EmulatorError::InvalidArgument(m))
                 if m.contains("Cannot map new memory regions")),
        "a dump has no pages to hand out, so `map` must refuse: got {mapped:?}"
    );

    let unmapped = MemoryTrait::unmap(&mut memory, CODE_BASE, 0x1000);
    assert!(
        matches!(&unmapped, Err(EmulatorError::InvalidArgument(m))
                 if m.contains("Cannot unmap memory regions")),
        "the dump's regions are the dump's, so `unmap` must refuse: got {unmapped:?}"
    );

    // And the refusals must be refusals, not quiet no-ops that changed things.
    assert!(!memory.is_mapped(NEVER_CAPTURED));
    assert_perms(&memory, CODE_BASE, Permission::READ | Permission::EXEC);
}

/// `protect` re-permissions the region it names, and only that one — and it
/// does so in the ordinary order of operations, where the page has already
/// been looked at.
///
/// The "before" reading is taken from `memory` itself, on purpose.
/// `MinidumpMemory::find_region` memoises its last hit by *value*, so a
/// `permissions()`/`read()` ahead of the `protect` leaves a clone carrying the
/// old permissions in that cache; unless `protect` invalidates it, the
/// re-protection reads back as a no-op. Reading through a throwaway view first
/// would step around exactly the bug worth testing.
#[test]
fn protect_changes_one_regions_permissions_and_leaves_the_others_alone() {
    let (_file, dump) = standard_dump();

    let mut memory = MinidumpMemory::new(&dump);

    // Populate the `find_region` memo with the pre-`protect` permissions, both
    // ways a caller reaches it: the permission query and an actual read.
    assert_perms(&memory, RODATA_BASE, Permission::READ);
    let mut buf = [0u8; 4];
    MemoryTrait::read(&memory, RODATA_BASE, &mut buf).expect("the dump captured this page");

    MemoryTrait::protect(
        &mut memory,
        RODATA_BASE,
        0x1000,
        Permission::READ | Permission::WRITE,
    )
    .expect("the region is in the dump, so re-protecting it must succeed");

    assert_perms(&memory, RODATA_BASE, Permission::READ | Permission::WRITE);
    // The neighbours are the other half of the claim: an `end` computed as
    // `addr * size` rather than `addr + size` still covers the requested
    // region, and sweeps up everything above it as well.
    assert_perms(&memory, CODE_BASE, Permission::READ | Permission::EXEC);
    assert_perms(&memory, STACK_BASE, Permission::READ | Permission::WRITE);
}

/// `MinidumpMemory::find_region` keeps a one-slot hint — the start address of
/// the region it last answered with, re-fetched live from the tree and
/// `contains`-checked before it is believed — the same design as
/// `OwnedMemory::last_hit` in `remu64`. This is the `MinidumpMemory` copy of
/// `remu64/tests/memory_model_test.rs::a_stale_region_hint_never_answers_wrong`,
/// narrowed to the mutations a dump view can undergo: its region *set* never
/// changes (no `map`/`unmap`, no splitting), so the only ways the hint can be
/// stale are "the address is in another region", "the address is in no
/// region", and "the hinted region's permissions changed under it".
///
/// Removing the `contains` recheck on the hint turns the first two arms red;
/// memoising the region by value rather than by key turns the third red.
#[test]
fn a_stale_region_hint_never_answers_wrong() {
    let (_file, dump) = standard_dump();
    let mut memory = MinidumpMemory::new(&dump);

    // Another region: the hint points at CODE; RODATA is a different key and
    // must come back as itself, not as CODE's slice under RODATA's address.
    let code = MemoryTrait::find_region(&memory, CODE_BASE + 0x10).expect("captured");
    assert_eq!((code.address, code.data[0]), (CODE_BASE, 0xcc));
    let rodata = MemoryTrait::find_region(&memory, RODATA_BASE + 0x10).expect("captured");
    assert_eq!(
        (rodata.address, rodata.data[0]),
        (RODATA_BASE, 0xaa),
        "a hint at one region must not answer for an address in another"
    );

    // No region: the hint points at RODATA; the page above it was never
    // captured and must miss rather than read as RODATA's bytes.
    assert!(
        MemoryTrait::find_region(&memory, RODATA_BASE + 0x1000).is_none(),
        "a hint at a region must not answer for the uncaptured page after it"
    );
    assert!(
        MemoryTrait::find_region(&memory, NEVER_CAPTURED).is_none(),
        "a hint must not answer for an address in no region at all"
    );

    // A miss must not be cached against the next hit on the hinted region.
    assert_perms(&memory, RODATA_BASE, Permission::READ);

    // Permissions changed under the hint: `protect` edits the tree in place,
    // and the next lookup through the hint has to see the tree, not a copy.
    MemoryTrait::protect(
        &mut memory,
        RODATA_BASE,
        0x1000,
        Permission::READ | Permission::WRITE,
    )
    .expect("the region is in the dump");
    assert_perms(&memory, RODATA_BASE, Permission::READ | Permission::WRITE);

    // And every region still answers as itself after all of that.
    assert_perms(&memory, CODE_BASE, Permission::READ | Permission::EXEC);
    assert_perms(&memory, STACK_BASE, Permission::READ | Permission::WRITE);
    assert_perms(&memory, RODATA_BASE, Permission::READ | Permission::WRITE);
}

/// The standard fixture with CODE grown to `0x11000` bytes, so it runs from
/// `CODE_BASE` to `RODATA_BASE + 0x1000` and the RODATA range lies entirely
/// inside it: a `MemoryListStream` with two descriptors claiming the page at
/// `RODATA_BASE`. A real dump file, written by the builder above and parsed by
/// the `minidump` crate; nothing is patched after the fact. The two ranges
/// are written to the list in *descending* address order, so the check has
/// to sort by address to see the overlap at all: a check against the
/// previous entry in file order would compare RODATA with nothing and CODE
/// with a range that ends before it starts.
fn overlapping_spec() -> DumpSpec {
    let mut spec = standard_spec(ARCH_AMD64, true);
    spec.regions[0].data = vec![0xcc; 0x11000];
    spec.regions.swap(0, 1);
    spec
}

/// A dump that describes one byte two ways is refused at load, naming both
/// ranges. This is the loud half of the overlap invariant `MinidumpMemory`'s
/// region lookup rests on (its doc on `regions` says why regions must not
/// overlap); the quiet half is the next test.
#[test]
fn a_dump_whose_captured_ranges_overlap_is_refused_at_load() {
    let file = DumpFile::new("overlap-load", &build_minidump(&overlapping_spec()));
    let err = MinidumpLoader::load(file.path())
        .err()
        .expect("two descriptors claiming one page must not load as one address space");
    let message = format!("{err:#}");
    assert!(
        message.contains("captured range 0x20000..0x21000 overlaps 0x10000..0x21000"),
        "the refusal must name both ranges: {message}"
    );
}

/// `MinidumpMemory::new` stays infallible, so on the same dump it must instead
/// make the region set overlap-free by construction: the later-starting range
/// is left out whole and recorded. The observable claim is that an address in
/// the overlap answers the *same* region whether the hint is cold (a fresh
/// view) or warm (the first region was just looked up) — without the
/// construction-time rule, the cold path's tree search names RODATA and the
/// warm path's hint names CODE, and the answer depends on what was asked last.
#[test]
fn an_overlapping_range_is_left_out_so_the_hint_and_the_tree_agree() {
    let file = DumpFile::new("overlap-view", &build_minidump(&overlapping_spec()));
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    let in_the_overlap = RODATA_BASE + 0x800;

    // Cold: nothing hinted, the tree search answers.
    let cold = MinidumpMemory::new(&dump);
    let cold_answer = MemoryTrait::find_region(&cold, in_the_overlap).expect("captured");

    // Warm: the first region was just looked up, so the hint points at it.
    let warm = MinidumpMemory::new(&dump);
    assert_eq!(
        MemoryTrait::find_region(&warm, CODE_BASE + 0x800)
            .expect("captured")
            .address,
        CODE_BASE
    );
    let warm_answer = MemoryTrait::find_region(&warm, in_the_overlap).expect("captured");

    assert_eq!(
        (cold_answer.address, cold_answer.data[0]),
        (warm_answer.address, warm_answer.data[0]),
        "an address in an overlap must not answer differently by hint state"
    );
    // And which one it is: the range with the lower base is kept, the one
    // that started inside it is out, and the record says so.
    assert_eq!(
        (cold_answer.address, cold_answer.data[0]),
        (CODE_BASE, 0xcc)
    );
    assert_eq!(cold.overlapping_regions(), &[(RODATA_BASE, 0x1000)]);
    assert_eq!(cold.region_count(), 2, "CODE and STACK; RODATA is out");
    assert_eq!(
        cold.memory_ranges(),
        vec![
            (CODE_BASE, CODE_BASE + 0x11000),
            (STACK_BASE, STACK_BASE + 0x1000)
        ]
    );
    // A well-formed dump records nothing.
    let (_file, dump) = standard_dump();
    assert!(MinidumpMemory::new(&dump).overlapping_regions().is_empty());
}

/// The standard fixture with RODATA moved to `CODE_BASE + 0x1000` — the byte
/// where CODE ends. Two ranges that touch and share no byte: the boundary
/// case that tells the overlap rule's `<` apart from `<=`. A writer that
/// captures a process page by page produces exactly this shape, so a rule
/// that refused it would refuse ordinary dumps.
fn adjacent_spec() -> DumpSpec {
    let mut spec = standard_spec(ARCH_AMD64, true);
    spec.regions[1].address = CODE_BASE + 0x1000;
    spec
}

/// Adjacent is not overlapping: the loader loads it, reports both ranges, and
/// the view answers the *second* region for the first byte of the second
/// range — through the tree on a cold view, and past a hint warmed on the
/// first region, which contains every byte up to that one and not it.
#[test]
fn two_adjacent_captured_ranges_are_two_regions_and_not_an_overlap() {
    let rodata = CODE_BASE + 0x1000;
    let file = DumpFile::new("adjacent", &build_minidump(&adjacent_spec()));

    // Layer (b): the loader's rule is `<`, so touching ranges load.
    let loader = MinidumpLoader::load(file.path())
        .expect("two ranges that touch and share no byte are a well-formed dump");
    let mut ranges = loader.captured_ranges();
    ranges.sort_unstable();
    assert_eq!(
        ranges,
        vec![
            (CODE_BASE, rodata),
            (rodata, rodata + 0x1000),
            (STACK_BASE, STACK_BASE + 0x1000)
        ],
        "both touching ranges must be reported, neither swallowed by the other"
    );

    // Layer (a): the view keeps both, and the boundary byte belongs to the
    // second — hint cold and hint warm alike.
    let dump = minidump::Minidump::read_path(file.path()).unwrap();
    let cold = MinidumpMemory::new(&dump);
    assert!(cold.overlapping_regions().is_empty());
    assert_eq!(cold.region_count(), 3);
    let cold_answer = MemoryTrait::find_region(&cold, rodata).expect("captured");
    assert_eq!(
        (cold_answer.address, cold_answer.data[0]),
        (rodata, 0xaa),
        "the first byte of the second range is the second range's, not the first's last"
    );

    let warm = MinidumpMemory::new(&dump);
    let first = MemoryTrait::find_region(&warm, rodata - 1).expect("captured");
    assert_eq!((first.address, first.data[0]), (CODE_BASE, 0xcc));
    let warm_answer = MemoryTrait::find_region(&warm, rodata).expect("captured");
    assert_eq!(
        (warm_answer.address, warm_answer.data[0]),
        (rodata, 0xaa),
        "a hint on the first region must not answer for the byte where it ends"
    );
    assert_perms(&warm, rodata, Permission::READ);
    assert_perms(&warm, rodata - 1, Permission::READ | Permission::EXEC);
}

#[test]
fn protect_on_a_range_the_dump_does_not_cover_reports_the_whole_request() {
    let (_file, dump) = standard_dump();
    let mut memory = MinidumpMemory::new(&dump);

    let err = MemoryTrait::protect(&mut memory, NEVER_CAPTURED, 0x2000, Permission::ALL)
        .expect_err("nothing is mapped there");

    // Managing the map is not a guest access, so the miss is reported as the
    // whole requested range, as a `Write` — the same convention `remu64`'s own
    // `protect_range` follows.
    match err {
        EmulatorError::UnmappedMemory {
            address,
            size,
            kind,
        } => assert_eq!(
            (kind, address, size),
            (AccessKind::Write, NEVER_CAPTURED, 0x2000),
        ),
        other => panic!("expected an unmapped-memory error, got {other:?}"),
    }
}

#[test]
fn protect_stops_at_the_byte_below_a_region_rather_than_touching_it() {
    let (_file, dump) = standard_dump();
    let mut memory = MinidumpMemory::new(&dump);

    // A range whose *end* is exactly `RODATA_BASE`. Half-open means it does not
    // include that page, so this must miss entirely — the boundary case that
    // tells `region.start() < end` apart from `<=`.
    let err = MemoryTrait::protect(&mut memory, RODATA_BASE - 0x1000, 0x1000, Permission::ALL)
        .expect_err("the range ends where the region begins, so it covers nothing");
    assert!(matches!(err, EmulatorError::UnmappedMemory { .. }));
    assert_perms(&memory, RODATA_BASE, Permission::READ);
}

#[test]
fn protect_starting_at_the_byte_above_a_region_does_not_reach_back_into_it() {
    let (_file, dump) = standard_dump();
    let mut memory = MinidumpMemory::new(&dump);

    // The mirror of the test above, on the other bound: a range that *begins*
    // exactly where a region ends. Half-open again, so it covers nothing —
    // this is what tells `addr < region.end()` apart from `<=`.
    let err = MemoryTrait::protect(&mut memory, CODE_BASE + 0x1000, 0x1000, Permission::ALL)
        .expect_err("the range begins where the region ends, so it covers nothing");
    assert!(matches!(err, EmulatorError::UnmappedMemory { .. }));
    assert_perms(&memory, CODE_BASE, Permission::READ | Permission::EXEC);
}

#[test]
fn the_view_reports_one_region_per_captured_range() {
    let (_file, dump) = standard_dump();
    let memory = MinidumpMemory::new(&dump);

    let mut starts: Vec<u64> = memory.regions().map(|r| r.start()).collect();
    starts.sort_unstable();
    assert_eq!(starts, vec![CODE_BASE, RODATA_BASE, STACK_BASE]);
    assert_eq!(memory.region_count(), starts.len());
}

#[test]
fn the_by_reference_view_reads_the_dump_and_refuses_every_modification() {
    let (_file, dump) = standard_dump();
    let owned = MinidumpMemory::new(&dump);

    // `&MinidumpMemory` is its own `MemoryTrait` impl, for handing a read-only
    // view somewhere that wants ownership of one. Its `read` is the trait's
    // default, which walks `find_region` — so a `find_region` that answers
    // `None` makes every read fail rather than merely losing an optimisation.
    let mut view: &MinidumpMemory<'_> = &owned;
    let mut buf = [0u8; 4];
    MemoryTrait::read(&view, CODE_BASE, &mut buf).expect("the dump captured this page");
    assert_eq!(buf, [0xcc; 4]);
    assert!(MemoryTrait::find_region(&view, CODE_BASE).is_some());
    assert_eq!(
        MemoryTrait::permissions(&view, CODE_BASE).unwrap().bits(),
        (Permission::READ | Permission::EXEC).bits()
    );

    for (what, result) in [
        (
            "map",
            MemoryTrait::map(&mut view, NEVER_CAPTURED, 0x1000, Permission::ALL),
        ),
        ("unmap", MemoryTrait::unmap(&mut view, CODE_BASE, 0x1000)),
        (
            "protect",
            MemoryTrait::protect(&mut view, CODE_BASE, 0x1000, Permission::ALL),
        ),
    ] {
        assert!(
            matches!(result, Err(EmulatorError::InvalidArgument(_))),
            "a by-reference view cannot {what}, and must say so: got {result:?}"
        );
    }
    // It cannot hand out a mutable region either, whatever the address.
    assert!(MemoryTrait::find_region_mut(&mut view, CODE_BASE).is_none());
}

// ---------------------------------------------------------------------------
// `ZeroPageFiller`'s in-place setter, beside its already-tested builder.
// ---------------------------------------------------------------------------

/// `set_stop_on_declined` does what `stop_on_declined` does, and the getter
/// reports it.
///
/// The consuming builder is covered several times above; the in-place setter
/// and its getter were not, and a mutation run replaced the setter's body with
/// `()` and hard-wired the getter to `false` without a test failing. Exactly
/// the asymmetry that `enabled`/`set_enabled`/`is_enabled` does not have.
#[test]
fn the_in_place_stop_setter_agrees_with_the_builder() {
    let mut filler = ZeroPageFiller::new();
    assert!(!filler.stops_on_declined(), "off by default");

    filler.set_stop_on_declined(true);
    assert!(
        filler.stops_on_declined(),
        "the setter must be visible through the getter"
    );
    assert!(
        ZeroPageFiller::new()
            .stop_on_declined(true)
            .stops_on_declined(),
        "and must agree with the builder it mirrors"
    );

    filler.set_stop_on_declined(false);
    assert!(!filler.stops_on_declined(), "and it must turn back off");
}
