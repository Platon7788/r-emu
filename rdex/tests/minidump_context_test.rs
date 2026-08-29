//! End-to-end tests for what `rdex` recovers from a minidump: the thread's
//! CONTEXT, the real page protections, and the opt-in zero-fill for pages the
//! dump never captured.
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

use rdex::minidump_loader::MinidumpLoader;
use rdex::minidump_memory::MinidumpMemory;
use rdex::process_trait::ProcessTrait;
use rdex::thread_context::apply_thread_context;
use rdex::zero_fill::ZeroPageFiller;
use remu64::memory::{CowMemory, MemoryTrait};
use remu64::{AccessKind, Engine, EngineMode, HookManager, Permission, Register};

// ---------------------------------------------------------------------------
// Win32 memory-protection constants used by the fixture.
// ---------------------------------------------------------------------------

const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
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
    thread_id: u32,
    teb: u64,
    context: [u8; CONTEXT_SIZE],
}

/// Build a `CONTEXT_AMD64` blob with recognisable values.
fn build_context(rip: u64, rsp: u64, eflags: u32, mxcsr: u32) -> [u8; CONTEXT_SIZE] {
    let mut ctx = [0u8; CONTEXT_SIZE];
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
        rsp,                   // rsp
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

/// Serialize `spec` into a complete minidump file image.
fn build_minidump(spec: &DumpSpec) -> Vec<u8> {
    let stream_count: u32 = if spec.with_memory_info { 4 } else { 3 };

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
        .u32(CONTEXT_SIZE as u32)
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
                .u32(region.protection) // allocation_protection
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
    dir_entry(
        SYSTEM_INFO_STREAM,
        system_info_size,
        system_info_rva,
        &mut out,
    );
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
        let mut path = std::env::temp_dir();
        path.push(format!(
            "rdex-test-{}-{}-{name}.dmp",
            std::process::id(),
            // Distinguish concurrently-running tests within one process.
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, bytes).expect("write fixture dump");
        DumpFile(path)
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

const CODE_BASE: u64 = 0x0001_0000;
const RODATA_BASE: u64 = 0x0002_0000;
const STACK_BASE: u64 = 0x0003_0000;
const NEVER_CAPTURED: u64 = 0x0009_0000;
const RIP: u64 = CODE_BASE + 0x40;
const RSP: u64 = STACK_BASE + 0x800;
const TEB: u64 = 0x7ff7_1234_0000;
const THREAD_ID: u32 = 0x1a2b;
/// CF | RESERVED1 | PF | ZF.
const EFLAGS: u32 = 0x47;
const MXCSR: u32 = 0x1f80;

fn standard_spec(arch: u16, with_memory_info: bool) -> DumpSpec {
    DumpSpec {
        arch,
        with_memory_info,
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

    for i in 0..16 {
        let expected: u128 = 0xc0de_0000_0000_0000_0000_0000_0000_0000 | (i as u128 + 1);
        assert_eq!(
            ctx.xmm[i], expected,
            "xmm{i} must come from the FXSAVE area"
        );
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
    assert_eq!(engine.cpu.mxcsr, MXCSR);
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

#[test]
fn a_non_x86_64_dump_is_refused_rather_than_silently_zeroed() {
    let file = DumpFile::new("x86", &build_minidump(&standard_spec(ARCH_INTEL, true)));
    let loader = MinidumpLoader::load(file.path()).unwrap();

    let err = loader.get_thread_context(THREAD_ID).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("not an x86-64 process"),
        "unexpected error: {text}"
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
    let memory = MinidumpMemory::new(&dump).unwrap();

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
    let memory = MinidumpMemory::new(&dump).unwrap();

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
    let handled = HookManager::on_mem_fault(
        &mut filler,
        &mut engine,
        AccessKind::Read,
        NEVER_CAPTURED,
        8,
    )
    .unwrap();
    assert!(!handled);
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
    let handled =
        HookManager::on_mem_fault(&mut filler, &mut engine, AccessKind::Read, address, 8).unwrap();
    assert!(handled, "the fill must service the fault");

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

    let mut filler = ZeroPageFiller::new().enabled(true);
    let handled = filler.fill_page(&mut engine, RODATA_BASE).unwrap();

    assert!(!handled, "a captured page must not be overwritten");
    assert!(filler.synthesized_pages().is_empty());

    // The dump's real bytes are untouched.
    let mut buf = [0u8; 4];
    engine.memory.read(RODATA_BASE, &mut buf).unwrap();
    assert_eq!(buf, [0xaa; 4]);
}
