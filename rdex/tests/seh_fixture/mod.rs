//! The SEH oracle's fixture: hand-assembled functions with hand-built
//! `RUNTIME_FUNCTION`s, `UNWIND_INFO`s naming `__C_specific_handler`, and
//! `SCOPE_TABLE_AMD64`s, in a synthetic PE32+ module the host registers
//! with `RtlAddFunctionTable` and the emulator finds through its module
//! list — so that Windows and rdex dispatch the same fault over the same
//! bytes, and what each handler recorded can be compared.
//!
//! Everything here is a *file layout* written byte by byte, never a value
//! the dispatcher under test produced: the scope table is `Count` then four
//! RVAs per record, the unwind info is `winnt.h`'s, the results buffer is
//! qword slots at fixed offsets that the assembled handlers write and the
//! test reads back from each side.
//!
//! Windows x86-64 only, like the oracle that uses it; `seh_host_oracle.rs`
//! gates the module, and a host-free test that needs the results layout
//! alone can use [`results`] without the host half.

#![allow(dead_code)]

use core::ffi::c_void;

use iced_x86::IcedError;
use iced_x86::code_asm::*;
use rdex::{ArgumentType, FunctionExecutor, ModuleInfo, ProcessArchitecture, ProcessTrait};
use remu64::Permission;
use remu64::memory::{MemoryTrait, OwnedMemory};

// ---------------------------------------------------------------------------
// The results buffer
// ---------------------------------------------------------------------------

/// Where each handler writes what it saw: qword slots at these offsets from
/// the buffer's base, the same on both sides.
pub mod results {
    /// How many log entries have been appended.
    pub const LOG_COUNT: i32 = 0x00;
    /// The log: one tag per handler invocation, in order. Sixteen slots.
    pub const LOG: i32 = 0x08;
    /// The record's `ExceptionCode`.
    pub const CODE: i32 = 0x100;
    /// The record's `ExceptionFlags`.
    pub const FLAGS: i32 = 0x108;
    /// The record's `ExceptionAddress`.
    pub const ADDRESS: i32 = 0x110;
    /// The record's `NumberParameters`.
    pub const NUMBER_PARAMETERS: i32 = 0x118;
    /// `ExceptionInformation[0]`.
    pub const INFORMATION_0: i32 = 0x120;
    /// `ExceptionInformation[1]`.
    pub const INFORMATION_1: i32 = 0x128;
    /// The context's `ContextFlags`.
    pub const CONTEXT_FLAGS: i32 = 0x130;
    /// The context's `Rip`.
    pub const CONTEXT_RIP: i32 = 0x138;
    /// The context's `Rsp`.
    pub const CONTEXT_RSP: i32 = 0x140;
    /// The establisher frame a filter or termination handler was handed
    /// in `rdx`.
    pub const ESTABLISHER: i32 = 0x148;
    /// The guarded function's `rsp` after its prologue.
    pub const FRAME_RSP: i32 = 0x150;
    /// `rax` at the `__except` landing pad.
    pub const LANDING_RAX: i32 = 0x158;
    /// How many times the `__finally` ran.
    pub const FINALLY_COUNT: i32 = 0x160;
    /// The `AbnormalTermination` argument (`rcx`) the `__finally` saw.
    pub const FINALLY_ABNORMAL: i32 = 0x168;
    /// `rax` after `RaiseException` returned, or after an `int3` was
    /// continued past.
    pub const RAX_AFTER: i32 = 0x170;
    /// The argument `RaiseException` is given by address.
    pub const RAISE_ARGUMENT: i32 = 0x178;
    /// The context's `Rax`, as a handler saw it.
    pub const CONTEXT_RAX: i32 = 0x180;
    /// How many times a handler was entered (the recursion case).
    pub const HITS: i32 = 0x188;
    /// The `ExceptionCode` of the record the handler's record chains to
    /// through `ExceptionRecord`, or zero when it chains to nothing.
    pub const CHAINED_CODE: i32 = 0x190;
    /// Bytes the buffer spans.
    pub const SIZE: usize = 0x200;

    /// The log tags.
    pub const TAG_FILTER: i32 = 1;
    pub const TAG_FILTER_INNER: i32 = 2;
    pub const TAG_FILTER_OUTER: i32 = 3;
    pub const TAG_LANDING: i32 = 4;
    pub const TAG_FINALLY: i32 = 5;
    pub const TAG_VEH: i32 = 6;
    pub const TAG_VEH_A: i32 = 7;
    pub const TAG_VEH_B: i32 = 8;
    pub const TAG_RECOVERED: i32 = 9;
    pub const TAG_UNHANDLED_FILTER: i32 = 10;
    pub const TAG_AFTER_RAISE: i32 = 11;
    pub const TAG_AFTER_INT3: i32 = 12;
    pub const TAG_LANDING_INNER: i32 = 13;

    /// A tag's name, for messages.
    pub fn tag_name(tag: u64) -> &'static str {
        match tag as i32 {
            TAG_FILTER => "filter",
            TAG_FILTER_INNER => "filter(inner)",
            TAG_FILTER_OUTER => "filter(outer)",
            TAG_LANDING => "landing",
            TAG_FINALLY => "finally",
            TAG_VEH => "veh",
            TAG_VEH_A => "veh A",
            TAG_VEH_B => "veh B",
            TAG_RECOVERED => "recovered",
            TAG_UNHANDLED_FILTER => "unhandled filter",
            TAG_AFTER_RAISE => "after RaiseException",
            TAG_AFTER_INT3 => "after int3",
            TAG_LANDING_INNER => "landing(inner)",
            _ => "?",
        }
    }
}

/// What one side's handlers recorded, read back out of the results buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub log: Vec<u64>,
    pub code: u32,
    pub flags: u32,
    pub address: u64,
    pub number_parameters: u32,
    pub information: [u64; 2],
    pub context_flags: u32,
    pub context_rip: u64,
    pub context_rsp: u64,
    pub establisher: u64,
    pub frame_rsp: u64,
    pub landing_rax: u64,
    pub finally_count: u64,
    pub finally_abnormal: u64,
    pub rax_after: u64,
    pub context_rax: u64,
    pub hits: u64,
    pub chained_code: u64,
}

impl Recorded {
    /// Parse a results buffer.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let q =
            |at: i32| u64::from_le_bytes(bytes[at as usize..at as usize + 8].try_into().unwrap());
        let count = q(results::LOG_COUNT) as usize;
        let log = (0..count.min(16))
            .map(|index| q(results::LOG + index as i32 * 8))
            .collect();
        Recorded {
            log,
            code: q(results::CODE) as u32,
            flags: q(results::FLAGS) as u32,
            address: q(results::ADDRESS),
            number_parameters: q(results::NUMBER_PARAMETERS) as u32,
            information: [q(results::INFORMATION_0), q(results::INFORMATION_1)],
            context_flags: q(results::CONTEXT_FLAGS) as u32,
            context_rip: q(results::CONTEXT_RIP),
            context_rsp: q(results::CONTEXT_RSP),
            establisher: q(results::ESTABLISHER),
            frame_rsp: q(results::FRAME_RSP),
            landing_rax: q(results::LANDING_RAX),
            finally_count: q(results::FINALLY_COUNT),
            finally_abnormal: q(results::FINALLY_ABNORMAL),
            rax_after: q(results::RAX_AFTER),
            context_rax: q(results::CONTEXT_RAX),
            hits: q(results::HITS),
            chained_code: q(results::CHAINED_CODE),
        }
    }

    /// The log as names.
    pub fn log_names(&self) -> Vec<&'static str> {
        self.log.iter().map(|&tag| results::tag_name(tag)).collect()
    }
}

// ---------------------------------------------------------------------------
// The host
// ---------------------------------------------------------------------------

#[allow(non_snake_case)]
pub mod win32 {
    use core::ffi::c_void;

    pub type Handle = *mut c_void;

    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RELEASE: u32 = 0x8000;
    pub const PAGE_NOACCESS: u32 = 0x01;
    pub const PAGE_READWRITE: u32 = 0x04;
    pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    pub const MEM_FREE: u32 = 0x1_0000;

    /// `MEMORY_BASIC_INFORMATION` (x64).
    #[repr(C)]
    #[derive(Default)]
    pub struct MemoryBasicInformation {
        pub BaseAddress: usize,
        pub AllocationBase: usize,
        pub AllocationProtect: u32,
        pub PartitionId: u16,
        pub RegionSize: usize,
        pub State: u32,
        pub Protect: u32,
        pub Type: u32,
    }

    /// `LONG handler(EXCEPTION_POINTERS*)`, as the hand-assembled vectored
    /// handlers and the unhandled filter are shaped.
    pub type VectoredHandler = unsafe extern "system" fn(*mut c_void) -> i32;

    unsafe extern "system" {
        pub fn LoadLibraryW(name: *const u16) -> Handle;
        pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
        pub fn GetLastError() -> u32;
        pub fn IsDebuggerPresent() -> i32;
        pub fn VirtualAlloc(
            address: *mut c_void,
            size: usize,
            allocation_type: u32,
            protect: u32,
        ) -> *mut c_void;
        pub fn VirtualFree(address: *mut c_void, size: usize, free_type: u32) -> i32;
        pub fn VirtualQuery(
            address: *const c_void,
            info: *mut MemoryBasicInformation,
            length: usize,
        ) -> usize;
        pub fn RtlAddFunctionTable(table: *const u8, count: u32, base: u64) -> u8;
        pub fn AddVectoredExceptionHandler(first: u32, handler: VectoredHandler) -> *mut c_void;
        pub fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32;
        pub fn SetUnhandledExceptionFilter(
            filter: Option<VectoredHandler>,
        ) -> Option<VectoredHandler>;
    }

    /// The hand-built functions, all `(rcx, rdx, r8, r9)`.
    pub type Stub = unsafe extern "system" fn(u64, u64, u64, u64) -> u64;
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `LoadLibraryW(name)`, never freed.
pub fn host_module(name: &str) -> u64 {
    // SAFETY: `wide` NUL-terminates; the handle is never released.
    let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
    assert!(
        !handle.is_null(),
        "this host cannot load `{name}` (GetLastError = {})",
        // SAFETY: reading the calling thread's last error.
        unsafe { win32::GetLastError() }
    );
    handle as u64
}

/// The genuine export out of `module`.
pub fn host_export(module: &str, name: &std::ffi::CStr) -> u64 {
    let handle = host_module(module);
    // SAFETY: the module handle is live and the name is NUL-terminated.
    let address =
        unsafe { win32::GetProcAddress(handle as win32::Handle, name.as_ptr() as *const u8) };
    assert!(
        !address.is_null(),
        "this host's {module} does not export {name:?}"
    );
    address as u64
}

/// Whether a debugger is attached — under one, Windows hands an unhandled
/// exception to the debugger instead of the process's filter.
pub fn debugger_present() -> bool {
    // SAFETY: a host call with no arguments.
    unsafe { win32::IsDebuggerPresent() != 0 }
}

/// A host arena: [`ARENA_SIZE`] bytes committed read-write-execute at a
/// fixed address chosen per case (so the cases can run in parallel in one
/// process), which the guest maps at the same address; and, right above it,
/// a reserved but uncommitted [`RESERVED_SIZE`] bytes that fault on both
/// sides — unmapped in the guest, `PAGE_NOACCESS` and never committed on the
/// host. Never freed.
pub struct Arena {
    pub base: u64,
}

/// 8 MiB per case.
pub const ARENA_SIZE: usize = 0x0080_0000;
/// The reserved region above each arena.
pub const RESERVED_SIZE: usize = 0x1_0000;
/// Cases are spaced 16 MiB apart.
pub const ARENA_STRIDE: u64 = 0x0100_0000;
/// The first arena.
pub const ARENA_FIRST: u64 = 0x4_0000_0000;

/// Offsets inside an arena.
pub const SYNTH: u64 = 0;
/// The synthetic module's size: header, code, infos, entries, results.
pub const SYNTH_SIZE: usize = 0x1_0000;
pub const SYNTH_CODE: u32 = 0x1000;
pub const SYNTH_INFO: u32 = 0x4000;
pub const SYNTH_ENTRIES: u32 = 0x5000;
pub const SYNTH_RESULTS: u32 = 0x6000;
/// A page of the module mapped read-write and not executable on both
/// sides: the DEP case calls into it.
pub const SYNTH_DATA_PAGE: u32 = 0x7000;

/// Set (to anything) in a run whose arenas must all take the fallback
/// placement: the first [`Arena::new`] then occupies the whole preferred
/// span before placing any arena (task FLAKE-ROOT; see
/// `every_case_passes_with_its_arena_away_from_its_preferred_address`).
pub const PREFERRED_TAKEN_ENV: &str = "RDEX_SEH_ARENAS_PREFERRED_TAKEN";

/// Set (to anything) beside [`PREFERRED_TAKEN_ENV`]: before the span is
/// occupied, the fixture reserves [`SQUAT_STRIDES`] strides inside it as a
/// separate region, standing for an image or heap ASLR placed there first
/// (task SEH-PREFERRED-TAKEN-FLAKE: 2 of 500 children found the span held).
pub const PREFERRED_SQUATTED_ENV: &str = "RDEX_SEH_ARENAS_PREFERRED_SQUATTED";

/// Where the squat under [`PREFERRED_SQUATTED_ENV`] starts, in strides
/// from [`ARENA_FIRST`], and how many strides it covers.
const SQUAT_FIRST_STRIDE: u64 = 3;
const SQUAT_STRIDES: u64 = 2;

/// How many attempts the fallback placement makes before it gives up.
const FALLBACK_ATTEMPTS: usize = 64;

impl Arena {
    pub fn new(index: u64) -> Self {
        let preferred = ARENA_FIRST + index * ARENA_STRIDE;
        let span_held = occupy_the_preferred_span_if_asked();
        if let Some(arena) = Self::place(preferred) {
            assert!(
                !span_held,
                "{PREFERRED_TAKEN_ENV} is set and the preferred span is held whole, yet arena {index} was placed at its preferred address {preferred:#x}"
            );
            return arena;
        }
        // The preferred address is taken (task FLAKE-ROOT): an allocation
        // ASLR placed — a thread stack, measured in 2 of 4,000 twenty-thread
        // processes inside `unwind_host_oracle`'s span — failed an arena
        // with error 487. The arena then goes where the host finds a free
        // stride; the guest maps it at the same address, and the host's own
        // placement (above 0x100_0000_0000) is as far from every guest band
        // as the preferred one. Each arena stays its own allocation with a
        // separate reservation above it: one reservation holding both
        // changed what the host does with a call into the reserved page
        // (`a_try_ending_on_the_faulting_call_is_not_caught_on_either_side`
        // ended the process).
        let mut last_error = 0;
        for _ in 0..FALLBACK_ATTEMPTS {
            // SAFETY: a probe reservation, released at once; it only asks
            // the host where a free stride is.
            let probe = unsafe {
                win32::VirtualAlloc(
                    std::ptr::null_mut(),
                    ARENA_STRIDE as usize,
                    win32::MEM_RESERVE,
                    win32::PAGE_NOACCESS,
                )
            };
            if probe.is_null() {
                // SAFETY: reading the calling thread's last error.
                last_error = unsafe { win32::GetLastError() };
                continue;
            }
            // SAFETY: releasing the probe just reserved, by its base.
            unsafe { win32::VirtualFree(probe, 0, win32::MEM_RELEASE) };
            if let Some(arena) = Self::place(probe as u64) {
                eprintln!(
                    "seh arena {index}: its preferred address {preferred:#x} is taken in this process; it sits at {:#x}",
                    arena.base
                );
                return arena;
            }
            // SAFETY: reading the calling thread's last error.
            last_error = unsafe { win32::GetLastError() };
        }
        panic!(
            "VirtualAlloc could not place arena {index}: its preferred address {preferred:#x} is taken, and {FALLBACK_ATTEMPTS} free strides the host named were taken again before the arena could be placed (last GetLastError = {last_error})"
        );
    }

    /// The arena at `base` and its reservation above it, or `None` (and
    /// nothing left allocated) when either cannot be placed there.
    fn place(base: u64) -> Option<Self> {
        // SAFETY: a fresh allocation at an address chosen clear of every
        // guest band and of every other case's arena.
        let address = unsafe {
            win32::VirtualAlloc(
                base as *mut _,
                ARENA_SIZE,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_EXECUTE_READWRITE,
            )
        };
        if address as u64 != base {
            return None;
        }
        // SAFETY: a reservation right above it, never committed.
        let reserved = unsafe {
            win32::VirtualAlloc(
                (base + ARENA_SIZE as u64) as *mut _,
                RESERVED_SIZE,
                win32::MEM_RESERVE,
                win32::PAGE_NOACCESS,
            )
        };
        if reserved as u64 != base + ARENA_SIZE as u64 {
            // SAFETY: releasing the arena just allocated, by its base.
            unsafe { win32::VirtualFree(address, 0, win32::MEM_RELEASE) };
            return None;
        }
        Some(Arena { base })
    }

    pub fn at(&self, offset: u64) -> u64 {
        self.base + offset
    }

    /// The first byte of the reserved region: unmapped on both sides.
    pub fn reserved(&self) -> u64 {
        self.base + ARENA_SIZE as u64
    }

    /// Whether `address` is inside the committed arena.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address < self.base + ARENA_SIZE as u64
    }

    pub fn host_put(&self, address: u64, bytes: &[u8]) {
        assert!(
            self.contains(address) && address + bytes.len() as u64 <= self.base + ARENA_SIZE as u64
        );
        // SAFETY: inside the committed arena, by the assertion.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
        }
    }

    pub fn host_fill(&self, address: u64, len: usize, byte: u8) {
        self.host_put(address, &vec![byte; len]);
    }

    pub fn host_read(&self, address: u64, len: usize) -> Vec<u8> {
        assert!(self.contains(address) && address + len as u64 <= self.base + ARENA_SIZE as u64);
        // SAFETY: inside the committed arena, by the assertion.
        unsafe { std::slice::from_raw_parts(address as *const u8, len).to_vec() }
    }

    pub fn host_u64(&self, address: u64) -> u64 {
        u64::from_le_bytes(self.host_read(address, 8).try_into().unwrap())
    }
}

/// Under [`PREFERRED_TAKEN_ENV`]: hold the whole preferred span once,
/// before any arena, so every arena takes the fallback placement. Returns
/// whether the span is held (that is, whether the variable is set).
///
/// The span is held either by this reservation or, where another region
/// already sits in it, by that region (task SEH-PREFERRED-TAKEN-FLAKE: 2 of
/// 500 children found something ASLR placed there and failed before any
/// case ran). Either way no arena can take its preferred address, which is
/// the run's intent; the child says which on stderr, and the parent reads
/// it. Only a part of the span that is free and still cannot be reserved is
/// an error, named with its `GetLastError`.
fn occupy_the_preferred_span_if_asked() -> bool {
    static OCCUPIED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OCCUPIED.get_or_init(|| {
        if std::env::var_os(PREFERRED_TAKEN_ENV).is_none() {
            return false;
        }
        if std::env::var_os(PREFERRED_SQUATTED_ENV).is_some() {
            squat_inside_the_preferred_span();
        }
        let end = ARENA_FIRST + PREFERRED_SPAN_SIZE;
        // SAFETY: a reservation at the preferred span, never freed; nothing
        // in this process has placed an arena yet.
        let taken = unsafe {
            win32::VirtualAlloc(
                ARENA_FIRST as *mut _,
                PREFERRED_SPAN_SIZE as usize,
                win32::MEM_RESERVE,
                win32::PAGE_NOACCESS,
            )
        };
        if taken as u64 == ARENA_FIRST {
            eprintln!(
                "seh arenas: the preferred span {ARENA_FIRST:#x}..{end:#x} is occupied by us"
            );
            return true;
        }
        let held = hold_the_free_parts_of_the_preferred_span(end);
        assert!(
            !held.is_empty(),
            "{PREFERRED_TAKEN_ENV} is set, the preferred span {ARENA_FIRST:#x}..{end:#x} could not be reserved whole, and yet the walk found no region of it held"
        );
        eprintln!(
            "seh arenas: the preferred span {ARENA_FIRST:#x}..{end:#x} is already held by another region ({}); its free parts are occupied by us",
            held.join(", ")
        );
        true
    })
}

/// What `VirtualQuery` says of the region holding `address`.
fn query(address: u64) -> win32::MemoryBasicInformation {
    let mut info = win32::MemoryBasicInformation::default();
    // SAFETY: `info` is a live, writable `MEMORY_BASIC_INFORMATION` of the
    // length passed; the call only reads the address space.
    let written = unsafe {
        win32::VirtualQuery(
            address as *const c_void,
            &mut info,
            std::mem::size_of::<win32::MemoryBasicInformation>(),
        )
    };
    assert_ne!(
        written,
        0,
        "VirtualQuery({address:#x}) failed (GetLastError = {})",
        // SAFETY: reading the calling thread's last error.
        unsafe { win32::GetLastError() }
    );
    info
}

/// Walk the preferred span with `VirtualQuery` and reserve every part of it
/// that is free, so that the regions already there and these reservations
/// hold it whole. Returns the regions found held, as text. A free part that
/// cannot be reserved, and is still free when asked again, panics with its
/// `GetLastError`.
fn hold_the_free_parts_of_the_preferred_span(end: u64) -> Vec<String> {
    const GRANULARITY: u64 = 0x1_0000;
    let mut held = Vec::new();
    let mut cursor = ARENA_FIRST;
    let mut refusals = 0;
    while cursor < end {
        let info = query(cursor);
        let region_end = (info.BaseAddress as u64 + info.RegionSize as u64).min(end);
        if info.State != win32::MEM_FREE {
            held.push(format!(
                "{cursor:#x}..{region_end:#x} state {:#x} type {:#x}",
                info.State, info.Type
            ));
            cursor = region_end;
            continue;
        }
        // An allocation starts on the 64 KiB granularity, as every
        // arena's preferred address does; a free tail below the next
        // boundary can hold neither.
        let start = cursor.next_multiple_of(GRANULARITY);
        if start >= region_end {
            cursor = region_end;
            continue;
        }
        // SAFETY: a reservation of a region `VirtualQuery` named free, never
        // freed; nothing in this process has placed an arena yet.
        let taken = unsafe {
            win32::VirtualAlloc(
                start as *mut _,
                (region_end - start) as usize,
                win32::MEM_RESERVE,
                win32::PAGE_NOACCESS,
            )
        };
        if taken as u64 == start {
            cursor = region_end;
            continue;
        }
        // SAFETY: reading the calling thread's last error.
        let error = unsafe { win32::GetLastError() };
        refusals += 1;
        // Something may have been placed there between the query and the
        // reservation; the next query sees it. Still free, it is an error.
        assert!(
            query(start).State != win32::MEM_FREE && refusals < 64,
            "{PREFERRED_TAKEN_ENV} is set and {start:#x}..{region_end:#x} inside the preferred span is free, but it could not be reserved (GetLastError = {error})"
        );
    }
    held
}

/// Under [`PREFERRED_SQUATTED_ENV`]: reserve strides inside the preferred
/// span as a region of their own, the way an image or heap ASLR placed
/// would sit there. Something already there serves the same.
fn squat_inside_the_preferred_span() {
    let squat = ARENA_FIRST + SQUAT_FIRST_STRIDE * ARENA_STRIDE;
    // SAFETY: a reservation inside the preferred span, never freed,
    // standing for a region another allocator placed there.
    let taken = unsafe {
        win32::VirtualAlloc(
            squat as *mut _,
            (SQUAT_STRIDES * ARENA_STRIDE) as usize,
            win32::MEM_RESERVE,
            win32::PAGE_NOACCESS,
        )
    };
    if taken as u64 == squat {
        return;
    }
    // SAFETY: reading the calling thread's last error.
    let error = unsafe { win32::GetLastError() };
    assert!(
        query(squat).State != win32::MEM_FREE,
        "{PREFERRED_SQUATTED_ENV} is set but {squat:#x} is free and could not be reserved first (GetLastError = {error})"
    );
}

/// How many strides [`occupy_the_preferred_span_if_asked`] covers: past
/// every index a case uses.
const FALLBACK_SPAN_ARENAS: u64 = 64;

/// The bytes of the preferred span, from [`ARENA_FIRST`].
pub const PREFERRED_SPAN_SIZE: u64 = FALLBACK_SPAN_ARENAS * ARENA_STRIDE;

// ---------------------------------------------------------------------------
// The guest
// ---------------------------------------------------------------------------

/// A process with no modules and no memory of its own.
pub struct BareProcess;

impl ProcessTrait for BareProcess {
    fn get_module_by_name(&self, _name: &str) -> Option<ModuleInfo> {
        None
    }
    fn get_module_base_address(&self, _name: &str) -> Option<u64> {
        None
    }
    fn list_modules(&self) -> Vec<ModuleInfo> {
        Vec::new()
    }
    fn find_module_for_address(&self, _address: u64) -> Option<rdex::ModuleHit> {
        None
    }
    fn create_memory(&self) -> anyhow::Result<rdex::process_trait::VmMemory> {
        Ok(std::sync::Arc::new(OwnedMemory::new()))
    }
    fn get_teb_address(&self) -> anyhow::Result<u64> {
        Ok(0x7fff_0000_0000)
    }
    fn get_architecture(&self) -> ProcessArchitecture {
        ProcessArchitecture::X64
    }
}

pub static BARE: BareProcess = BareProcess;

/// The guest side: an executor with the Windows environment installed
/// over a bare process, and the arena's committed range mapped — the
/// reserved region above it deliberately not.
pub struct Guest {
    pub executor: FunctionExecutor<'static>,
}

impl Guest {
    pub fn bare(arena: &Arena) -> Self {
        let mut executor = FunctionExecutor::new(&BARE).unwrap();
        executor.install_windows_environment().unwrap();
        executor
            .vm_context
            .engine
            .memory
            .map(arena.base, ARENA_SIZE, Permission::ALL)
            .unwrap_or_else(|error| {
                panic!(
                    "mapping the arena at {:#x} in the guest: {error}",
                    arena.base
                )
            });
        Guest { executor }
    }

    pub fn trampoline(&mut self, name: &str) -> u64 {
        self.executor
            .windows_environment()
            .expect("install_windows_environment has run")
            .trampoline(name)
            .unwrap_or_else(|| panic!("`{name}` should be registered by default"))
    }

    pub fn put(&mut self, address: u64, bytes: &[u8]) {
        self.executor
            .vm_context
            .engine
            .memory
            .write(address, bytes)
            .unwrap();
    }

    pub fn fill(&mut self, address: u64, len: usize, byte: u8) {
        self.put(address, &vec![byte; len]);
    }

    pub fn read(&self, address: u64, len: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        self.executor
            .vm_context
            .engine
            .memory
            .read(address, &mut bytes)
            .unwrap();
        bytes
    }

    pub fn u64(&self, address: u64) -> u64 {
        u64::from_le_bytes(self.read(address, 8).try_into().unwrap())
    }

    /// Call `entry(rcx, rdx, r8, r9)` under the emulator: the return value,
    /// or the run's error.
    pub fn run(&mut self, entry: u64, args: [u64; 4]) -> anyhow::Result<u64> {
        self.executor
            .execute_function(entry, args.into_iter().map(ArgumentType::Integer).collect())?;
        Ok(self.executor.get_return_value())
    }

    /// Call a registered API through its trampoline, as guest code would.
    pub fn call_api(&mut self, name: &str, args: [u64; 4]) -> anyhow::Result<u64> {
        let trampoline = self.trampoline(name);
        self.run(trampoline, args)
    }
}

/// Write `bytes` at `address` on both sides.
pub fn put_both(arena: &Arena, guest: &mut Guest, address: u64, bytes: &[u8]) {
    arena.host_put(address, bytes);
    guest.put(address, bytes);
}

pub fn fill_both(arena: &Arena, guest: &mut Guest, address: u64, len: usize, byte: u8) {
    arena.host_fill(address, len, byte);
    guest.fill(address, len, byte);
}

// ---------------------------------------------------------------------------
// Assembling
// ---------------------------------------------------------------------------

/// Assemble at `address`, returning the bytes and the address of each
/// label handed back by `build`.
pub fn assemble(
    address: u64,
    build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
) -> (Vec<u8>, Vec<u64>) {
    let mut assembler = CodeAssembler::new(64).unwrap();
    let labels = build(&mut assembler).unwrap();
    let result = assembler
        .assemble_options(
            address,
            iced_x86::BlockEncoderOptions::RETURN_NEW_INSTRUCTION_OFFSETS,
        )
        .unwrap();
    let addresses = labels
        .iter()
        .map(|label| result.label_ip(label).unwrap())
        .collect();
    (result.inner.code_buffer, addresses)
}

/// Append `tag` to the results log. Clobbers `rax` and `r10`.
pub fn log(a: &mut CodeAssembler, results: u64, tag: i32) -> Result<(), IcedError> {
    a.mov(rax, results)?;
    a.mov(r10, qword_ptr(rax + results::LOG_COUNT))?;
    a.mov(qword_ptr(rax + r10 * 8 + results::LOG), tag)?;
    a.inc(r10)?;
    a.mov(qword_ptr(rax + results::LOG_COUNT), r10)
}

/// With `rcx` = an `EXCEPTION_POINTERS*`, copy the record's code, flags,
/// address, parameter count and first two parameters, the code of the
/// record it chains to (or zero), and the context's flags, `Rip`, `Rsp` and
/// `Rax` into the results. Clobbers `rax`, `r8`, `r9`, `r10`; leaves `r8`
/// = the record and `r9` = the context.
pub fn record_pointers(a: &mut CodeAssembler, results: u64) -> Result<(), IcedError> {
    let mut no_chain = a.create_label();
    a.mov(r8, qword_ptr(rcx))?;
    a.mov(r9, qword_ptr(rcx + 8))?;
    a.mov(rax, results)?;
    a.mov(r10d, dword_ptr(r8))?;
    a.mov(qword_ptr(rax + results::CODE), r10)?;
    a.mov(r10d, dword_ptr(r8 + 4))?;
    a.mov(qword_ptr(rax + results::FLAGS), r10)?;
    a.mov(r10, qword_ptr(r8 + 0x10))?;
    a.mov(qword_ptr(rax + results::ADDRESS), r10)?;
    a.mov(r10d, dword_ptr(r8 + 0x18))?;
    a.mov(qword_ptr(rax + results::NUMBER_PARAMETERS), r10)?;
    a.mov(r10, qword_ptr(r8 + 0x20))?;
    a.mov(qword_ptr(rax + results::INFORMATION_0), r10)?;
    a.mov(r10, qword_ptr(r8 + 0x28))?;
    a.mov(qword_ptr(rax + results::INFORMATION_1), r10)?;
    a.mov(r10d, dword_ptr(r9 + 0x30))?;
    a.mov(qword_ptr(rax + results::CONTEXT_FLAGS), r10)?;
    a.mov(r10, qword_ptr(r9 + 0xf8))?;
    a.mov(qword_ptr(rax + results::CONTEXT_RIP), r10)?;
    a.mov(r10, qword_ptr(r9 + 0x98))?;
    a.mov(qword_ptr(rax + results::CONTEXT_RSP), r10)?;
    a.mov(r10, qword_ptr(r9 + 0x78))?;
    a.mov(qword_ptr(rax + results::CONTEXT_RAX), r10)?;
    a.mov(r10, qword_ptr(r8 + 8))?;
    a.test(r10, r10)?;
    a.jz(no_chain)?;
    a.mov(r10d, dword_ptr(r10))?;
    a.mov(qword_ptr(rax + results::CHAINED_CODE), r10)?;
    a.set_label(&mut no_chain)?;
    a.nop()
}

/// The prologue every guarded function has — `sub rsp, 0x28`, four
/// bytes — and the record of its frame.
pub fn guarded_prologue(a: &mut CodeAssembler, results: u64) -> Result<(), IcedError> {
    a.sub(rsp, 0x28)?;
    a.mov(rax, results)?;
    a.mov(qword_ptr(rax + results::FRAME_RSP), rsp)
}

/// `SizeOfProlog` of [`guarded_prologue`].
pub const GUARDED_PROLOG_SIZE: u8 = 4;

/// The epilogue matching it.
pub fn guarded_epilogue(a: &mut CodeAssembler) -> Result<(), IcedError> {
    a.add(rsp, 0x28)?;
    a.ret()
}

// ---------------------------------------------------------------------------
// UNWIND_INFO, SCOPE_TABLE, RUNTIME_FUNCTION
// ---------------------------------------------------------------------------

pub const UNW_FLAG_EHANDLER: u8 = 1;
pub const UNW_FLAG_UHANDLER: u8 = 2;
pub const UWOP_ALLOC_SMALL: u8 = 2;

/// One `UNWIND_CODE` slot: `CodeOffset`, then `UnwindOp | OpInfo << 4`.
pub fn code(offset: u8, op: u8, info: u8) -> u16 {
    assert!(op < 16 && info < 16);
    u16::from(offset) | (u16::from(op | (info << 4)) << 8)
}

/// One scope: `BeginAddress`, `EndAddress`, `HandlerAddress`,
/// `JumpTarget`, as RVAs.
#[derive(Debug, Clone, Copy)]
pub struct Scope {
    pub begin: u32,
    pub end: u32,
    /// The filter's RVA, `1` for `EXCEPTION_EXECUTE_HANDLER`, or the
    /// termination handler's RVA when `jump_target` is zero.
    pub handler: u32,
    /// The `__except` block's RVA; zero for a `__finally`.
    pub jump_target: u32,
}

/// A `SCOPE_TABLE_AMD64`: `Count`, then the records.
pub fn scope_table(scopes: &[Scope]) -> Vec<u8> {
    let mut bytes = (scopes.len() as u32).to_le_bytes().to_vec();
    for scope in scopes {
        bytes.extend_from_slice(&scope.begin.to_le_bytes());
        bytes.extend_from_slice(&scope.end.to_le_bytes());
        bytes.extend_from_slice(&scope.handler.to_le_bytes());
        bytes.extend_from_slice(&scope.jump_target.to_le_bytes());
    }
    bytes
}

/// A version-1 `UNWIND_INFO` for a function with [`guarded_prologue`]:
/// `flags`, one `UWOP_ALLOC_SMALL` code, then — when `handler` is given —
/// its RVA and the language data.
pub fn guarded_unwind_info(flags: u8, handler: Option<(u32, &[u8])>) -> Vec<u8> {
    let slots = [code(GUARDED_PROLOG_SIZE, UWOP_ALLOC_SMALL, (0x28 / 8) - 1)];
    let mut bytes = vec![1 | (flags << 3), GUARDED_PROLOG_SIZE, slots.len() as u8, 0];
    for slot in slots {
        bytes.extend_from_slice(&slot.to_le_bytes());
    }
    if slots.len() % 2 == 1 {
        bytes.extend_from_slice(&[0, 0]);
    }
    if let Some((rva, language_data)) = handler {
        bytes.extend_from_slice(&rva.to_le_bytes());
        bytes.extend_from_slice(language_data);
    }
    bytes
}

// ---------------------------------------------------------------------------
// The synthetic module
// ---------------------------------------------------------------------------

/// A function of the module: its code range and its unwind info.
struct Function {
    begin: u32,
    end: u32,
    info: Vec<u8>,
}

/// Builds the synthetic module on both sides: code is assembled into it
/// piece by piece, functions registered with their infos, and `finish`
/// writes the tables and the header and registers the module with the
/// host (`RtlAddFunctionTable`) and the guest (its module list).
pub struct ModuleBuilder<'a> {
    arena: &'a Arena,
    guest: &'a mut Guest,
    functions: Vec<Function>,
    next_code: u32,
}

/// The module as built: its base and the slot the `__C_specific_handler`
/// thunk jumps through, filled per side.
pub struct SynthModule {
    pub base: u64,
    /// The results buffer.
    pub results: u64,
    /// The thunk's RVA, for `UNWIND_INFO`s naming `__C_specific_handler`.
    pub handler_thunk_rva: u32,
    /// The qword the thunk jumps through: the host writes `ntdll`'s export
    /// there, the guest the shim's trampoline.
    pub handler_slot: u64,
}

impl<'a> ModuleBuilder<'a> {
    pub fn new(arena: &'a Arena, guest: &'a mut Guest) -> Self {
        let base = arena.at(SYNTH);
        fill_both(arena, guest, base, SYNTH_SIZE, 0);
        ModuleBuilder {
            arena,
            guest,
            functions: Vec::new(),
            next_code: SYNTH_CODE,
        }
    }

    pub fn base(&self) -> u64 {
        self.arena.at(SYNTH)
    }

    pub fn results(&self) -> u64 {
        self.base() + u64::from(SYNTH_RESULTS)
    }

    /// The RVA of a module address.
    pub fn rva(&self, address: u64) -> u32 {
        u32::try_from(address - self.base()).expect("inside the module")
    }

    /// Assemble `build` at the next 16-aligned code address, on both
    /// sides; returns the address and the labels' addresses.
    pub fn code(
        &mut self,
        build: impl FnOnce(&mut CodeAssembler) -> Result<Vec<CodeLabel>, IcedError>,
    ) -> (u64, Vec<u64>) {
        let address = self.base() + u64::from(self.next_code);
        let (bytes, labels) = assemble(address, build);
        put_both(self.arena, self.guest, address, &bytes);
        self.next_code += (bytes.len() as u32).next_multiple_of(16);
        assert!(
            self.next_code < SYNTH_INFO,
            "the module's code area is full"
        );
        (address, labels)
    }

    /// Register `[begin, end)` as a function with `info`.
    pub fn function(&mut self, begin: u64, end: u64, info: Vec<u8>) {
        self.functions.push(Function {
            begin: self.rva(begin),
            end: self.rva(end),
            info,
        });
    }

    /// The `__C_specific_handler` thunk: `jmp qword ptr [rip + slot]`, with
    /// the slot right after it.
    pub fn handler_thunk(&mut self) -> (u32, u64) {
        let (thunk, labels) = self.code(|a| {
            let mut slot = a.create_label();
            a.jmp(qword_ptr(slot))?;
            a.nop()?;
            a.nop()?;
            a.set_label(&mut slot)?;
            a.dq(&[0])?;
            Ok(vec![slot])
        });
        (self.rva(thunk), labels[0])
    }

    /// Write the infos, the entries and the header; register on both
    /// sides. `handler_thunk` must have been called (its slot is what the
    /// module's `UNWIND_INFO`s name).
    pub fn finish(self, handler_thunk_rva: u32, handler_slot: u64) -> SynthModule {
        let base = self.base();
        let ModuleBuilder {
            arena,
            guest,
            mut functions,
            ..
        } = self;
        functions.sort_by_key(|function| function.begin);
        let mut info_rva = SYNTH_INFO;
        let mut entries = Vec::new();
        for function in &functions {
            put_both(arena, guest, base + u64::from(info_rva), &function.info);
            entries.extend_from_slice(&function.begin.to_le_bytes());
            entries.extend_from_slice(&function.end.to_le_bytes());
            entries.extend_from_slice(&info_rva.to_le_bytes());
            info_rva += (function.info.len() as u32).next_multiple_of(4);
            assert!(
                info_rva < SYNTH_ENTRIES,
                "the module's unwind-info area is full"
            );
        }
        put_both(arena, guest, base + u64::from(SYNTH_ENTRIES), &entries);

        // A PE32+ header whose exception directory names the entries.
        let mut header = vec![0u8; 0x200];
        header[0..2].copy_from_slice(&0x5a4du16.to_le_bytes());
        header[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        header[0x40..0x44].copy_from_slice(&0x0000_4550u32.to_le_bytes());
        // IMAGE_FILE_HEADER.Machine: AMD64, as a loaded x64 image carries
        // it — the exception readers read `.pdata` for no other machine.
        header[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
        let optional = 0x58;
        header[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        header[optional + 0x38..optional + 0x3c]
            .copy_from_slice(&(SYNTH_SIZE as u32).to_le_bytes());
        // SizeOfHeaders: the header page, which mapped_headers holds the
        // optional header and its directory slots inside (task-7 fix round, L3).
        header[optional + 0x3c..optional + 0x40].copy_from_slice(&0x200u32.to_le_bytes());
        header[optional + 0x6c..optional + 0x70].copy_from_slice(&16u32.to_le_bytes());
        let slot = optional + 0x70 + 3 * 8;
        header[slot..slot + 4].copy_from_slice(&SYNTH_ENTRIES.to_le_bytes());
        header[slot + 4..slot + 8].copy_from_slice(&(entries.len() as u32).to_le_bytes());
        put_both(arena, guest, base, &header);

        // The data page: read-write, not executable, on both sides. The
        // host's arena is RWX; a page of it is re-protected. The guest's
        // mapping is re-protected likewise.
        let data_page = base + u64::from(SYNTH_DATA_PAGE);
        put_both(arena, guest, data_page, &[0xc3]);
        // SAFETY: a page inside the committed arena.
        let mut old = 0u32;
        let ok = unsafe {
            VirtualProtect(
                data_page as *mut c_void,
                0x1000,
                win32::PAGE_READWRITE,
                &mut old,
            )
        };
        assert!(ok != 0, "VirtualProtect refused the data page");
        guest
            .executor
            .vm_context
            .engine
            .memory
            .protect(data_page, 0x1000, Permission::READ | Permission::WRITE)
            .unwrap();

        // SAFETY: the table lives in the arena, holds twelve-byte entries in
        // begin order, and the base is the arena block.
        let registered = unsafe {
            win32::RtlAddFunctionTable(
                (base + u64::from(SYNTH_ENTRIES)) as *const u8,
                functions.len() as u32,
                base,
            )
        };
        assert!(
            registered != 0,
            "RtlAddFunctionTable refused the synthetic module"
        );
        guest
            .executor
            .windows_environment()
            .unwrap()
            .state_mut()
            .modules
            .push(ModuleInfo {
                name: "seh-fixture.dll".to_string(),
                base_address: base,
                size: SYNTH_SIZE as u64,
                path: None,
            });

        SynthModule {
            base,
            results: base + u64::from(SYNTH_RESULTS),
            handler_thunk_rva,
            handler_slot,
        }
    }
}

unsafe extern "system" {
    fn VirtualProtect(address: *mut c_void, size: usize, protect: u32, old: *mut u32) -> i32;
}

impl SynthModule {
    /// The page mapped read-write and not executable.
    pub fn data_page(&self) -> u64 {
        self.base + u64::from(SYNTH_DATA_PAGE)
    }

    /// Point the thunk at the host's real `__C_specific_handler`.
    pub fn host_handler(&self, arena: &Arena) {
        let handler = host_export("ntdll.dll", c"__C_specific_handler");
        arena.host_put(self.handler_slot, &handler.to_le_bytes());
    }

    /// Point the thunk at the shim's trampoline.
    pub fn guest_handler(&self, guest: &mut Guest) {
        let handler = guest.trampoline("__C_specific_handler");
        guest.put(self.handler_slot, &handler.to_le_bytes());
    }

    /// Zero the results on both sides.
    pub fn clear_results(&self, arena: &Arena, guest: &mut Guest) {
        fill_both(arena, guest, self.results, results::SIZE, 0);
    }

    pub fn host_results(&self, arena: &Arena) -> Recorded {
        Recorded::from_bytes(&arena.host_read(self.results, results::SIZE))
    }

    pub fn guest_results(&self, guest: &Guest) -> Recorded {
        Recorded::from_bytes(&guest.read(self.results, results::SIZE))
    }
}
