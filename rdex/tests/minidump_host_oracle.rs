//! A differential oracle for the minidump path, against `MiniDumpWriteDump`.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader, its dumps, its ABI, its API — and what is being
//! compared is `rdex`'s reading of it. A red case in this file is a
//! **loader / ABI / shim** defect until a *single instruction or short
//! sequence* has been shown to diverge on a bare `remu64::Engine` with no PE
//! and no dump behind it; the instruction oracle for that is
//! `remu64/tests/differential/`, and `docs/CLAIMS.md` draws the line. Fix the
//! machine layer first, and go into `remu64/src/engine` only with that bare
//! reproduction in hand.
//!
//! # Why this exists
//!
//! `rdex` exists to run a function out of a dump. That path is
//! `minidump_loader.rs` (415 lines, and until this file **no test file at
//! all**), `minidump_memory.rs` (605 lines, inline unit tests of one pure
//! function) and `thread_context.rs` (427 lines, inline tests over a
//! hand-built `CONTEXT_AMD64`).
//!
//! `rdex/tests/minidump_context_test.rs` does exercise the join end to end, but
//! it does so over a minidump **this repository serialises itself**. That
//! builder is careful and it emits real minidump bytes, yet it shares the fault
//! every hand-written fixture in this crate has already been caught by twice:
//! it encodes what the reader expects to find. If the writer's idea of a field
//! and the reader's idea of it agree because the same person wrote both, the
//! test passes and the loader is still wrong about every dump that came from
//! Windows. `rdex/tests/win64_abi_oracle.rs` states the lesson: "a test that
//! expects `0x28` because the implementation computes `0x28` is not a check, it
//! is a copy."
//!
//! # The reference
//!
//! **`MiniDumpWriteDump` on this live process, over a state this test chose.**
//! Nothing below asserts a value because a fixture put it there. Every
//! expectation is either
//!
//! - a value written into the process and then read back **through the host**
//!   before the dump — a suspended thread's register file via
//!   `SetThreadContext`/`GetThreadContext`, a region's protection via
//!   `VirtualProtect`/`VirtualQuery`, a region's bytes via a plain load — or
//! - an answer the host's own loader gives at test time: `GetModuleHandleW`,
//!   `K32EnumProcessModules`, `K32GetModuleInformation`,
//!   `NtQueryInformationThread`.
//!
//! The dump in between is written by Windows' own writer. So when the loader
//! and this file disagree, the loader is wrong about a real dump, not about a
//! fixture.
//!
//! ## How a state gets chosen
//!
//! - **Registers.** A thread is created `CREATE_SUSPENDED` and never resumed.
//!   Its whole `CONTEXT` — sixteen GPRs, RIP, EFLAGS, MXCSR, XMM0..15 — is set
//!   with `SetThreadContext` and then *read back* with `GetThreadContext`,
//!   because Windows sanitises some of what it is handed (EFLAGS notably) and
//!   the reference has to be what the OS kept, not what was asked for.
//! - **Memory.** Five `VirtualAlloc` regions, filled with distinct patterns and
//!   then `VirtualProtect`ed to `PAGE_READWRITE`, `PAGE_READONLY`,
//!   `PAGE_EXECUTE_READ` and `PAGE_NOACCESS`, plus one left `MEM_RESERVE`.
//! - **Which of them the dump contains.** A `MINIDUMP_CALLBACK_INFORMATION`
//!   memory callback offers the writer an explicit list of ranges, so
//!   *presence and absence are both chosen*, not observed. A region absent from
//!   the dump is absent because this test did not offer it — or, for
//!   `PAGE_NOACCESS`, because the writer *was* offered it and could not read
//!   it, which is the more interesting of the two.
//!
//! # The direction that matters
//!
//! A loader that refuses a dump it could have read costs an analysis run and
//! says so. **A loader that answers plausibly for something the dump does not
//! contain** is the dangerous one: an uncaptured range read as zeroes, a module
//! list that is empty because the stream was corrupt rather than because the
//! process had no modules, a name resolved to the wrong module. Downstream of
//! that, `ZeroPageFiller` is handed `captured_ranges()` and told "anything
//! outside these is fair game to invent" — `minidump_memory.rs`'s own doc
//! comment names an empty range list as precisely the configuration that
//! setting exists to prevent.
//!
//! Three tests are written for that direction specifically, and two of them
//! found real defects:
//!
//! - [`oracle::modules::the_loader_never_resolves_a_module_name_the_host_refuses`]
//! - [`oracle::malformed::a_dump_truncated_into_its_streams_is_refused_rather_than_reported_empty`]
//! - [`oracle::memory::a_range_the_writer_could_not_read_is_absent_not_zeroes`]
//!
//! The permanent comparisons below retain the measured host behavior.
//!
//! # What is *not* compared, and why
//!
//! - **`executor.rs` and `tracer.rs`.** Running the dumped thread forward is
//!   not something `MiniDumpWriteDump` has an opinion about; the reference for
//!   an emulated instruction is `remu64`'s own differential oracle, and for
//!   "did this dump's function return 7" there is no host reference at all. The
//!   winapi wave made the same call in writing and it is the same call here.
//! - **PDB / CodeView data.** The dump carries a `CV_INFO_PDB70` per module and
//!   `rdex` reads it elsewhere; the host loader is no reference for a PDB.
//! - **`PAGE_EXECUTE` (0x10).** `protection_to_permission` deliberately grants
//!   `READ` for it, against the letter of Win32, because x86-64 paging has no
//!   execute-only bit and the page really was readable on the machine the dump
//!   came from. That divergence is argued in `minidump_memory.rs` and this file
//!   does not re-litigate it: the chosen regions use `PAGE_EXECUTE_READ`, and
//!   the host-protection sweep below checks only that a value is *recognised*,
//!   not what it maps to.
//! - **Which thread the dump lists first.** `main_thread_context` uses
//!   `threads[0]`, and which thread that is, is the writer's choice. What is
//!   checked is that the *same* thread answers `get_teb_address` and
//!   `main_thread_context`, not which one it is.
//! - **Absolute addresses of anything.** Every base here is whatever this run's
//!   allocator and loader happened to pick; they are read from the host at run
//!   time and compared, never asserted against a literal.
//!
//! # Host requirements, and the address-space hazard
//!
//! **Windows on x86-64**: the reference is `dbghelp`, `kernel32` and `ntdll`.
//! `RDEX_REQUIRE_MINIDUMP_ORACLE=1` turns the skip into a failure, and
//! `xtask`'s gate sets it.
//!
//! `winapi_host_oracle.rs` records the address-space race that made its probe
//! band necessary: every test in a binary shares one address space and
//! `libtest` runs them on parallel threads. This file avoids that class of
//! flake by construction rather than by picking a quiet band —
//!
//! - the process state is built **once**, in a `OnceLock`, and every region it
//!   allocates is held for the life of the binary and never freed, so no
//!   sibling can be handed an address this file is still asserting about;
//! - both dumps are written inside that same initialiser, so `MiniDumpWriteDump`
//!   never runs concurrently with itself;
//! - the module list is enumerated **before and after** the dump and only the
//!   intersection is used, because a DLL can be loaded or unloaded underneath —
//!   `dbghelp` pulls in `dbgcore` and friends, and this file has seen a module
//!   present in the dump that `GetModuleHandleW` no longer knew a second later.
//!   The name probes re-ask the host on both sides of the loader's answer for
//!   the same reason.
//!
//! The only thing left in the process's shared state is two dump files of about
//! 100 KB each, in a per-run directory under `CARGO_TARGET_TMPDIR` — the build's
//! own `target/`, deliberately not `%TEMP%`; see `dump_fixture::dump_directory`.
//! They cannot be deleted while a test still has one mapped and `libtest` has no
//! teardown, so the initialiser sweeps directories left by earlier runs instead.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` with exactly one `#[allow]`ed block and
//! nothing here changes that. The `tests/` directory is a separate crate and is
//! deliberately exempt: calling `MiniDumpWriteDump` on this process, and
//! choosing the process state it captures, is the point of this file. The call
//! itself — the `dbghelp` lookup, the memory callback and the file handling —
//! is `dump_fixture/`, shared with `structure_census.rs`; what this file keeps
//! is the process state and every comparison made against it.

mod dump_fixture;

/// The strict-mode variable. `cargo xtask gate` sets it; `xtask` has a test
/// that derives `ORACLE_STRICT_ENV` from the sources and fails if a name
/// referenced under `rdex/tests/` is not carried there.
const REQUIRE_MINIDUMP_ORACLE: &str = "RDEX_REQUIRE_MINIDUMP_ORACLE";

/// Whether this machine can run the comparisons below at all: the shared
/// gate in `dump_fixture`, under this file's own strict variable. The skip is
/// counted there, the strict-mode panic is exercised there, and both are what
/// `dump_fixture::strict_mode_panics_on_skip` and its siblings in this binary
/// prove.
///
/// Carries an `allow` for the host builds where nothing calls it: on a Windows
/// x86-64 host the module-level `#[cfg]` has already decided, and a runtime
/// call there would be an always-false condition.
#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    !dump_fixture::skip_unless_windows_x64(REQUIRE_MINIDUMP_ORACLE)
}

/// On a host that cannot run the oracle, the only thing left to check is that
/// the gate says so, rather than the cases silently not existing.
#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_minidump_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so
    /// a host the gate says can run the oracle whose comparisons are
    /// nonetheless not compiled is a named build error rather than a binary
    /// that reports `ok` having compared nothing.
    ///
    /// Measured, not feared: adding one false term to this module's
    /// `#[cfg]` took this file from its full comparison count down to the
    /// three gate unit tests (then `oracle_check`'s, now `dump_fixture`'s),
    /// and it still reported `ok` with all twenty-seven strict-mode variables
    /// set.
    pub(super) const COMPILED: () = ();
    use rdex::minidump_loader::MinidumpLoader;
    use rdex::minidump_memory::{MinidumpMemory, ProtectionSource, protection_is_recognised};
    use rdex::process_trait::ProcessTrait;
    use rdex::thread_context::{GPR_ENCODING_ORDER, apply_thread_context};
    use rdex::zero_fill::ZeroPageFiller;
    use remu64::memory::{CowMemory, MemoryTrait as _};
    use remu64::{
        AccessKind, EmulatorError, Engine, EngineMode, FaultOutcome, Flags, OwnedMemory,
        Permission, Register,
    };
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use super::dump_fixture::{
        self, Handle, MINIDUMP_NORMAL, MINIDUMP_WITH_FULL_MEMORY, MINIDUMP_WITH_FULL_MEMORY_INFO,
        system_export, wide, write_dump,
    };

    // =======================================================================
    // The reference: this host's kernel32, ntdll and dbghelp.
    // =======================================================================

    /// The genuine Windows API, declared here rather than pulled in as a
    /// dependency for the same reason `winapi_host_oracle.rs` declares its own:
    /// the whole list is under twenty functions and four structures. The
    /// dump-writing subset lives in `dump_fixture` and is re-exported so the
    /// call sites below read as one API.
    #[allow(non_snake_case)]
    pub mod win32 {
        pub use crate::dump_fixture::win32::{CloseHandle, GetCurrentProcess, GetLastError};

        use super::Handle;
        use std::ffi::c_void;

        /// `MEMORY_BASIC_INFORMATION`, 48 bytes on x64.
        #[repr(C)]
        #[derive(Default, Debug, Clone, Copy)]
        pub struct MemoryBasicInformation {
            pub base_address: u64,
            pub allocation_base: u64,
            pub allocation_protect: u32,
            pub _pad: u32,
            pub region_size: usize,
            pub state: u32,
            pub protect: u32,
            pub kind: u32,
            pub _pad2: u32,
        }

        /// `MODULEINFO`, as `K32GetModuleInformation` fills it in.
        #[repr(C)]
        #[derive(Default, Debug, Clone, Copy)]
        pub struct ModuleInfo {
            pub base: u64,
            pub size_of_image: u32,
            pub _pad: u32,
            pub entry_point: u64,
        }

        /// `THREAD_BASIC_INFORMATION`, which is how the TEB of a thread other
        /// than the caller's is obtained. 48 bytes on x64.
        #[repr(C)]
        #[derive(Default, Debug, Clone, Copy)]
        pub struct ThreadBasicInformation {
            pub exit_status: i32,
            pub _pad: u32,
            pub teb_base_address: u64,
            pub unique_process: u64,
            pub unique_thread: u64,
            pub affinity_mask: u64,
            pub priority: i32,
            pub base_priority: i32,
        }

        /// `CONTEXT` for AMD64: 1232 bytes, 16-byte aligned — pinned below by
        /// the compiler. The field *offsets* that matter are checked against
        /// the architecture at run time by
        /// `the_context_layout_is_the_one_windows_uses`, rather than trusted
        /// because they were typed correctly.
        #[repr(C, align(16))]
        #[derive(Clone, Copy)]
        pub struct Context {
            pub p1_home: u64,
            pub p2_home: u64,
            pub p3_home: u64,
            pub p4_home: u64,
            pub p5_home: u64,
            pub p6_home: u64,
            pub context_flags: u32,
            pub mx_csr: u32,
            pub seg_cs: u16,
            pub seg_ds: u16,
            pub seg_es: u16,
            pub seg_fs: u16,
            pub seg_gs: u16,
            pub seg_ss: u16,
            pub eflags: u32,
            pub dr0: u64,
            pub dr1: u64,
            pub dr2: u64,
            pub dr3: u64,
            pub dr6: u64,
            pub dr7: u64,
            pub rax: u64,
            pub rcx: u64,
            pub rdx: u64,
            pub rbx: u64,
            pub rsp: u64,
            pub rbp: u64,
            pub rsi: u64,
            pub rdi: u64,
            pub r8: u64,
            pub r9: u64,
            pub r10: u64,
            pub r11: u64,
            pub r12: u64,
            pub r13: u64,
            pub r14: u64,
            pub r15: u64,
            pub rip: u64,
            /// The 512-byte FXSAVE image. XMM0..15 live at offset 160 inside it
            /// and MXCSR at 24 — *not* in `vector_register`, which a plain
            /// `CONTEXT` leaves blank.
            pub float_save: [u8; 512],
            pub vector_register: [u128; 26],
            pub vector_control: u64,
            pub debug_control: u64,
            pub last_branch_to_rip: u64,
            pub last_branch_from_rip: u64,
            pub last_exception_to_rip: u64,
            pub last_exception_from_rip: u64,
        }

        /// The size and alignment `GetThreadContext` and `MiniDumpWriteDump`
        /// require. Both are facts about this declaration alone, so they are
        /// checked when it is compiled rather than when a test is run — the
        /// same shape `minidump_streams_host_oracle.rs` and `dump_fixture`
        /// already use. Get either wrong and the two calls above write past
        /// or short of the buffer this type is.
        const _: () = assert!(std::mem::size_of::<Context>() == 1232);
        const _: () = assert!(std::mem::align_of::<Context>() == 16);

        impl Default for Context {
            fn default() -> Self {
                // SAFETY: `Context` is a plain-old-data register file with no
                // padding invariants and no references; all-zero is a valid bit
                // pattern for every field, and Windows requires the structure to
                // be zeroed apart from `ContextFlags` anyway.
                unsafe { std::mem::zeroed() }
            }
        }

        unsafe extern "system" {
            pub fn VirtualAlloc(address: *mut u8, bytes: usize, kind: u32, protect: u32)
            -> *mut u8;
            pub fn VirtualProtect(
                address: *mut u8,
                bytes: usize,
                protect: u32,
                old: *mut u32,
            ) -> i32;
            pub fn VirtualQuery(
                address: *const u8,
                info: *mut MemoryBasicInformation,
                len: usize,
            ) -> usize;
            pub fn CreateThread(
                security: *mut c_void,
                stack: usize,
                start: extern "system" fn(*mut c_void) -> u32,
                param: *mut c_void,
                flags: u32,
                thread_id: *mut u32,
            ) -> Handle;
            pub fn GetThreadContext(thread: Handle, context: *mut Context) -> i32;
            pub fn SetThreadContext(thread: Handle, context: *const Context) -> i32;
            pub fn GetModuleHandleW(name: *const u16) -> Handle;
            pub fn K32EnumProcessModules(
                process: Handle,
                modules: *mut Handle,
                bytes: u32,
                needed: *mut u32,
            ) -> i32;
            pub fn K32GetModuleInformation(
                process: Handle,
                module: Handle,
                info: *mut ModuleInfo,
                bytes: u32,
            ) -> i32;
            pub fn K32GetModuleFileNameExW(
                process: Handle,
                module: Handle,
                name: *mut u16,
                len: u32,
            ) -> u32;
        }
    }

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    /// `MEM_IMAGE`, the `Type` a `VirtualQuery` reports for a mapped module.
    const MEM_IMAGE: u32 = 0x0100_0000;

    const PAGE_NOACCESS: u32 = 0x01;
    const PAGE_READONLY: u32 = 0x02;
    const PAGE_READWRITE: u32 = 0x04;
    const PAGE_WRITECOPY: u32 = 0x08;
    const PAGE_EXECUTE: u32 = 0x10;
    const PAGE_EXECUTE_READ: u32 = 0x20;
    const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    /// `CONTEXT_AMD64_ALL`: the AMD64 CPU bit plus control, integer, segments,
    /// floating point and debug registers.
    const CONTEXT_ALL: u32 = 0x0010_001F;

    /// XMM0's offset inside an FXSAVE image.
    const XMM_OFFSET: usize = 160;
    /// MXCSR's offset inside an FXSAVE image.
    const MXCSR_OFFSET: usize = 24;

    const PAGE: usize = 0x1000;

    type NtQueryInformationThreadFn =
        extern "system" fn(Handle, u32, *mut c_void, u32, *mut u32) -> i32;

    /// The body of the parked thread. It is created suspended and never
    /// resumed, so this never runs; it exists because `CreateThread` needs an
    /// entry point.
    extern "system" fn never_runs(_: *mut c_void) -> u32 {
        0
    }

    // =======================================================================
    // The chosen process state, and the dumps taken of it
    // =======================================================================

    /// One region of the address space this file chose the contents and the
    /// protection of.
    struct ChosenRegion {
        /// What to call it in a failure message.
        name: &'static str,
        base: u64,
        size: usize,
        /// The protection **the host reports** for it, read back with
        /// `VirtualQuery` after the `VirtualProtect` — not the value that was
        /// asked for.
        host_protection: u32,
        /// The bytes the live process holds, read through an ordinary load
        /// after the region was protected. `None` for a region no load can
        /// touch.
        host_bytes: Option<Vec<u8>>,
        /// Whether the memory callback offered this range to the writer.
        offered: bool,
    }

    /// A module the host's own loader reports.
    #[derive(Clone, Debug, PartialEq, Eq)]
    struct HostModule {
        /// The full path, exactly as `K32GetModuleFileNameExW` gives it.
        path: String,
        base: u64,
        size: u64,
    }

    impl HostModule {
        fn file_name(&self) -> &str {
            self.path
                .rsplit_once(['/', '\\'])
                .map(|(_, name)| name)
                .unwrap_or(&self.path)
        }
    }

    /// Everything the comparisons below are made against: a process state this
    /// file chose, the host's own account of it, and two dumps of it.
    struct Fixture {
        regions: Vec<ChosenRegion>,
        /// A `MEM_RESERVE` reservation that was never committed.
        reserved: u64,
        /// The parked thread's id, and the register file the host reports for it
        /// after `SetThreadContext`.
        thread_id: u32,
        context: win32::Context,
        /// The parked thread's TEB, from `NtQueryInformationThread`.
        teb: u64,
        /// Modules the host reported both immediately before and immediately
        /// after the dump — the ones that were certainly loaded while it was
        /// written.
        modules: Vec<HostModule>,
        /// `MiniDumpNormal | MiniDumpWithFullMemoryInfo`.
        dump_with_info: PathBuf,
        /// `MiniDumpNormal` alone: no `MemoryInfoListStream`, so every
        /// protection in it is a guess.
        dump_without_info: PathBuf,
        /// The directory both live in, also used for the one-off damaged copies.
        dir: PathBuf,
    }

    impl Fixture {
        fn region(&self, name: &str) -> &ChosenRegion {
            self.regions
                .iter()
                .find(|region| region.name == name)
                .unwrap_or_else(|| panic!("no chosen region called {name}"))
        }

        fn loader(&self) -> MinidumpLoader<'static> {
            MinidumpLoader::load(&self.dump_with_info).expect("the dump this test wrote must load")
        }
    }

    static FIXTURE: OnceLock<Fixture> = OnceLock::new();

    fn fixture() -> &'static Fixture {
        FIXTURE.get_or_init(build_fixture)
    }

    /// Commit `pages` pages, fill them with a pattern derived from `seed`, and
    /// then move them to `protect`. The region is **never freed**: tests assert
    /// about its address, and handing it back would let a sibling test's
    /// allocation land on it.
    fn chosen_region(
        name: &'static str,
        pages: usize,
        seed: u8,
        protect: u32,
        offered: bool,
    ) -> ChosenRegion {
        let size = pages * PAGE;
        // SAFETY: a fresh private reservation this process owns; the fill stays
        // inside `[base, base + size)` and the region is writable until the
        // `VirtualProtect` below. Nothing frees it, so no later allocation can
        // reuse the address while a test still names it.
        unsafe {
            let base = win32::VirtualAlloc(
                std::ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            );
            assert!(
                !base.is_null(),
                "VirtualAlloc of {size:#x} failed: {}",
                win32::GetLastError()
            );
            for offset in 0..size {
                base.add(offset)
                    .write(seed.wrapping_add((offset % 251) as u8));
            }

            if protect != PAGE_READWRITE {
                let mut previous = 0u32;
                assert_ne!(
                    win32::VirtualProtect(base, size, protect, &mut previous),
                    0,
                    "VirtualProtect({protect:#x}) failed: {}",
                    win32::GetLastError()
                );
            }

            let host_protection = host_query(base as u64).protect;
            // Read the bytes back through an ordinary load, *after* the
            // protection change, so the reference is what the process holds now
            // rather than what was written earlier.
            let host_bytes = (host_protection != PAGE_NOACCESS)
                .then(|| std::slice::from_raw_parts(base as *const u8, size).to_vec());

            ChosenRegion {
                name,
                base: base as u64,
                size,
                host_protection,
                host_bytes,
                offered,
            }
        }
    }

    /// What `VirtualQuery` says about `address`, right now.
    fn host_query(address: u64) -> win32::MemoryBasicInformation {
        let mut info = win32::MemoryBasicInformation::default();
        // SAFETY: `VirtualQuery` only reads the page tables; `address` is never
        // dereferenced.
        let written = unsafe {
            win32::VirtualQuery(
                address as *const u8,
                &mut info,
                size_of::<win32::MemoryBasicInformation>(),
            )
        };
        assert_eq!(
            written,
            size_of::<win32::MemoryBasicInformation>(),
            "VirtualQuery refused {address:#x}"
        );
        info
    }

    /// The modules this process's own loader reports, now.
    fn host_modules() -> Vec<HostModule> {
        // SAFETY: a pseudo-handle for the current process; every buffer is sized
        // from the byte count the API itself reported, and each module handle
        // comes from that same enumeration.
        unsafe {
            let process = win32::GetCurrentProcess();
            let mut needed = 0u32;
            assert_ne!(
                win32::K32EnumProcessModules(process, std::ptr::null_mut(), 0, &mut needed),
                0,
                "K32EnumProcessModules failed: {}",
                win32::GetLastError()
            );
            // Room for a few modules loaded between the sizing call and this one.
            let mut handles =
                vec![std::ptr::null_mut::<c_void>(); needed as usize / size_of::<Handle>() + 16];
            assert_ne!(
                win32::K32EnumProcessModules(
                    process,
                    handles.as_mut_ptr(),
                    (handles.len() * size_of::<Handle>()) as u32,
                    &mut needed,
                ),
                0,
                "K32EnumProcessModules failed: {}",
                win32::GetLastError()
            );
            handles.truncate(needed as usize / size_of::<Handle>());

            handles
                .into_iter()
                .filter_map(|module| {
                    let mut info = win32::ModuleInfo::default();
                    if win32::K32GetModuleInformation(
                        process,
                        module,
                        &mut info,
                        size_of::<win32::ModuleInfo>() as u32,
                    ) == 0
                    {
                        // Unloaded between the enumeration and this query.
                        return None;
                    }
                    let mut buffer = [0u16; 1024];
                    let len = win32::K32GetModuleFileNameExW(
                        process,
                        module,
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                    );
                    if len == 0 {
                        return None;
                    }
                    Some(HostModule {
                        path: String::from_utf16_lossy(&buffer[..len as usize]),
                        base: info.base,
                        size: u64::from(info.size_of_image),
                    })
                })
                .collect()
        }
    }

    /// This binary's dumps: `rdex-minidump-oracle-<pid>` under
    /// `CARGO_TARGET_TMPDIR`; `dump_fixture::dump_directory` says why there and
    /// why the sweep happens on the way in.
    fn dump_directory() -> PathBuf {
        dump_fixture::dump_directory("rdex-minidump-oracle-")
    }

    fn build_fixture() -> Fixture {
        // Five regions whose protection and contents this test chose, and one
        // reservation that was never committed. `noaccess` is *offered* to the
        // writer and cannot be read by it; `unoffered` is perfectly readable and
        // is never mentioned to it. The two absences are of different kinds and
        // both are checked.
        let regions = vec![
            chosen_region("readwrite", 3, 0x10, PAGE_READWRITE, true),
            chosen_region("readonly", 3, 0x40, PAGE_READONLY, true),
            chosen_region("execute_read", 3, 0x70, PAGE_EXECUTE_READ, true),
            chosen_region("noaccess", 3, 0xa0, PAGE_NOACCESS, true),
            chosen_region("unoffered", 3, 0xd0, PAGE_READWRITE, false),
        ];

        // SAFETY: a private reservation this process owns, never committed and
        // never freed.
        let reserved = unsafe {
            let base =
                win32::VirtualAlloc(std::ptr::null_mut(), 0x10000, MEM_RESERVE, PAGE_READWRITE);
            assert!(!base.is_null(), "VirtualAlloc(MEM_RESERVE) failed");
            base as u64
        };

        // A thread created suspended and never resumed, whose whole register
        // file is chosen here and then read back from the host.
        let mut thread_id = 0u32;
        // SAFETY: host calls on a thread this test owns and never resumes, so
        // the deliberately arbitrary register values are never executed against.
        let (context, thread_id, teb) = unsafe {
            let thread = win32::CreateThread(
                std::ptr::null_mut(),
                0,
                never_runs,
                std::ptr::null_mut(),
                CREATE_SUSPENDED,
                &mut thread_id,
            );
            assert!(
                !thread.is_null(),
                "CreateThread failed: {}",
                win32::GetLastError()
            );

            let mut context = win32::Context {
                context_flags: CONTEXT_ALL,
                ..Default::default()
            };
            assert_ne!(
                win32::GetThreadContext(thread, &mut context),
                0,
                "GetThreadContext failed: {}",
                win32::GetLastError()
            );

            // Sixteen distinct GPR values, so a table that permutes two of them
            // cannot pass. RSP stays inside the thread's own stack — a nonsense
            // RSP would send the writer's stack capture somewhere arbitrary — but
            // is moved, so it is still a chosen value and not the one the OS set.
            context.context_flags = CONTEXT_ALL;
            context.rax = 0x00a0_0000_0000_0001;
            context.rcx = 0x00c1_0000_0000_0002;
            context.rdx = 0x00d2_0000_0000_0003;
            context.rbx = 0x00b3_0000_0000_0004;
            context.rsp -= 0x200;
            context.rbp = 0x00b5_0000_0000_0006;
            context.rsi = 0x0056_0000_0000_0007;
            context.rdi = 0x0057_0000_0000_0008;
            context.r8 = 0x0008_0000_0000_0009;
            context.r9 = 0x0009_0000_0000_000a;
            context.r10 = 0x000a_0000_0000_000b;
            context.r11 = 0x000b_0000_0000_000c;
            context.r12 = 0x000c_0000_0000_000d;
            context.r13 = 0x000d_0000_0000_000e;
            context.r14 = 0x000e_0000_0000_000f;
            context.r15 = 0x000f_0000_0000_0010;
            // CF | RESERVED1 | PF | ZF | IF. Windows sanitises EFLAGS, which is
            // exactly why the reference below is the read-back and not this.
            context.eflags = 0x0000_0247;
            // Not `CpuState::default()`'s 0x1f80: this is that plus FTZ and DAZ,
            // so an `apply_thread_context` that never writes MXCSR fails rather
            // than agreeing with a fresh engine by accident.
            context.mx_csr = 0x0000_9fc0;
            context.float_save[MXCSR_OFFSET..MXCSR_OFFSET + 4]
                .copy_from_slice(&0x9fc0u32.to_le_bytes());
            for index in 0..16 {
                let value = ((index as u128) + 1) * 0x0001_0002_0003_0004_0005_0006_0007_0008;
                let offset = XMM_OFFSET + index * 16;
                context.float_save[offset..offset + 16].copy_from_slice(&value.to_le_bytes());
            }
            assert_ne!(
                win32::SetThreadContext(thread, &context),
                0,
                "SetThreadContext failed: {}",
                win32::GetLastError()
            );

            // The reference is what the OS *kept*, not what it was handed.
            let mut kept = win32::Context {
                context_flags: CONTEXT_ALL,
                ..Default::default()
            };
            assert_ne!(
                win32::GetThreadContext(thread, &mut kept),
                0,
                "GetThreadContext failed: {}",
                win32::GetLastError()
            );

            let query: NtQueryInformationThreadFn =
                std::mem::transmute(system_export("ntdll.dll", c"NtQueryInformationThread"));
            let mut basic = win32::ThreadBasicInformation::default();
            let status = query(
                thread,
                0, // ThreadBasicInformation
                &mut basic as *mut win32::ThreadBasicInformation as *mut c_void,
                size_of::<win32::ThreadBasicInformation>() as u32,
                std::ptr::null_mut(),
            );
            assert_eq!(status, 0, "NtQueryInformationThread failed: {status:#x}");
            assert_eq!(
                basic.unique_thread as u32, thread_id,
                "the TEB just read belongs to a different thread than the one created"
            );

            // The handle is closed; the thread stays suspended for the life of
            // the process, which is what keeps its register file the one that
            // was dumped.
            win32::CloseHandle(thread);
            (kept, thread_id, basic.teb_base_address)
        };

        let offered: Vec<(u64, u32)> = regions
            .iter()
            .filter(|region| region.offered)
            .map(|region| (region.base, region.size as u32))
            .collect();

        let dir = dump_directory();
        let dump_with_info = dir.join("with-memory-info.dmp");
        let dump_without_info = dir.join("without-memory-info.dmp");

        let modules_before = host_modules();
        write_dump(
            &dump_with_info,
            MINIDUMP_NORMAL | MINIDUMP_WITH_FULL_MEMORY_INFO,
            offered.clone(),
        );
        write_dump(&dump_without_info, MINIDUMP_NORMAL, offered);
        let modules_after = host_modules();

        // Only modules the host reported on both sides of the writer are used as
        // a reference: a DLL loaded or unloaded while the dump was being written
        // is genuinely ambiguous, and `dbghelp` loads several of its own.
        let modules: Vec<HostModule> = modules_before
            .into_iter()
            .filter(|module| modules_after.contains(module))
            .collect();
        assert!(
            modules.len() >= 5,
            "a Windows process has more than five stable modules; got {}",
            modules.len()
        );

        Fixture {
            regions,
            reserved,
            thread_id,
            context,
            teb,
            modules,
            dump_with_info,
            dump_without_info,
            dir,
        }
    }

    /// The `CONTEXT` field offsets this file reads by hand — MXCSR and the XMM
    /// file inside the FXSAVE image, and the FXSAVE image inside `CONTEXT` — are
    /// the ones the architecture and Windows use.
    ///
    /// Written as an offset check rather than left implicit because everything
    /// in the thread-context section is read through them: get `float_save`'s
    /// offset wrong and every XMM comparison below compares two blobs of zeroes
    /// and passes.
    #[test]
    fn the_context_layout_is_the_one_windows_uses() {
        let context = win32::Context::default();
        let base = &context as *const win32::Context as usize;
        let offset_of = |field: *const u8| field as usize - base;

        // The size and alignment used to be asserted here; they are compiler
        // checks beside the declaration now (`mod win32`), because neither
        // needs a running test to be true. The offsets below do not follow:
        // they are read off a live value.
        assert_eq!(
            offset_of((&raw const context.context_flags).cast::<u8>()),
            0x30
        );
        assert_eq!(offset_of((&raw const context.mx_csr).cast::<u8>()), 0x34);
        assert_eq!(offset_of((&raw const context.eflags).cast::<u8>()), 0x44);
        assert_eq!(offset_of((&raw const context.rax).cast::<u8>()), 0x78);
        assert_eq!(offset_of((&raw const context.rip).cast::<u8>()), 0xf8);
        assert_eq!(offset_of(context.float_save.as_ptr()), 0x100);
        assert_eq!(
            offset_of(context.vector_register.as_ptr().cast::<u8>()),
            0x300
        );
    }

    /// The fixture's own preconditions. If any of these stopped holding, the
    /// comparisons that rest on them would still pass while checking nothing.
    #[test]
    fn the_chosen_state_is_the_state_the_host_reports() {
        let fixture = fixture();

        for (name, expected) in [
            ("readwrite", PAGE_READWRITE),
            ("readonly", PAGE_READONLY),
            ("execute_read", PAGE_EXECUTE_READ),
            ("noaccess", PAGE_NOACCESS),
        ] {
            let region = fixture.region(name);
            assert_eq!(
                region.host_protection, expected,
                "{name}: VirtualProtect did not leave the protection this file chose"
            );
        }

        assert_eq!(
            host_query(fixture.reserved).state,
            MEM_RESERVE,
            "the reservation must still be reserved and uncommitted"
        );

        // The register file must not be one a zeroed engine would match by
        // accident, and every GPR must be distinguishable from every other.
        let context = &fixture.context;
        let mut seen: Vec<u64> = host_gpr_values(context).to_vec();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), 16, "the sixteen GPRs must all differ");
        assert_ne!(context.mx_csr, 0x1f80, "MXCSR must differ from the default");
        assert_ne!(context.eflags & 0x0000_0045, 0, "EFLAGS must carry flags");
    }

    /// The host's value for the GPR that [`GPR_ENCODING_ORDER`] names at each
    /// index — so a permuted table is a failure rather than a relabelling.
    fn host_gpr_values(context: &win32::Context) -> [u64; 16] {
        let mut values = [0u64; 16];
        for (index, register) in GPR_ENCODING_ORDER.iter().enumerate() {
            values[index] = match register {
                Register::RAX => context.rax,
                Register::RCX => context.rcx,
                Register::RDX => context.rdx,
                Register::RBX => context.rbx,
                Register::RSP => context.rsp,
                Register::RBP => context.rbp,
                Register::RSI => context.rsi,
                Register::RDI => context.rdi,
                Register::R8 => context.r8,
                Register::R9 => context.r9,
                Register::R10 => context.r10,
                Register::R11 => context.r11,
                Register::R12 => context.r12,
                Register::R13 => context.r13,
                Register::R14 => context.r14,
                Register::R15 => context.r15,
                other => panic!("GPR_ENCODING_ORDER names {other:?}, which is not a 64-bit GPR"),
            };
        }
        values
    }

    /// XMM0..15 out of the host's FXSAVE image.
    fn host_xmm_values(context: &win32::Context) -> [u128; 16] {
        let mut values = [0u128; 16];
        for (index, slot) in values.iter_mut().enumerate() {
            let offset = XMM_OFFSET + index * 16;
            *slot =
                u128::from_le_bytes(context.float_save[offset..offset + 16].try_into().unwrap());
        }
        values
    }

    // =======================================================================
    // Thread context
    //
    // The reference is `GetThreadContext` on the thread the dump captured, read
    // after `SetThreadContext` so that whatever Windows sanitised sits on the
    // reference side rather than on the expectation side.
    // =======================================================================

    pub mod thread_context {
        use super::*;

        #[test]
        fn every_general_purpose_register_is_the_one_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader
                .get_thread_context(fixture.thread_id)
                .expect("the dump contains the thread this file parked");

            let host = host_gpr_values(&fixture.context);
            for (index, register) in GPR_ENCODING_ORDER.iter().enumerate() {
                assert_eq!(
                    recovered.gpr[index], host[index],
                    "gpr[{index}] is {register:?}: the dump gives {:#x}, the host {:#x}",
                    recovered.gpr[index], host[index]
                );
            }
        }

        /// RSP is index 4 of the encoding order, and the accessor must read it
        /// from there rather than from a field that could disagree with it.
        #[test]
        fn rsp_is_the_fifth_gpr_and_the_one_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();

            assert_eq!(GPR_ENCODING_ORDER[4], Register::RSP);
            assert_eq!(recovered.gpr[4], fixture.context.rsp);
            assert_eq!(recovered.rsp(), fixture.context.rsp);
        }

        #[test]
        fn rip_is_the_one_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();
            assert_ne!(fixture.context.rip, 0, "a parked thread has a real entry");
            assert_eq!(recovered.rip, fixture.context.rip);
        }

        /// XMM0..15 come out of the FXSAVE image the host filled in, not out of
        /// the XSAVE extension area — which a plain `CONTEXT` leaves blank, so
        /// reading that instead yields sixteen zeroes that look like a pass.
        #[test]
        fn every_xmm_register_is_the_one_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();

            let host = host_xmm_values(&fixture.context);
            assert!(
                host.iter().all(|&value| value != 0),
                "the reference XMM file must not be zeroes, or reading the wrong area of \
                 CONTEXT would pass"
            );
            for (index, (&dumped, &expected)) in recovered.xmm.iter().zip(host.iter()).enumerate() {
                assert_eq!(
                    dumped, expected,
                    "xmm{index}: the dump gives {dumped:#034x}, the host {expected:#034x}"
                );
            }
        }

        #[test]
        fn mxcsr_is_the_one_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();

            let host_fxsave_mxcsr = u32::from_le_bytes(
                fixture.context.float_save[MXCSR_OFFSET..MXCSR_OFFSET + 4]
                    .try_into()
                    .unwrap(),
            );
            // Windows fills MXCSR into both places a CONTEXT carries it and they
            // agree. If they ever stopped agreeing the loader's preference would
            // start to matter, so the agreement is asserted rather than assumed.
            assert_eq!(
                host_fxsave_mxcsr, fixture.context.mx_csr,
                "this host's two copies of MXCSR disagree"
            );
            assert_eq!(recovered.mxcsr, host_fxsave_mxcsr);
        }

        /// RFLAGS is compared to the *read-back* EFLAGS, because Windows edits
        /// what `SetThreadContext` is handed.
        #[test]
        fn rflags_is_the_one_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();
            assert_eq!(recovered.rflags, u64::from(fixture.context.eflags));
        }

        #[test]
        fn the_teb_is_the_one_the_host_reports_for_that_thread() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();
            assert_ne!(fixture.teb, 0, "every Windows thread has a TEB");
            assert_eq!(recovered.teb, fixture.teb);
        }

        /// The whole join: a real dump's context, installed into a real engine.
        #[test]
        fn applying_the_context_puts_the_hosts_register_file_in_the_engine() {
            let fixture = fixture();
            let loader = fixture.loader();
            let recovered = loader.get_thread_context(fixture.thread_id).unwrap();

            let mut engine: Engine<OwnedMemory> =
                Engine::new_memory(EngineMode::Mode64, OwnedMemory::new());
            apply_thread_context(&mut engine, &recovered);

            let host = host_gpr_values(&fixture.context);
            for (index, &register) in GPR_ENCODING_ORDER.iter().enumerate() {
                assert_eq!(
                    engine.reg_read(register),
                    host[index],
                    "{register:?} did not reach the engine"
                );
            }
            assert_eq!(engine.reg_read(Register::RIP), fixture.context.rip);
            assert_eq!(engine.cpu.mxcsr, fixture.context.mx_csr);
            assert_eq!(engine.cpu.segments.gs.base, fixture.teb);

            let host_xmm = host_xmm_values(&fixture.context);
            for (slot, register) in [
                (0usize, Register::XMM0),
                (1, Register::XMM1),
                (7, Register::XMM7),
                (8, Register::XMM8),
                (15, Register::XMM15),
            ] {
                assert_eq!(engine.xmm_read(register), host_xmm[slot], "{register:?}");
            }

            // Flags, and the one place the engine is deliberately *not* what the
            // host reports.
            //
            // `apply_thread_context` truncates RFLAGS to the bits `remu64::Flags`
            // names and then forces bit 1. The SDM hardwires bit 1 to 1, so an
            // architectural RFLAGS always has it — but Windows does **not** set
            // it in `CONTEXT::EFlags`, and that is measured here rather than
            // assumed, because it is the whole reason the two values differ. The
            // engine is right and the field is a Windows convention.
            //
            // `remu64`'s `Flags` names every architectural bit up to ID (21) and
            // Windows leaves everything above that clear, so apart from bit 1 the
            // truncation loses nothing and the comparison can be exact. That
            // precondition is asserted too: a host reporting a bit `Flags` has no
            // name for would otherwise make the last line quietly weaker.
            let host_eflags = u64::from(fixture.context.eflags);
            assert_eq!(
                host_eflags & !Flags::all().bits(),
                0,
                "this host's EFLAGS carries a bit remu64::Flags cannot represent"
            );
            assert_eq!(
                host_eflags & Flags::RESERVED1.bits(),
                0,
                "this host now reports the SDM's hardwired bit 1 in CONTEXT::EFlags, so \
                 forcing it below is no longer the divergence this case documents"
            );
            assert_eq!(
                engine.flags_read().bits(),
                host_eflags | Flags::RESERVED1.bits()
            );
        }

        /// A thread the dump does not contain must be refused by id, not
        /// answered with somebody else's registers.
        ///
        /// The absent thread is a **real** one, created after the dump was
        /// written, so its id is a live thread id of this process that the dump
        /// genuinely has no context for — the case a loader that quietly fell
        /// back to "the first thread" would answer plausibly and wrongly.
        #[test]
        fn a_thread_the_dump_does_not_contain_is_refused_by_id() {
            let fixture = fixture();
            let loader = fixture.loader();

            let mut later_id = 0u32;
            // SAFETY: a suspended thread this test owns and never resumes; the
            // handle is closed immediately and the thread never runs.
            unsafe {
                let thread = win32::CreateThread(
                    std::ptr::null_mut(),
                    0,
                    never_runs,
                    std::ptr::null_mut(),
                    CREATE_SUSPENDED,
                    &mut later_id,
                );
                assert!(!thread.is_null());
                win32::CloseHandle(thread);
            }
            assert!(
                !loader.thread_ids().contains(&later_id),
                "the dump predates this thread, so it cannot list it"
            );

            for absent in [later_id, 0, u32::MAX] {
                let error = loader
                    .get_thread_context(absent)
                    .expect_err("a thread the dump does not contain must be refused");
                assert_eq!(
                    error.to_string(),
                    format!("minidump has no thread with id {absent}"),
                    "the refusal must name the thread that was asked for"
                );
            }
        }

        /// `get_teb_address` and `main_thread_context` both promise to be about
        /// the dump's *first* thread. They must therefore be about the same one.
        #[test]
        fn the_first_thread_is_the_one_the_teb_and_the_main_context_come_from() {
            let fixture = fixture();
            let loader = fixture.loader();

            let ids = loader.thread_ids();
            assert!(
                ids.contains(&fixture.thread_id),
                "the dump must list the parked thread"
            );
            let first = *ids.first().expect("a live process has threads");

            let main = loader.main_thread_context().unwrap();
            assert_eq!(main.thread_id, first);
            assert_eq!(loader.get_teb_address().unwrap(), main.teb);
            assert_eq!(main, loader.get_thread_context(first).unwrap());
        }
    }

    // =======================================================================
    // Memory: what the dump captured, what it did not, and what it says about
    // the protections of either.
    // =======================================================================

    pub mod memory {
        use super::*;

        fn region_at(
            memory: &MinidumpMemory<'_>,
            address: u64,
        ) -> Option<(u64, usize, Permission)> {
            memory
                .find_region(address)
                .map(|region| (region.start(), region.size(), region.permissions))
        }

        fn covered(ranges: &[(u64, u64)], address: u64) -> bool {
            ranges
                .iter()
                .any(|&(start, end)| start <= address && address < end)
        }

        /// Every range the writer was offered *and could read* is in the dump,
        /// byte for byte, at the address the process held it.
        #[test]
        fn every_offered_readable_range_is_captured_byte_for_byte() {
            let fixture = fixture();
            let loader = fixture.loader();
            let memory = MinidumpMemory::new(loader.get_dump());
            let ranges = loader.captured_ranges();

            let mut checked = 0;
            for region in fixture.regions.iter().filter(|region| region.offered) {
                let Some(host_bytes) = region.host_bytes.as_ref() else {
                    continue; // `noaccess`, which has its own test below.
                };
                assert!(
                    covered(&ranges, region.base),
                    "{}: offered and readable, so the dump must contain it",
                    region.name
                );

                let mut recovered = vec![0u8; region.size];
                memory
                    .read(region.base, &mut recovered)
                    .unwrap_or_else(|error| {
                        panic!("{}: reading the dump's copy failed: {error:?}", region.name)
                    });
                assert_eq!(
                    recovered, *host_bytes,
                    "{}: the dump's bytes differ from the ones the process holds",
                    region.name
                );
                checked += 1;
            }
            assert_eq!(checked, 3, "three offered regions are readable");
        }

        /// A captured range is readable, writable and fetchable exactly where
        /// the protection **the host reports** says it should be.
        ///
        /// The table is the Win32 contract, applied to whatever `VirtualQuery`
        /// answered rather than to the value that was requested. `PAGE_EXECUTE`
        /// is excluded because the translation diverges from Win32 there on
        /// purpose; see the module header.
        #[test]
        fn a_captured_range_answers_to_the_protection_the_host_reports() {
            let fixture = fixture();
            let loader = fixture.loader();
            let memory = MinidumpMemory::new(loader.get_dump());

            let mut checked = 0;
            for region in fixture.regions.iter() {
                if region.host_bytes.is_none() || !region.offered {
                    continue;
                }
                let Some((_, _, permissions)) = region_at(&memory, region.base) else {
                    panic!("{}: expected in the dump", region.name);
                };

                let protection = region.host_protection;
                assert_ne!(
                    protection, PAGE_EXECUTE,
                    "{}: PAGE_EXECUTE is the one protection this file does not referee",
                    region.name
                );
                let host_readable = protection
                    & (PAGE_READONLY
                        | PAGE_READWRITE
                        | PAGE_WRITECOPY
                        | PAGE_EXECUTE_READ
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY)
                    != 0;
                let host_writable = protection
                    & (PAGE_READWRITE
                        | PAGE_WRITECOPY
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY)
                    != 0;
                let host_executable = protection
                    & (PAGE_EXECUTE
                        | PAGE_EXECUTE_READ
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY)
                    != 0;

                assert_eq!(
                    permissions.contains(Permission::READ),
                    host_readable,
                    "{}: host protection {protection:#x}, emulator {permissions:?}",
                    region.name
                );
                assert_eq!(
                    permissions.contains(Permission::WRITE),
                    host_writable,
                    "{}: host protection {protection:#x}, emulator {permissions:?}",
                    region.name
                );
                assert_eq!(
                    permissions.contains(Permission::EXEC),
                    host_executable,
                    "{}: host protection {protection:#x}, emulator {permissions:?}",
                    region.name
                );
                checked += 1;
            }
            assert_eq!(checked, 3, "three offered regions are readable");
        }

        /// The one-way direction: nothing the host calls unwritable may be
        /// writable through the dump.
        ///
        /// A guest that writes to a page the real process would have faulted on
        /// goes on to produce a confidently wrong answer, and the write itself
        /// is silent. This is asserted separately from the table above, and as
        /// an *implication* rather than an equality, because it is the half that
        /// costs an analysis its conclusion.
        #[test]
        fn nothing_the_host_calls_unwritable_is_writable_through_the_dump() {
            let fixture = fixture();
            let loader = fixture.loader();
            let memory = MinidumpMemory::new(loader.get_dump());

            let writable =
                PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
            let mut checked = 0;
            for region in fixture.regions.iter() {
                if region.host_protection & writable != 0 {
                    continue;
                }
                let Some((_, _, permissions)) = region_at(&memory, region.base) else {
                    continue;
                };
                checked += 1;
                assert!(
                    !permissions.contains(Permission::WRITE),
                    "{}: the host reports {:#x}, which grants no write, but the dump's view \
                     of it does",
                    region.name,
                    region.host_protection
                );
            }
            assert!(
                checked > 0,
                "no unwritable captured region was reached, so this checked nothing"
            );
        }

        /// A range the writer was **offered and could not read** is absent, and
        /// absent loudly — not zeroes, and not present-but-empty.
        ///
        /// This is the sharpest absence a real dump has: the
        /// `MemoryInfoListStream` describes the range, with its real
        /// `PAGE_NOACCESS`, so anything that took a protection record as
        /// evidence of capture would answer for bytes that are not there.
        #[test]
        fn a_range_the_writer_could_not_read_is_absent_not_zeroes() {
            let fixture = fixture();
            let region = fixture.region("noaccess");
            assert!(
                region.offered,
                "this case is about a range that *was* offered"
            );

            let loader = fixture.loader();
            let memory = MinidumpMemory::new(loader.get_dump());

            assert!(
                !covered(&loader.captured_ranges(), region.base),
                "captured_ranges must not claim a range the writer could not read"
            );
            assert!(
                region_at(&memory, region.base).is_none(),
                "find_region must not answer for it"
            );

            let mut buffer = [0xffu8; 8];
            let error = memory
                .read(region.base, &mut buffer)
                .expect_err("reading an uncaptured range must fail");
            assert!(
                matches!(
                    error,
                    EmulatorError::UnmappedMemory {
                        address,
                        kind: AccessKind::Read,
                        ..
                    } if address == region.base
                ),
                "expected UnmappedMemory naming {:#x}, got {error:?}",
                region.base
            );
            assert_eq!(buffer, [0xffu8; 8], "a failed read must not write zeroes");

            // And the protection *is* on the record, which is what makes the
            // absence above the interesting one rather than an obvious one.
            assert!(
                !loader.protections_are_synthetic(),
                "this dump carries a MemoryInfoListStream"
            );
        }

        /// A range the writer was never offered is absent for the other reason,
        /// and just as loudly.
        #[test]
        fn a_range_the_writer_was_never_offered_is_absent() {
            let fixture = fixture();
            let region = fixture.region("unoffered");
            assert!(!region.offered);
            assert!(
                region.host_bytes.is_some(),
                "the point of this region is that it is perfectly readable in the process"
            );

            let loader = fixture.loader();
            let memory = MinidumpMemory::new(loader.get_dump());

            assert!(!covered(&loader.captured_ranges(), region.base));
            assert!(region_at(&memory, region.base).is_none());
            assert!(memory.read(region.base, &mut [0u8; 8]).is_err());
        }

        /// A reservation that was never committed has no bytes to capture and no
        /// protection to record.
        #[test]
        fn a_reserved_but_uncommitted_range_is_absent() {
            let fixture = fixture();
            let loader = fixture.loader();
            let memory = MinidumpMemory::new(loader.get_dump());

            assert_eq!(host_query(fixture.reserved).state, MEM_RESERVE);
            assert!(!covered(&loader.captured_ranges(), fixture.reserved));
            assert!(region_at(&memory, fixture.reserved).is_none());
        }

        /// With a `MemoryInfoListStream` present, every captured range's
        /// protection was *read*, not invented.
        #[test]
        fn nothing_was_guessed_for_a_dump_that_carries_the_memory_info_stream() {
            let fixture = fixture();
            let loader = fixture.loader();

            assert!(!loader.protections_are_synthetic());
            let guessed = loader.guessed_protection_regions();
            assert!(
                guessed.is_empty(),
                "MiniDumpWithFullMemoryInfo describes every captured range, so nothing \
                 should have been guessed; got {guessed:x?}"
            );
        }

        /// Without that stream there is no protection information at all, and
        /// the loader has to say so rather than let a caller believe the blanket
        /// `READ | WRITE | EXEC` came from the dump.
        ///
        /// The read-only region is the one that matters: in this dump it is
        /// writable, and the *only* thing between a caller and the conclusion
        /// "this page was writable in the process" is the flag.
        #[test]
        fn a_dump_without_the_memory_info_stream_says_its_protections_are_synthetic() {
            let fixture = fixture();
            let loader = MinidumpLoader::load(&fixture.dump_without_info).unwrap();
            let memory = MinidumpMemory::new(loader.get_dump());

            assert!(
                loader.protections_are_synthetic(),
                "a MiniDumpNormal dump has no MemoryInfoListStream"
            );
            assert!(
                loader.guessed_protection_regions().is_empty(),
                "when every protection is synthetic the flag says so and the per-range list \
                 stays empty"
            );

            let readonly = fixture.region("readonly");
            assert_eq!(readonly.host_protection, PAGE_READONLY);
            let (_, _, permissions) = region_at(&memory, readonly.base)
                .expect("the range was offered to this writer too");
            assert!(
                permissions.contains(Permission::WRITE),
                "with nothing to read, the historical blanket RWX is what is left — and the \
                 synthetic flag is the only warning a caller gets"
            );
        }

        /// What a real writer's memory list looks like against the contract
        /// task R4 states (VectRE's request R4): counted straight out of the
        /// raw descriptors with the `minidump` crate, not through rdex.
        #[derive(Debug, Default)]
        struct ListShape {
            /// Descriptors in the list the crate serves (`Memory64List` when
            /// the dump has one, else `MemoryList`).
            descriptors: usize,
            /// Descriptors holding no bytes.
            empty: usize,
            /// Non-empty descriptors starting inside the one before them in
            /// address order: the case that could leave a range partly or
            /// wholly outside every region.
            overlapping: usize,
            /// Neighbours in address order where one ends on the byte the next
            /// begins: the case where a reader asking for bytes across the
            /// seam crosses two regions.
            adjacent_pairs: usize,
            /// Of those, the pairs whose memory-info entries carry one
            /// protection (printed only: how many there are is this
            /// process's layout).
            adjacent_same_protection: usize,
            /// Of those, the pairs whose entries share the allocation base as
            /// well: the pairs a merge could honestly join, one protection
            /// inside one allocation.
            adjacent_mergeable: usize,
            /// Whether the dump carries both lists, so that the crate serves
            /// one and silently ignores the other.
            both_lists: bool,
            /// Non-empty descriptors not wholly inside the memory-info entry
            /// at their base: their permission is taken from that entry and
            /// may not describe the tail.
            spanning_info_entries: usize,
            /// Of those, the ones whose later entries carry a different
            /// protection than the first.
            spanning_mixed_protection: usize,
        }

        fn list_shape(path: &std::path::Path) -> ListShape {
            use minidump::{
                Minidump, MinidumpMemory64List, MinidumpMemoryInfoList, MinidumpMemoryList,
                UnifiedMemory,
            };
            let dump = Minidump::read_path(path).expect("the dump this test wrote parses");
            let mut shape = ListShape {
                both_lists: dump.get_stream::<MinidumpMemory64List>().is_ok()
                    && dump.get_stream::<MinidumpMemoryList>().is_ok(),
                ..ListShape::default()
            };
            let info = dump.get_stream::<MinidumpMemoryInfoList>().ok();
            let mut ranges: Vec<(u64, u64)> = Vec::new();
            for memory in dump.get_memory().expect("a memory list").iter() {
                let (base, size) = match memory {
                    UnifiedMemory::Memory(m) => (m.base_address, m.bytes.len() as u64),
                    UnifiedMemory::Memory64(m) => (m.base_address, m.bytes.len() as u64),
                };
                shape.descriptors += 1;
                if size == 0 {
                    shape.empty += 1;
                } else {
                    ranges.push((base, base + size));
                }
            }
            ranges.sort_unstable();
            // (protection, allocation base) of the info entry holding an
            // address.
            let entry_at = |address: u64| {
                info.as_ref()
                    .and_then(|info| info.memory_info_at_address(address))
                    .map(|entry| (entry.raw.protection, entry.raw.allocation_base))
            };
            for pair in ranges.windows(2) {
                if pair[1].0 < pair[0].1 {
                    shape.overlapping += 1;
                } else if pair[1].0 == pair[0].1 {
                    shape.adjacent_pairs += 1;
                    let (first, second) = (entry_at(pair[0].0), entry_at(pair[1].0));
                    if first.is_some() && first.map(|e| e.0) == second.map(|e| e.0) {
                        shape.adjacent_same_protection += 1;
                        if first == second {
                            shape.adjacent_mergeable += 1;
                        }
                    }
                }
            }
            if let Some(info) = info {
                for &(start, end) in &ranges {
                    let Some(first) = info.memory_info_at_address(start) else {
                        continue;
                    };
                    let mut entry_end = first.raw.base_address + first.raw.region_size;
                    if entry_end >= end {
                        continue;
                    }
                    shape.spanning_info_entries += 1;
                    let mut mixed = false;
                    while entry_end < end {
                        match info.memory_info_at_address(entry_end) {
                            Some(next) => {
                                mixed |= next.raw.protection != first.raw.protection;
                                entry_end = next.raw.base_address + next.raw.region_size;
                            }
                            None => {
                                mixed = true;
                                break;
                            }
                        }
                    }
                    if mixed {
                        shape.spanning_mixed_protection += 1;
                    }
                }
            }
            shape
        }

        /// Task R4 (VectRE's request R4) on real `MiniDumpWriteDump` output:
        /// every range `captured_ranges` reports lies in exactly one region of
        /// the memory `create_memory` builds, that region *is* the range, and
        /// the region's bytes are the dump's. Three writer shapes —
        /// `MiniDumpNormal` with and without `MiniDumpWithFullMemoryInfo` over
        /// the ranges this fixture offered, and a `MiniDumpWithFullMemory` of
        /// the whole process — each measured for the cases that could break
        /// the correspondence and printed (`-- --nocapture`).
        #[test]
        fn every_captured_range_of_a_real_dump_is_exactly_one_region_of_its_memory() {
            let fixture = fixture();
            let full = fixture.dir.join("full-memory.dmp");
            if !full.exists() {
                write_dump(
                    &full,
                    MINIDUMP_WITH_FULL_MEMORY | MINIDUMP_WITH_FULL_MEMORY_INFO,
                    Vec::new(),
                );
            }
            for (name, path) in [
                ("Normal+FullMemoryInfo", &fixture.dump_with_info),
                ("Normal", &fixture.dump_without_info),
                ("FullMemory+FullMemoryInfo", &full),
            ] {
                let shape = list_shape(path);
                println!("R4 {name}: {shape:?}");
                assert!(
                    !shape.both_lists,
                    "{name}: the dump carries both memory lists, and the minidump crate serves only the 64-bit one, so the other's ranges would be in no region at all"
                );
                assert_eq!(
                    shape.overlapping, 0,
                    "{name}: a writer's descriptors overlap"
                );
                // The zeros the contract's documentation states as measured.
                // The descriptor and adjacent-pair *counts* move with the
                // process's thread count and are not asserted; they are
                // printed above and quoted in the docs as dated one-offs.
                assert_eq!(shape.empty, 0, "{name}: an empty descriptor");
                assert_eq!(
                    shape.spanning_info_entries, 0,
                    "{name}: a descriptor spanning two memory-info entries"
                );
                assert_eq!(
                    shape.spanning_mixed_protection, 0,
                    "{name}: a descriptor whose memory-info entries carry two protections, which rdex tags Mixed"
                );
                // What the no-merge decision rests on, as far as it is a fact
                // about rdex's input rather than about this process: no
                // adjacent pair shares both protection and allocation base,
                // so the writer's every cut is a boundary a merge would have
                // to erase. Pairs that share only a protection are printed,
                // not asserted: `MiniDumpWriteDump` also cuts where the
                // allocation base changes, and how many such pairs a process
                // has is its layout, not an rdex defect.
                assert_eq!(
                    shape.adjacent_mergeable, 0,
                    "{name}: adjacent descriptors sharing protection and allocation base, which a merge could join honestly; the no-merge argument in MinidumpLoader::captured_regions no longer rests on this measurement"
                );
                if name.starts_with("FullMemory") {
                    assert!(
                        shape.adjacent_pairs > 0,
                        "{name}: no adjacent descriptors, so the no-merge argument measured nothing"
                    );
                }
                let loader = MinidumpLoader::load(path).expect("the dump this test wrote loads");
                let memory = loader.create_memory().expect("a dump's memory");
                let ranges = loader.captured_ranges();
                assert_eq!(
                    ranges.len(),
                    shape.descriptors - shape.empty,
                    "{name}: one captured range per non-empty descriptor, none merged or split"
                );
                for &(start, end) in &ranges {
                    let region = memory
                        .find_region(start)
                        .unwrap_or_else(|| panic!("{name}: {start:#x} is captured"));
                    assert_eq!(
                        (region.start(), region.end()),
                        (start, end),
                        "{name}: the region holding a captured range's first byte is that range"
                    );
                    let last = memory.find_region(end - 1).expect("captured");
                    assert_eq!(last.start(), start, "{name}: and its last byte");
                }

                // The iterator: the same ranges, the raw descriptors' bytes,
                // the memory's permission, and a source that is the dump's
                // word exactly when it carries the memory-info stream.
                let raw = minidump::Minidump::read_path(path).expect("parses");
                let mut descriptors: Vec<(u64, &[u8])> = raw
                    .get_memory()
                    .expect("a memory list")
                    .iter()
                    .map(|memory| match memory {
                        minidump::UnifiedMemory::Memory(m) => (m.base_address, m.bytes),
                        minidump::UnifiedMemory::Memory64(m) => (m.base_address, m.bytes),
                    })
                    .filter(|(_, bytes)| !bytes.is_empty())
                    .collect();
                descriptors.sort_by_key(|&(base, _)| base);
                let regions: Vec<_> = loader.captured_regions().collect();
                assert_eq!(
                    regions
                        .iter()
                        .map(|region| (region.start(), region.end()))
                        .collect::<Vec<_>>(),
                    ranges,
                    "{name}: captured_ranges() is the iterator's ranges"
                );
                assert_eq!(regions.len(), descriptors.len());
                let with_info = name.contains("FullMemoryInfo");
                for (region, &(base, bytes)) in regions.iter().zip(&descriptors) {
                    assert_eq!(region.start(), base);
                    assert!(
                        region.bytes() == bytes,
                        "{name}: the region at {base:#x} serves its descriptor's bytes"
                    );
                    let found = memory.find_region(base).expect("captured");
                    assert_eq!(found.permissions.bits(), region.permissions().bits());
                    assert!(found.data == region.bytes());
                    assert_eq!(
                        region.protection_source(),
                        if with_info {
                            ProtectionSource::Recorded
                        } else {
                            ProtectionSource::NoInfoStream
                        },
                        "{name}: the region at {base:#x}"
                    );
                }
            }
        }

        /// A write through the `CowMemory` overlay must reach the overlay and
        /// **not** the dump: the bytes on disk are the process's evidence.
        #[test]
        fn a_write_lands_in_the_overlay_and_not_in_the_dump() {
            let fixture = fixture();
            let region = fixture.region("readwrite");
            let loader = fixture.loader();

            let original = region.host_bytes.as_ref().unwrap()[0];
            let poison = original ^ 0xff;

            let mut overlaid = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
            overlaid.write(region.base, &[poison]).unwrap();
            let mut readback = [0u8; 1];
            overlaid.read(region.base, &mut readback).unwrap();
            assert_eq!(readback[0], poison, "the overlay must hold the new byte");

            // A view built fresh from the same dump still sees the process's byte.
            let untouched = MinidumpMemory::new(loader.get_dump());
            let mut from_dump = [0u8; 1];
            untouched.read(region.base, &mut from_dump).unwrap();
            assert_eq!(
                from_dump[0], original,
                "the dump's own bytes must not have moved"
            );
        }

        /// A write to a page the dump never captured must fail, not invent one.
        ///
        /// `CowMemory` copies the whole page out of the base before writing, so
        /// there is nothing to copy and nothing to invent. That is the design;
        /// this is the check that it is still the behaviour, over a real dump's
        /// real absence rather than a fixture's.
        #[test]
        fn a_write_to_an_uncaptured_page_fails_rather_than_inventing_one() {
            let fixture = fixture();
            let loader = fixture.loader();
            let mut overlaid = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());

            for name in ["unoffered", "noaccess"] {
                let region = fixture.region(name);
                let error = overlaid
                    .write(region.base, &[0x5a])
                    .expect_err("writing an uncaptured page must fail");
                assert!(
                    matches!(error, EmulatorError::UnmappedMemory { .. }),
                    "{name}: expected UnmappedMemory, got {error:?}"
                );
                assert!(
                    overlaid.read(region.base, &mut [0u8; 1]).is_err(),
                    "{name}: the failed write must not have left a page behind"
                );
            }
        }

        /// The zero fill invents only what this dump really missed.
        ///
        /// `captured_ranges()` is the whole of what stops it writing zeroes over
        /// evidence, and here that list comes from a dump Windows wrote rather
        /// than from a fixture.
        #[test]
        fn the_zero_fill_invents_only_pages_this_dump_really_missed() {
            let fixture = fixture();
            let loader = fixture.loader();
            let captured = loader.captured_ranges();

            let memory = CowMemory::new(ProcessTrait::create_memory(&loader).unwrap());
            let mut engine = Engine::new_memory(EngineMode::Mode64, memory);
            let mut filler = ZeroPageFiller::new()
                .enabled(true)
                .captured_ranges_from(captured);

            // A page the dump never captured: invented, and recorded as invented.
            let unoffered = fixture.region("unoffered").base;
            assert_eq!(
                filler.fill_page(&mut engine, unoffered + 0x123, 8).unwrap(),
                FaultOutcome::Handled
            );
            let mut zeroes = [0xffu8; 8];
            engine.memory.read(unoffered + 0x123, &mut zeroes).unwrap();
            assert_eq!(zeroes, [0u8; 8]);
            assert_eq!(filler.synthesized_pages(), &[(unoffered, 0x1000)]);

            // A page the dump did capture: refused, and recorded as refused.
            let readwrite = fixture.region("readwrite").base;
            assert_eq!(
                filler.fill_page(&mut engine, readwrite, 8).unwrap(),
                FaultOutcome::Declined,
                "the fill must never shadow bytes the dump really holds"
            );
            assert_eq!(filler.declined_pages(), &[readwrite]);
            assert_eq!(
                filler.synthesized_pages(),
                &[(unoffered, 0x1000)],
                "a decline must not also record an invention"
            );
        }

        /// Every memory protection this host actually produces is one the
        /// translation recognises.
        ///
        /// An unrecognised value is denied *and* listed as a guess, which is the
        /// safe direction, but it is still a range of a real dump that reads
        /// back `PermissionDenied` for no reason the dump gave. The set of
        /// values worth understanding is not a list from the documentation: it
        /// is whatever Windows puts in `MEMORY_BASIC_INFORMATION::Protect` on a
        /// real process, which is what this sweep collects.
        #[test]
        fn every_protection_this_host_produces_is_one_the_translation_recognises() {
            let mut address = 0u64;
            let mut seen = std::collections::BTreeSet::new();
            // The user-mode half of the canonical address space. Free runs come
            // back as one region each, so this is a few thousand queries.
            while address < 0x0000_7fff_ffff_0000 {
                let mut info = win32::MemoryBasicInformation::default();
                // SAFETY: `VirtualQuery` reads page tables only; `address` is
                // never dereferenced.
                let written = unsafe {
                    win32::VirtualQuery(
                        address as *const u8,
                        &mut info,
                        size_of::<win32::MemoryBasicInformation>(),
                    )
                };
                if written != size_of::<win32::MemoryBasicInformation>() {
                    break;
                }
                if info.state == MEM_COMMIT {
                    seen.insert(info.protect);
                }
                let Some(next) = address.checked_add(info.region_size as u64) else {
                    break;
                };
                if next <= address {
                    break;
                }
                address = next;
            }

            assert!(
                seen.len() >= 4,
                "a Windows process has more than four distinct committed protections; saw \
                 {seen:x?}"
            );
            for protection in &seen {
                assert!(
                    protection_is_recognised(*protection),
                    "this host produced {protection:#x}, which the translation does not \
                     recognise: a real dump's range carrying it would be denied as a guess"
                );
            }
        }
    }

    // =======================================================================
    // The module list
    //
    // The reference is this process's own loader, asked twice around the dump so
    // that a DLL loading or unloading underneath is a skip rather than a
    // failure.
    // =======================================================================

    pub mod modules {
        use super::*;

        #[test]
        fn every_module_loaded_across_the_dump_is_in_it_at_the_hosts_base_and_size() {
            let fixture = fixture();
            let loader = fixture.loader();
            let listed = loader.list_modules();

            for host in &fixture.modules {
                let (_, base, size) = listed
                    .iter()
                    .find(|(name, _, _)| name.eq_ignore_ascii_case(&host.path))
                    .unwrap_or_else(|| {
                        panic!(
                            "the dump is missing {}, which the host reported both before and \
                             after the writer ran",
                            host.path
                        )
                    });
                assert_eq!(*base, host.base, "{}: base disagrees", host.path);
                assert_eq!(*size, host.size, "{}: size disagrees", host.path);
            }
        }

        /// `find_module_for_address` takes the *first* module that contains an
        /// address, which is only well defined because no two images overlap.
        /// The host is the authority on that too.
        #[test]
        fn no_two_of_this_hosts_images_overlap() {
            let fixture = fixture();
            let mut spans: Vec<(u64, u64)> = fixture
                .modules
                .iter()
                .map(|module| (module.base, module.base + module.size))
                .collect();
            spans.sort_unstable();
            for pair in spans.windows(2) {
                assert!(
                    pair[0].1 <= pair[1].0,
                    "this host has overlapping images {:#x?} and {:#x?}, so a first-match \
                     module lookup would be ambiguous",
                    pair[0],
                    pair[1]
                );
            }
        }

        #[test]
        fn find_module_for_address_agrees_with_the_host_inside_every_module() {
            let fixture = fixture();
            let loader = fixture.loader();

            for host in &fixture.modules {
                for probe in [
                    host.base,
                    host.base + host.size / 2,
                    host.base + host.size - 1,
                ] {
                    let rdex::ModuleHit { name, base, offset } = loader
                        .find_module_for_address(probe)
                        .unwrap_or_else(|| panic!("{probe:#x} is inside {}", host.path));
                    assert!(
                        name.eq_ignore_ascii_case(host.file_name()),
                        "{probe:#x}: got {name}, the host says {}",
                        host.file_name()
                    );
                    assert_eq!(base, host.base);
                    assert_eq!(offset, probe - host.base);
                }
            }
        }

        /// An address in no module must be reported as in no module.
        ///
        /// The chosen regions are `VirtualAlloc`'d private memory, which no image
        /// can claim; the host is asked to confirm that rather than it being
        /// assumed, because the whole point is a one-way check.
        #[test]
        fn an_address_in_no_module_is_reported_as_in_no_module() {
            let fixture = fixture();
            let loader = fixture.loader();

            for region in &fixture.regions {
                assert_ne!(
                    host_query(region.base).kind,
                    MEM_IMAGE,
                    "{}: MEM_IMAGE would make this address part of a module",
                    region.name
                );
                assert_eq!(
                    loader.find_module_for_address(region.base),
                    None,
                    "{}: private memory at {:#x} was attributed to a module",
                    region.name,
                    region.base
                );
            }
        }

        /// **The one-way check that matters.** A name this host's loader refuses
        /// must not resolve to a module in the dump.
        ///
        /// A loader that fails to find a module an analyst named costs a lookup.
        /// A loader that hands back *some other module's base* for a name that
        /// means nothing is the expensive one: every symbol, every offset and
        /// every conclusion downstream of it is about the wrong image, and
        /// nothing in the answer says so.
        ///
        /// The probe strings are derived from the host's own module list at run
        /// time — a directory component of a real path, a real file name with
        /// its first character bitten off, a real file name's extension — so
        /// this is not a list of names somebody guessed would be refused.
        /// `GetModuleHandleW` is asked immediately before *and* immediately
        /// after the loader, and a probe whose two host answers disagree is
        /// skipped, because a DLL can load or unload underneath.
        ///
        /// This found a defect; see the report.
        #[test]
        fn the_loader_never_resolves_a_module_name_the_host_refuses() {
            let fixture = fixture();
            let loader = fixture.loader();

            let mut probes: Vec<String> = Vec::new();
            for host in &fixture.modules {
                let file_name = host.file_name();
                // A real name with its first character removed: still a substring
                // of the path, still meaningless as a module name. Sliced by
                // `char_indices` rather than by byte, so a non-ASCII module name
                // on somebody's machine makes this a check rather than a panic.
                if file_name.chars().count() > 4
                    && let Some((split, _)) = file_name.char_indices().nth(1)
                {
                    probes.push(file_name[split..].to_string());
                }
                // A directory the path passes through.
                if let Some((directory, _)) = host.path.rsplit_once(['/', '\\'])
                    && let Some((_, leaf)) = directory.rsplit_once(['/', '\\'])
                {
                    probes.push(leaf.to_string());
                }
                // The extension on its own.
                if let Some((_, extension)) = file_name.rsplit_once('.') {
                    probes.push(extension.to_string());
                }
            }
            probes.sort();
            probes.dedup();

            let mut refused_by_host = 0;
            for probe in &probes {
                if probe.is_empty() {
                    continue;
                }
                let name = wide(probe);
                // SAFETY: a NUL-terminated name; the returned handle is only
                // compared, never dereferenced.
                let before = unsafe { win32::GetModuleHandleW(name.as_ptr()) } as u64;
                let ours = MinidumpLoader::get_module_base_address(&loader, probe);
                // SAFETY: as above.
                let after = unsafe { win32::GetModuleHandleW(name.as_ptr()) } as u64;
                if before != after {
                    continue; // a module moved underneath the comparison
                }
                if before != 0 {
                    continue; // the host resolves it; the other test covers that
                }
                refused_by_host += 1;
                assert_eq!(
                    ours, None,
                    "GetModuleHandleW({probe:?}) is NULL on this host, but the dump's loader \
                     answered {ours:x?} — a name that means nothing resolved to a real module"
                );
            }
            assert!(
                refused_by_host >= 3,
                "only {refused_by_host} probes were refused by the host, so this checked \
                 almost nothing"
            );
        }

        /// The names the host *does* resolve must resolve to the same module,
        /// which is the other half of the sweep above: a rule tightened until it
        /// answers nothing would satisfy that one on its own.
        #[test]
        fn a_name_the_host_resolves_resolves_to_the_same_module() {
            let fixture = fixture();
            let loader = fixture.loader();

            let mut checked = 0;
            for host in &fixture.modules {
                let file_name = host.file_name();
                let upper = file_name.to_ascii_uppercase();
                let stem = file_name.strip_suffix(".dll").unwrap_or(file_name);
                for probe in [file_name, stem, upper.as_str(), host.path.as_str()] {
                    let name = wide(probe);
                    // SAFETY: a NUL-terminated name; the handle is only compared.
                    let before = unsafe { win32::GetModuleHandleW(name.as_ptr()) } as u64;
                    let ours = MinidumpLoader::get_module_base_address(&loader, probe);
                    // SAFETY: as above.
                    let after = unsafe { win32::GetModuleHandleW(name.as_ptr()) } as u64;
                    if before != after || before == 0 {
                        continue;
                    }
                    checked += 1;
                    assert_eq!(
                        ours,
                        Some(before),
                        "{probe:?}: the host resolves it to {before:#x}"
                    );
                }
            }
            assert!(checked >= 5, "only {checked} resolvable names were reached");
        }
    }

    // =======================================================================
    // Dumps that are damaged
    //
    // A dump is a file from elsewhere. Rule 5: refuse rather than guess, and
    // name what was wrong.
    // =======================================================================

    pub mod malformed {
        use super::*;

        /// A copy of the good dump, cut short, deleted when the test ends.
        struct Damaged {
            path: PathBuf,
        }

        impl Damaged {
            fn truncated(tag: &str, keep: usize) -> Self {
                let fixture = fixture();
                let bytes = std::fs::read(&fixture.dump_with_info).unwrap();
                let path = fixture.dir.join(format!("damaged-{tag}.dmp"));
                std::fs::write(&path, &bytes[..keep.min(bytes.len())]).unwrap();
                Damaged { path }
            }

            fn with_bytes(tag: &str, bytes: &[u8]) -> Self {
                let path = fixture().dir.join(format!("damaged-{tag}.dmp"));
                std::fs::write(&path, bytes).unwrap();
                Damaged { path }
            }

            fn len(&self) -> usize {
                std::fs::metadata(&self.path).unwrap().len() as usize
            }
        }

        impl Drop for Damaged {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
            }
        }

        #[test]
        fn a_path_that_does_not_exist_is_refused_naming_it() {
            let path = fixture().dir.join("no-such-dump.dmp");
            let text = match MinidumpLoader::load(&path) {
                Ok(_) => panic!("{path:?} does not exist, so loading it must fail"),
                Err(error) => error.to_string(),
            };
            assert!(
                text.contains("no-such-dump.dmp"),
                "the refusal must name the file it could not read: {text}"
            );
        }

        #[test]
        fn a_file_that_is_not_a_minidump_is_refused() {
            let damaged = Damaged::with_bytes("junk", &vec![0xabu8; 8192]);
            assert!(
                MinidumpLoader::load(&damaged.path).is_err(),
                "a file with no minidump header must be refused"
            );
        }

        /// The `minidump` crate already refuses a file cut before its stream
        /// directory is complete. Recorded so that the case below is understood
        /// as the one the crate does *not* catch on its own.
        #[test]
        fn a_dump_cut_before_its_directory_is_refused_by_the_parser() {
            for keep in [0usize, 16, 32, 64, 128] {
                let damaged = Damaged::truncated(&format!("header-{keep}"), keep);
                assert!(
                    MinidumpLoader::load(&damaged.path).is_err(),
                    "a {keep}-byte file cannot carry a stream directory"
                );
            }
        }

        /// **A dump whose streams run past the end of the file must be refused,
        /// not reported as a dump that happens to contain nothing.**
        ///
        /// This is the dangerous direction in its purest form. The header and
        /// the stream directory of a real minidump fit in the first few hundred
        /// bytes, so a file cut anywhere after them still parses: the loader
        /// gets a `Minidump`, asks for the module list, is told the stream
        /// cannot be read, and — before this was fixed — turned that into an
        /// empty `Vec`. The caller then saw a dump with no modules, no threads
        /// and no captured ranges, which is indistinguishable from a legitimate
        /// dump of a process that had none.
        ///
        /// The last of those is the worst: `captured_ranges()` returning empty
        /// is exactly what `ZeroPageFiller` reads as "nothing is captured,
        /// invent freely", so a truncated dump plus `enable_zero_fill` invents
        /// the entire address space as zeroes and reports nothing amiss.
        ///
        /// The cuts are spread across the whole file rather than taken at one
        /// point, because which stream is lost depends on where the writer put
        /// it.
        #[test]
        fn a_dump_truncated_into_its_streams_is_refused_rather_than_reported_empty() {
            let full = std::fs::metadata(&fixture().dump_with_info).unwrap().len() as usize;
            assert!(full > 0x4000, "the fixture dump is bigger than this");

            for (index, keep) in [
                256usize,
                1024,
                4096,
                full / 4,
                full / 2,
                full * 3 / 4,
                full - 1,
            ]
            .into_iter()
            .enumerate()
            {
                let damaged = Damaged::truncated(&format!("streams-{index}"), keep);
                assert_eq!(damaged.len(), keep, "the cut must have taken effect");

                let error = MinidumpLoader::load(&damaged.path)
                    .err()
                    .unwrap_or_else(|| {
                        panic!(
                            "a dump cut to {keep} of {full} bytes was accepted; a loader that \
                         answers for streams the file does not contain reports an empty \
                         module list and empty captured ranges, and empty captured ranges is \
                         what the zero fill reads as 'invent freely'"
                        )
                    });
                let text = error.to_string();
                assert!(
                    text.contains("truncated"),
                    "the refusal must say the file is short, not merely fail: {text}"
                );
            }
        }

        /// The good dumps must survive the check the truncated ones fail, or the
        /// case above would pass by refusing everything.
        #[test]
        fn the_untruncated_dumps_still_load() {
            let fixture = fixture();
            for path in [&fixture.dump_with_info, &fixture.dump_without_info] {
                let loader = MinidumpLoader::load(path)
                    .unwrap_or_else(|error| panic!("{path:?} must load: {error}"));
                assert!(!loader.get_modules().is_empty());
                assert!(!loader.thread_ids().is_empty());
                assert!(!loader.captured_ranges().is_empty());
            }
        }

        /// A dump whose file is *complete* but whose module-list stream cannot be
        /// parsed must be refused too — the loader used to answer `Vec::new()`
        /// for it, which reads as "this process had no modules".
        ///
        /// The corruption is made by overwriting the module count with a value
        /// the stream is far too small to hold, so every byte is present and only
        /// the structure is wrong. The offset is found by walking the dump's own
        /// stream directory rather than assumed.
        #[test]
        fn a_module_list_that_cannot_be_parsed_is_refused_not_reported_empty() {
            let mut bytes = std::fs::read(&fixture().dump_with_info).unwrap();

            let stream_count = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            let directory_rva = u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize;
            /// `ModuleListStream`.
            const MODULE_LIST_STREAM: u32 = 4;
            let mut patched = false;
            for index in 0..stream_count {
                let entry = directory_rva + index * 12;
                let stream_type = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap());
                if stream_type != MODULE_LIST_STREAM {
                    continue;
                }
                let rva =
                    u32::from_le_bytes(bytes[entry + 8..entry + 12].try_into().unwrap()) as usize;
                // `MINIDUMP_MODULE_LIST` begins with `NumberOfModules`.
                bytes[rva..rva + 4].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
                patched = true;
                break;
            }
            assert!(patched, "the fixture dump has a module list stream");

            let damaged = Damaged::with_bytes("module-count", &bytes);
            let text = match MinidumpLoader::load(&damaged.path) {
                Ok(loader) => panic!(
                    "a dump whose module-list stream cannot be parsed loaded, reporting {} \
                     modules — which a caller cannot tell from a process that had none",
                    loader.get_modules().len()
                ),
                Err(error) => error.to_string(),
            };
            assert!(
                text.contains("module"),
                "the refusal must name the stream that failed: {text}"
            );
        }
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift:
// if a comparison module's `#[cfg]` stops matching it, the path named here
// does not resolve and the build says which one by name.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
