//! Hardening wave 4, task 3: the `RtlLookupFunctionEntry` shim against the
//! host's own `RtlLookupFunctionEntry`, address for address, on the same four
//! `System32` DLLs the PE oracles compare.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference on the other side of this comparison is the host machine
//! layer — Windows' loader and its unwinder — and what is being compared is a
//! shim in `rdex/src/winapi/unwind.rs` and the guest-memory `.pdata` reader
//! under it. A red case in this file is a **shim / PE reader** defect;
//! `docs/CLAIMS.md` draws the line. The only instructions executed are the
//! five of a forwarding thunk.
//!
//! # Why this exists
//!
//! Wave 3 proved `rdex::pe_exception` reads the table the host unwinds with
//! (`pe_exception_host_oracle.rs`, 15,543 entries) and searches it the way the
//! host does. Nothing in the guest could *call* that: there was no
//! `RtlLookupFunctionEntry` import, so `__C_specific_handler`, every
//! `RtlUnwindEx`-based prologue and every "who called me" trick failed at the
//! import. This file is the shim's oracle, and the shim is called **the way
//! dumped code calls it** — through its trampoline, under the emulator, with
//! the `ImageBase` out-parameter in guest memory — not by calling the Rust
//! handler directly.
//!
//! # What is compared, and against what
//!
//! For each reference module, loaded on the host with `LoadLibraryW` (really
//! mapped, so the host's `RtlLookupFunctionEntry` finds it through the
//! loader's inverted function table) **and** opened as a [`PeProcess`] for the
//! guest, for every 64th `.pdata` entry's `begin`, `begin + 1` and `end - 1`,
//! plus one address in a gap between two entries and one in the headers
//! (RVA 0): the host's `RtlLookupFunctionEntry(ControlPc, &ImageBase, NULL)`
//! against the shim's, and the comparison is
//!
//! - null-ness — an address that has an entry on the host has one under the
//!   shim, and one that has none has none;
//! - **the entry** — the twelve bytes at the guest address the shim returned,
//!   read out of the emulator's memory, are the twelve bytes at the pointer
//!   the host returned; and the two sit at the same **RVA** of their image;
//! - **`*ImageBase`** — written on both sides to the base of the image the
//!   address is in, **whether or not an entry was found**: the host writes it
//!   on the gap and headers probes too, measured, because it finds the module
//!   before it searches the table. Both slots carry a sentinel before every
//!   call, so "left alone" is observable, and it is what both sides do for an
//!   address in no module at all (the separate case below).
//!
//! # RVAs, not VAs — and which base is which
//!
//! The host's copy of a module is where the loader put it, which with ASLR
//! is not its preferred base. [`PeProcess::open`] maps the same file at its
//! **preferred** base — `0x1_8000_0000` for all four of these — so the two
//! images sit at different addresses by construction, and every value that
//! is an address is compared as an offset from its own image: the probe is
//! handed to each side as *its* base plus the RVA, and the returned entry
//! address is compared as returned-minus-base. The printout names both
//! bases. Mapping the guest copy at the host's base would make the VAs
//! equal and the comparison look stronger, but a system DLL's host base can
//! land inside the synthetic TEB/PEB bands, which `PeProcess::from_bytes_at`
//! rightly refuses; the RVA comparison loses nothing, because `.pdata`
//! carries RVAs and the shim's one absolute computation — base plus directory
//! RVA plus index times twelve — is exactly what the offset checks.
//!
//! # `RUNTIME_FUNCTION_INDIRECT`
//!
//! The host's one rule beyond the binary search: an entry whose
//! `UnwindInfoAddress` has bit 0 set names, minus the bit, the
//! `RUNTIME_FUNCTION` the unwinder should use instead, and
//! `RtlLookupFunctionEntry` returns *that* one. The shim follows the same
//! rule, and since the twelve bytes at the returned address are compared
//! rather than the table entry, a shim that returned the table entry for an
//! indirect one would be red here. The printout counts how many probes took
//! that path; zero on a sample with no indirect entries is a measurement.
//!
//! # Host requirements
//!
//! **Windows on x86-64.** `RDEX_REQUIRE_UNWIND_ORACLE=1` turns the skip into
//! a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that.
//! `tests/` is a separate crate and is deliberately exempt: asking the host's
//! own unwinder for its answers is the entire point.

mod host_files;
#[cfg(all(windows, target_arch = "x86_64"))]
mod host_span;
mod unwind_fixture;

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var("RDEX_REQUIRE_UNWIND_ORACLE").as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], taking both inputs as
/// arguments so the strict-mode panic can be exercised on a host that genuinely
/// is Windows. Same shape as `RDEX_REQUIRE_PE_EXCEPTION_ORACLE`'s.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "RDEX_REQUIRE_UNWIND_ORACLE=1 but this host is not Windows on x86-64: the RtlLookupFunctionEntry comparisons in this test did not run, so it verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its own RtlLookupFunctionEntry cannot be the reference for the shim"
    );
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(
        ORACLE_SKIPPED.load(Ordering::Relaxed) > before,
        "a strict-mode skip must still be counted before it panics"
    );
}

#[test]
fn lenient_mode_skips_quietly() {
    assert!(!oracle_check(false, false));
}

#[test]
fn a_windows_host_short_circuits_before_the_strict_check() {
    assert!(oracle_check(true, true));
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_unwind_oracle_needs_a_windows_x86_64_host() {
    assert!(
        !host_can_run_the_oracle(),
        "this build is not Windows on x86-64, so the gate must refuse"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Nothing reads this. It is what ties this module's `#[cfg]` to the
    /// gate that claims these comparisons are running: the `const _` at the
    /// end of the file names this path under the gate's own condition, so a
    /// host the gate says can run the oracle whose comparisons are nonetheless
    /// not compiled is a named build error rather than a binary that reports
    /// `ok` having compared nothing.
    pub(super) const COMPILED: () = ();

    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use rdex::{
        ArgumentType, FunctionExecutor, PeProcess, PeRuntimeFunction, read_pe_exception_directory,
    };
    use remu64::Permission;
    use remu64::memory::MemoryTrait as _;

    /// The modules compared, as `(path, module name)`.
    ///
    /// Mirrors `pe_exception_host_oracle.rs::REFERENCE_MODULES` entry for
    /// entry — the same four images whose tables that oracle proved are the
    /// host's — so that `structure_census.rs::PE_SAMPLE`, the union of every
    /// PE oracle's list, does not change when this oracle is added. Loaded
    /// with plain `LoadLibraryW` and never freed, for the reason that file
    /// gives: `RtlLookupFunctionEntry` finds a module through the loader's
    /// inverted function table, which only a real load enters it into.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];

    /// Every `PROBE_STRIDE`th entry is probed at three addresses.
    const PROBE_STRIDE: usize = 64;

    /// `RUNTIME_FUNCTION_INDIRECT`, bit 0 of `UnwindInfoAddress`.
    const RUNTIME_FUNCTION_INDIRECT: u32 = 1;

    /// `sizeof(RUNTIME_FUNCTION)`.
    const ENTRY_BYTES: usize = 12;

    /// Where the forwarding thunk is assembled and mapped. Clear of the
    /// preferred base every reference module declares (`0x1_8000_0000`) and
    /// of every band the x64 layout reserves.
    const CODE: u64 = 0x2_0000_0000;
    /// The guest `DWORD64` the shim writes `*ImageBase` into.
    const IMAGE_BASE_SLOT: u64 = 0x2_0001_0000;

    /// A value neither side could produce as an image base, written into the
    /// out-parameter before every call on both sides. Without it "the call
    /// left `*ImageBase` alone" and "the call wrote something" are the same
    /// observation — and on a miss, the host leaves it alone.
    const IMAGE_BASE_SENTINEL: u64 = 0xD00D_D00D_D00D_D00D;

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const core::ffi::c_void;
            pub fn GetLastError() -> u32;
        }

        /// `PRUNTIME_FUNCTION RtlLookupFunctionEntry(DWORD64 ControlPc, PDWORD64 ImageBase, PUNWIND_HISTORY_TABLE HistoryTable)`.
        pub type RtlLookupFunctionEntry =
            unsafe extern "system" fn(u64, *mut u64, *mut core::ffi::c_void) -> *const u8;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `LoadLibraryW(name)`: the host's really-mapped module. Never freed —
    /// see [`REFERENCE_MODULES`].
    fn host_module(name: &str) -> u64 {
        // SAFETY: `wide` NUL-terminates; the handle is a module handle that
        // this file deliberately never releases.
        let handle = unsafe { win32::LoadLibraryW(wide(name).as_ptr()) };
        assert!(
            !handle.is_null(),
            "this host cannot load `{name}` (GetLastError = {}), so it cannot be a reference module",
            // SAFETY: reading the calling thread's last error.
            unsafe { win32::GetLastError() }
        );
        handle as u64
    }

    /// The genuine function, out of `ntdll` — `kernel32`'s export is a
    /// forwarder to it, and the shim is registered under the one name both
    /// DLLs export.
    fn rtl_lookup_function_entry() -> win32::RtlLookupFunctionEntry {
        let module = host_module("ntdll.dll");
        // SAFETY: the module handle is live and the name is NUL-terminated.
        let address = unsafe {
            win32::GetProcAddress(
                module as win32::Handle,
                c"RtlLookupFunctionEntry".as_ptr() as *const u8,
            )
        };
        assert!(
            !address.is_null(),
            "this host's ntdll does not export RtlLookupFunctionEntry, which every x64 Windows does"
        );
        // SAFETY: the export has the documented signature the type spells.
        unsafe {
            std::mem::transmute::<*const core::ffi::c_void, win32::RtlLookupFunctionEntry>(address)
        }
    }

    /// The `RUNTIME_FUNCTION` at `address` in the host's mapped image.
    fn host_entry_at(address: *const u8) -> PeRuntimeFunction {
        // SAFETY: `address` was handed out by the host's unwinder as a pointer
        // into a module that is mapped for the life of this process.
        let bytes = unsafe { std::slice::from_raw_parts(address, ENTRY_BYTES) };
        let field = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        PeRuntimeFunction {
            begin: field(0),
            end: field(4),
            unwind_info: field(8),
        }
    }

    /// What one side answered for a probe: the entry, its RVA in the image
    /// it is in, and what `*ImageBase` held after the call.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Answer {
        /// `None` for a null return.
        entry: Option<(u32, PeRuntimeFunction)>,
        /// `*ImageBase` after the call — the sentinel if the call left it
        /// alone.
        image_base: u64,
    }

    /// `RtlLookupFunctionEntry(base + rva)` on the host.
    fn host_lookup(lookup: win32::RtlLookupFunctionEntry, base: u64, rva: u32) -> Answer {
        let mut image_base = IMAGE_BASE_SENTINEL;
        // SAFETY: the address is inside a module mapped for the life of this
        // process, and a null history table is the documented "none".
        let entry = unsafe {
            lookup(
                base + u64::from(rva),
                &mut image_base,
                core::ptr::null_mut(),
            )
        };
        let entry = (!entry.is_null()).then(|| {
            let at = entry as u64;
            assert!(
                at >= base,
                "the host returned {at:#x} for RVA {rva:#x} of the image at {base:#x}, which is below the image"
            );
            (
                u32::try_from(at - base).expect("a RUNTIME_FUNCTION sits inside its image"),
                host_entry_at(entry),
            )
        });
        Answer { entry, image_base }
    }

    /// The guest side of one module: the file opened as a process at its
    /// preferred base, an executor with the Windows environment installed,
    /// and the thunk that calls the shim's trampoline.
    struct Guest {
        executor: FunctionExecutor<'static>,
        base: u64,
    }

    impl Guest {
        fn open(path: &str, module: &str) -> Self {
            let process = PeProcess::open(path).unwrap_or_else(|error| {
                panic!("`{path}` is a shipped system DLL and PeProcess::open refused it: {error:#}")
            });
            // The process outlives every executor over it; the leak is one
            // image per module per test, in a test binary.
            let process: &'static PeProcess = Box::leak(Box::new(process));
            let base = process.base();
            let mut executor = FunctionExecutor::new(process)
                .unwrap_or_else(|error| panic!("`{module}`: FunctionExecutor::new: {error:#}"));
            executor
                .install_windows_environment()
                .unwrap_or_else(|error| {
                    panic!("`{module}`: install_windows_environment: {error:#}")
                });
            let memory = &mut executor.vm_context.engine.memory;
            memory.map(CODE, 0x1000, Permission::ALL).unwrap();
            memory
                .map(
                    IMAGE_BASE_SLOT,
                    0x1000,
                    Permission::READ | Permission::WRITE,
                )
                .unwrap();

            let target = executor
                .windows_environment()
                .expect("install_windows_environment has run")
                .trampoline("RtlLookupFunctionEntry")
                .unwrap_or_else(|| {
                    panic!(
                        "`RtlLookupFunctionEntry` should be registered by default; a guest that unwinds has nothing to call"
                    )
                });
            let body = forwarding_thunk(target);
            executor
                .vm_context
                .engine
                .memory
                .write(CODE, &body)
                .unwrap();
            Guest { executor, base }
        }

        /// The shim, called as compiled guest code would call the import:
        /// `RtlLookupFunctionEntry(base + rva, &slot, NULL)`, with the slot in
        /// guest memory holding the sentinel on entry.
        fn lookup(&mut self, rva: u32) -> Answer {
            self.lookup_at(self.base + u64::from(rva))
        }

        /// [`lookup`](Self::lookup) with an absolute `ControlPc`, for the one
        /// probe that is not an RVA of the image.
        fn lookup_at(&mut self, control_pc: u64) -> Answer {
            let rva = control_pc.wrapping_sub(self.base);
            let memory = &mut self.executor.vm_context.engine.memory;
            memory
                .write_u64(IMAGE_BASE_SLOT, IMAGE_BASE_SENTINEL)
                .unwrap();
            self.executor
                .execute_function(
                    CODE,
                    vec![
                        ArgumentType::Integer(control_pc),
                        ArgumentType::Pointer(IMAGE_BASE_SLOT),
                        ArgumentType::Pointer(0),
                    ],
                )
                .unwrap_or_else(|error| {
                    panic!("the RtlLookupFunctionEntry shim failed for {control_pc:#x}: {error}")
                });
            let returned = self.executor.get_return_value();
            let memory = &self.executor.vm_context.engine.memory;
            let image_base = memory.read_u64(IMAGE_BASE_SLOT).unwrap();
            let entry = (returned != 0).then(|| {
                assert!(
                    returned >= self.base,
                    "the shim returned {returned:#x} for RVA {rva:#x} of the image at {:#x}, which is below the image",
                    self.base
                );
                let mut bytes = [0u8; ENTRY_BYTES];
                memory.read(returned, &mut bytes).unwrap_or_else(|error| {
                    panic!(
                        "the shim returned {returned:#x} for RVA {rva:#x}, and the emulator cannot read a RUNTIME_FUNCTION there: {error}"
                    )
                });
                let field = |at: usize| {
                    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
                };
                (
                    u32::try_from(returned - self.base)
                        .expect("a RUNTIME_FUNCTION sits inside its image"),
                    PeRuntimeFunction {
                        begin: field(0),
                        end: field(4),
                        unwind_info: field(8),
                    },
                )
            });
            Answer { entry, image_base }
        }
    }

    fn assemble(build: impl FnOnce(&mut CodeAssembler) -> Result<(), IcedError>) -> Vec<u8> {
        let mut assembler = CodeAssembler::new(64).unwrap();
        build(&mut assembler).unwrap();
        assembler.assemble(CODE).unwrap()
    }

    /// A body that forwards its own three arguments straight to `target` and
    /// returns what it returned — the same thunk `winapi_host_oracle.rs`
    /// drives every shim through.
    fn forwarding_thunk(target: u64) -> Vec<u8> {
        assemble(|a| {
            a.sub(rsp, 0x28)?;
            a.mov(rax, target)?;
            a.call(rax)?;
            a.add(rsp, 0x28)?;
            a.ret()
        })
    }

    /// The file's table, which is what both sides are being asked about, and
    /// the probes chosen from it.
    fn file_table(path: &str) -> Vec<PeRuntimeFunction> {
        let file = crate::host_files::read_or_panic(path);
        let image = rdex::PeImage::load(&file).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped system DLL and this loader refused it: {error:#}")
        });
        let table = read_pe_exception_directory(&image).unwrap_or_else(|error| {
            panic!("`{path}` is a shipped x64 system DLL and its exception directory was refused: {error:#}")
        });
        assert!(
            table.len() >= 64,
            "`{path}` has {} RUNTIME_FUNCTION entries; the sample was chosen for images with thousands",
            table.len()
        );
        table
    }

    /// What one probe is for, so a failure names it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Probe {
        Begin,
        BeginPlusOne,
        EndMinusOne,
        Gap,
        Headers,
    }

    /// The miss the module probes cannot make: an address that is in **no
    /// module** on either side. On the host, a local on this thread's stack;
    /// in the guest, the thunk's own page, which is mapped and in no module
    /// of the environment. The two are different addresses by necessity, so
    /// what is compared is the treatment — `NULL`, and whether `*ImageBase`
    /// is touched — and not a value.
    #[test]
    fn an_address_in_no_module_is_a_null_on_both_sides() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let lookup = rtl_lookup_function_entry();
        let (path, module) = REFERENCE_MODULES[0];
        let mut guest = Guest::open(path, module);

        let local = 0u64;
        let stack = std::ptr::addr_of!(local) as u64;
        let mut host_image_base = IMAGE_BASE_SENTINEL;
        // SAFETY: a stack address is a valid `ControlPc` to ask about — the
        // function only searches for it — and the out-pointer is a live local.
        let host = unsafe { lookup(stack, &mut host_image_base, core::ptr::null_mut()) };
        assert!(
            host.is_null(),
            "the host found a RUNTIME_FUNCTION for a stack address ({stack:#x}); the stack is in no module"
        );

        // The guest's probe is the thunk page, which is no RVA of the image.
        let ours = guest.lookup_at(CODE);
        assert!(
            ours.entry.is_none(),
            "the shim found {:?} for {CODE:#x}, which is in no module of the environment",
            ours.entry
        );
        assert_eq!(
            ours.image_base, host_image_base,
            "for an address in no module the host left *ImageBase at {host_image_base:#x} (the sentinel is {IMAGE_BASE_SENTINEL:#x}); the shim left {:#x}",
            ours.image_base
        );
        eprintln!(
            "unwind oracle (no module): both sides answer NULL; the host {} *ImageBase",
            if host_image_base == IMAGE_BASE_SENTINEL {
                "leaves"
            } else {
                "writes"
            }
        );
    }

    /// The probes for one module: three per sampled entry, one gap, one in
    /// the headers.
    fn probes(table: &[PeRuntimeFunction]) -> Vec<(Probe, u32)> {
        let mut out = Vec::new();
        for index in (0..table.len()).step_by(PROBE_STRIDE) {
            let entry = table[index];
            if entry.begin >= entry.end {
                continue;
            }
            out.push((Probe::Begin, entry.begin));
            if entry.begin + 1 < entry.end {
                out.push((Probe::BeginPlusOne, entry.begin + 1));
            }
            out.push((Probe::EndMinusOne, entry.end - 1));
        }
        // The first entry whose end is strictly before the next entry's begin:
        // its `end` is an address inside the module that no entry covers.
        let gap = (1..table.len())
            .find(|&index| table[index - 1].end < table[index].begin)
            .map(|index| table[index - 1].end)
            .unwrap_or_else(|| panic!("no gap between any two of {} entries", table.len()));
        out.push((Probe::Gap, gap));
        out.push((Probe::Headers, 0));
        out
    }

    /// The shim and the host give the same answer at every probe of every
    /// reference module: the same null-ness, the same `RUNTIME_FUNCTION` at
    /// the same RVA, and the same `*ImageBase` treatment.
    #[test]
    fn the_shim_and_the_host_find_the_same_runtime_function_for_every_probe() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let lookup = rtl_lookup_function_entry();
        let mut hits = 0usize;
        let mut misses = 0usize;
        let mut indirect = 0usize;
        let mut modules = 0usize;
        let mut bases = Vec::new();

        for (path, module) in REFERENCE_MODULES {
            let table = file_table(path);
            let host_base = host_module(module);
            let mut guest = Guest::open(path, module);
            bases.push(format!(
                "{module}: host {host_base:#x}, guest {:#x}",
                guest.base
            ));

            for (probe, rva) in probes(&table) {
                let host = host_lookup(lookup, host_base, rva);
                let ours = guest.lookup(rva);

                match (host.entry, ours.entry) {
                    (Some((host_rva, host_entry)), Some((our_rva, our_entry))) => {
                        assert_eq!(
                            our_entry, host_entry,
                            "`{module}` RVA {rva:#x} ({probe:?}): the shim's RUNTIME_FUNCTION is {our_entry:?}, the host's is {host_entry:?}"
                        );
                        assert_eq!(
                            our_rva, host_rva,
                            "`{module}` RVA {rva:#x} ({probe:?}): the shim returned the entry at RVA {our_rva:#x} of its image, the host at RVA {host_rva:#x} of its — the same twelve bytes at a different place is a copy, not the table"
                        );
                        assert_eq!(
                            host.image_base, host_base,
                            "`{module}` RVA {rva:#x} ({probe:?}): the host wrote {:#x} to *ImageBase, not the module's base {host_base:#x}",
                            host.image_base
                        );
                        assert_eq!(
                            ours.image_base, guest.base,
                            "`{module}` RVA {rva:#x} ({probe:?}): the host wrote its module base to *ImageBase; the shim left {:#x} there, not the guest image's base {:#x}",
                            ours.image_base, guest.base
                        );
                        // The returned entry is never itself indirect — both
                        // sides resolved it — so the count is over the *table*
                        // entry the probe landed in, which says whether the
                        // redirection path ran at all.
                        if rdex::lookup_runtime_function(&table, rva)
                            .is_some_and(|entry| entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0)
                        {
                            indirect += 1;
                        }
                        hits += 1;
                    }
                    (None, None) => {
                        // Measured, not assumed: for an address inside a
                        // module but inside no entry the host writes
                        // `*ImageBase` and *then* answers `NULL` — it found
                        // the module before it searched the table. The brief
                        // for this shim said "untouched"; the host says
                        // otherwise, and the host is the reference.
                        assert_eq!(
                            host.image_base, host_base,
                            "`{module}` RVA {rva:#x} ({probe:?}): the host found no entry and left *ImageBase at {:#x}, not the module's base — this host's RtlLookupFunctionEntry no longer writes the base on an in-module miss, and the shim models the version that did",
                            host.image_base
                        );
                        assert_eq!(
                            ours.image_base, guest.base,
                            "`{module}` RVA {rva:#x} ({probe:?}): the host found no entry and still wrote the module's base to *ImageBase; the shim left {:#x}, not the guest image's base {:#x}",
                            ours.image_base, guest.base
                        );
                        misses += 1;
                    }
                    (Some((_, host_entry)), None) => panic!(
                        "`{module}` RVA {rva:#x} ({probe:?}): the host finds {host_entry:?} and the shim returns NULL — a guest told this is a leaf function unwinds past its own frame"
                    ),
                    (None, Some((_, our_entry))) => panic!(
                        "`{module}` RVA {rva:#x} ({probe:?}): the host finds no entry and the shim returns {our_entry:?}"
                    ),
                }
            }
            modules += 1;
        }

        assert_eq!(modules, REFERENCE_MODULES.len());
        // A sanity floor, not a measurement: it refuses a run that compared
        // next to nothing. Two misses per module by construction (the gap and
        // the headers); the hits are three per sampled entry.
        assert!(
            hits >= 3 * REFERENCE_MODULES.len() && misses >= 2 * REFERENCE_MODULES.len(),
            "{hits} hits and {misses} misses across {modules} modules is too few to have compared anything"
        );
        eprintln!(
            "unwind oracle: {hits} probes with an entry and {misses} without agreed with the host's RtlLookupFunctionEntry across {modules} modules (RVAs compared, since the bases differ: {}); {indirect} sampled table entries were RUNTIME_FUNCTION_INDIRECT and were compared through the redirection",
            bases.join("; ")
        );
    }

    /// The cache is per module, not per environment: a second module looked
    /// up through the same environment gets its own table.
    ///
    /// Two of the reference modules are mapped into one guest at two bases,
    /// and the entry the shim returns for each must be the entry *its own*
    /// `.pdata` holds. A cache keyed on anything but the base — or a first
    /// table reused for every later module — answers the second module out
    /// of the first's table, and the twelve bytes at the returned address
    /// then belong to the wrong image.
    #[test]
    fn a_second_module_in_the_same_environment_is_answered_from_its_own_table() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (first_path, first_name) = REFERENCE_MODULES[0];
        let (second_path, second_name) = REFERENCE_MODULES[1];
        let lookup = rtl_lookup_function_entry();

        // One guest, two images: the first at its preferred base, the second
        // relocated above it, and both in the environment's module list.
        let first = crate::host_files::read_or_panic(first_path);
        let second = crate::host_files::read_or_panic(second_path);
        let first_process = PeProcess::from_bytes(first_name, &first).unwrap();
        let first_base = first_process.base();
        let second_base = 0x1_9000_0000u64;
        let second_image = rdex::PeImage::load_at(&second, second_base).unwrap();
        let first_process: &'static PeProcess = Box::leak(Box::new(first_process));
        let mut executor = FunctionExecutor::new(first_process).unwrap();
        second_image
            .map_into(&mut executor.vm_context.engine.memory)
            .unwrap();
        executor.install_windows_environment().unwrap();
        {
            let state = executor.windows_environment().unwrap().state_mut();
            state.modules.push(rdex::ModuleInfo {
                name: second_name.to_string(),
                base_address: second_base,
                size: second_image.size_of_image(),
                path: None,
            });
        }
        let memory = &mut executor.vm_context.engine.memory;
        memory.map(CODE, 0x1000, Permission::ALL).unwrap();
        memory
            .map(
                IMAGE_BASE_SLOT,
                0x1000,
                Permission::READ | Permission::WRITE,
            )
            .unwrap();
        let target = executor
            .windows_environment()
            .unwrap()
            .trampoline("RtlLookupFunctionEntry")
            .expect("registered by default");
        let body = forwarding_thunk(target);
        executor
            .vm_context
            .engine
            .memory
            .write(CODE, &body)
            .unwrap();
        let mut guest = Guest {
            executor,
            base: first_base,
        };

        let first_table = file_table(first_path);
        let second_table = file_table(second_path);
        let first_host = host_module(first_name);
        let second_host = host_module(second_name);

        let mut compared = 0usize;
        for (table, guest_base, host_base, name) in [
            (&first_table, first_base, first_host, first_name),
            (&second_table, second_base, second_host, second_name),
            // And the first again *after* the second, so a cache that keeps
            // only the most recent table is caught as well as one that keeps
            // only the first.
            (&first_table, first_base, first_host, first_name),
        ] {
            for (probe, rva) in probes(table) {
                let host = host_lookup(lookup, host_base, rva);
                guest.base = guest_base;
                let ours = guest.lookup(rva);
                assert_eq!(
                    ours.entry.map(|(_, entry)| entry),
                    host.entry.map(|(_, entry)| entry),
                    "`{name}` at {guest_base:#x}, RVA {rva:#x} ({probe:?}): the shim and the host disagree"
                );
                assert_eq!(
                    ours.entry.map(|(rva, _)| rva),
                    host.entry.map(|(rva, _)| rva),
                    "`{name}` at {guest_base:#x}, RVA {rva:#x} ({probe:?}): the entry is at a different RVA of its image"
                );
                // Hit or in-module miss alike: the host writes *ImageBase
                // for every probe here (all are inside the module), so a
                // shim that wrote the *first* module's base on the second
                // module's gap probe is red on this line, not only on a hit.
                assert_eq!(
                    host.image_base, host_base,
                    "`{name}`: the host wrote {:#x} to *ImageBase for RVA {rva:#x} ({probe:?}), not its module base {host_base:#x}",
                    host.image_base
                );
                assert_eq!(
                    ours.image_base, guest_base,
                    "`{name}` at {guest_base:#x}, RVA {rva:#x} ({probe:?}): *ImageBase is {:#x}",
                    ours.image_base
                );
                compared += 1;
            }
        }
        // And the other half of the *ImageBase rule, with two tables cached:
        // an address in no module is NULL with the slot untouched — a cache
        // that answered "the last module" for an address outside every module
        // would write a base here.
        let outside = guest.lookup_at(CODE);
        assert!(
            outside.entry.is_none(),
            "the shim found {:?} for {CODE:#x}, which is in no module of the environment",
            outside.entry
        );
        assert_eq!(
            outside.image_base, IMAGE_BASE_SENTINEL,
            "with two modules cached, an address in no module still leaves *ImageBase alone; the shim wrote {:#x}",
            outside.image_base
        );
        assert!(
            compared >= 3 * 5,
            "{compared} probes across two modules is too few to have compared anything"
        );
        eprintln!(
            "unwind oracle (two modules, one environment): {compared} probes agreed with the host across `{first_name}` at {first_base:#x} and `{second_name}` at {second_base:#x}"
        );
    }
}

/// Hardening wave 5, task 2: the four context shims —
/// `RtlVirtualUnwind`, `RtlCaptureContext`, `RtlRestoreContext` and
/// `RtlUnwindEx` — against the host's own exports, on the same bytes at
/// the same addresses.
///
/// Every case here allocates a host **arena** at a fixed address with
/// `VirtualAlloc` and maps the same address in the guest, so a stub, a
/// `CONTEXT` record, a synthetic image and a pattern stack sit at one
/// address on both sides and every pointer either side writes is
/// comparable as a value. The host runs a stub natively — it calls the
/// host's `RtlCaptureContext` through a pointer the test passes in — and
/// the guest runs the same bytes under the emulator with the shim's
/// trampoline passed in instead. Nothing here names an offset the shim
/// computes: the `CONTEXT` layout the comparisons index by is stated once
/// in this module, independently of `rdex/src/winapi/context.rs`, and the
/// byte-for-byte comparison of a captured record against the host's is
/// what holds the two statements together.
#[cfg(all(windows, target_arch = "x86_64"))]
mod shim_oracle {
    /// See `oracle::COMPILED`.
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;

    use iced_x86::IcedError;
    use iced_x86::code_asm::*;
    use rdex::winapi::ShimAbi;
    use rdex::{
        ArgumentType, FunctionExecutor, ModuleInfo, PeProcess, PeRuntimeFunction,
        ProcessArchitecture, ProcessTrait, read_pe_exception_directory, read_unwind_info,
    };
    use remu64::memory::{MemoryTrait, OwnedMemory};
    use remu64::{Permission, Register};

    use crate::unwind_fixture::{self as fx, Trailer, canonical};

    // -----------------------------------------------------------------------
    // The CONTEXT layout, stated independently of the shim
    // -----------------------------------------------------------------------

    /// `sizeof(CONTEXT)`.
    const CONTEXT_SIZE: usize = 0x4d0;
    const CONTEXT_FLAGS: usize = 0x30;
    const CONTEXT_SEG_CS: usize = 0x38;
    const CONTEXT_EFLAGS: usize = 0x44;
    const CONTEXT_RAX: usize = 0x78;
    const CONTEXT_RBX: usize = 0x90;
    const CONTEXT_RSP: usize = 0x98;
    const CONTEXT_RBP: usize = 0xa0;
    const CONTEXT_RSI: usize = 0xa8;
    const CONTEXT_R12: usize = 0xd8;
    const CONTEXT_R15: usize = 0xf0;
    const CONTEXT_RIP: usize = 0xf8;
    /// `FltSave.ControlWord`, the x87 control word inside the FXSAVE image.
    const CONTEXT_FCW: usize = 0x100;
    const CONTEXT_MXCSR_MASK: usize = 0x11c;
    const CONTEXT_XMM0: usize = 0x1a0;
    const CONTEXT_XMM6: usize = CONTEXT_XMM0 + 6 * 16;
    /// `CONTEXT_FULL | CONTEXT_SEGMENTS`, what the host's capture writes.
    const CONTEXT_FULL_AND_SEGMENTS: u32 = 0x0010_000f;
    /// `CONTEXT_CONTROL` alone.
    const CONTEXT_CONTROL_ONLY: u32 = 0x0010_0001;
    /// `CONTEXT_ALL`, what the unwind probes carry.
    const CONTEXT_ALL: u32 = 0x0010_001f;

    /// `sizeof(KNONVOLATILE_CONTEXT_POINTERS)`: sixteen `FloatingContext`
    /// pointers then sixteen `IntegerContext` ones.
    const POINTERS_SLOTS: usize = 32;

    /// A value no side produces as a pointer, an address or a register.
    const SENTINEL: u64 = 0xD00D_D00D_D00D_D00D;

    /// The names of the thirty-two pointer slots, for messages.
    const POINTER_NAMES: [&str; 32] = [
        "Xmm0", "Xmm1", "Xmm2", "Xmm3", "Xmm4", "Xmm5", "Xmm6", "Xmm7", "Xmm8", "Xmm9", "Xmm10",
        "Xmm11", "Xmm12", "Xmm13", "Xmm14", "Xmm15", "Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp",
        "Rsi", "Rdi", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
    ];

    // -----------------------------------------------------------------------
    // The host
    // -----------------------------------------------------------------------

    #[allow(non_snake_case)]
    mod win32 {
        use core::ffi::c_void;

        pub type Handle = *mut c_void;

        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
        pub const PAGE_NOACCESS: u32 = 0x01;

        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn GetLastError() -> u32;
            pub fn VirtualAlloc(
                address: *mut c_void,
                size: usize,
                allocation_type: u32,
                protect: u32,
            ) -> *mut c_void;
            /// Registers a synthetic image's entries with the host, so its
            /// `RtlLookupFunctionEntry` — and through it `RtlUnwindEx` —
            /// finds the stubs' frames.
            pub fn RtlAddFunctionTable(table: *const u8, count: u32, base: u64) -> u8;
        }

        /// `PEXCEPTION_ROUTINE RtlVirtualUnwind(DWORD HandlerType, DWORD64 ImageBase, DWORD64 ControlPc, PRUNTIME_FUNCTION FunctionEntry, PCONTEXT ContextRecord, PVOID *HandlerData, PDWORD64 EstablisherFrame, PKNONVOLATILE_CONTEXT_POINTERS ContextPointers)`.
        pub type RtlVirtualUnwind = unsafe extern "system" fn(
            u32,
            u64,
            u64,
            *const u8,
            *mut u8,
            *mut u64,
            *mut u64,
            *mut u64,
        ) -> *const c_void;

        /// The hand-built stubs, all `(rcx, rdx, r8, r9)`.
        pub type Stub = unsafe extern "system" fn(u64, u64, u64, u64) -> u64;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `LoadLibraryW(name)`, never freed.
    fn host_module(name: &str) -> u64 {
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

    /// The genuine export out of `ntdll`.
    fn ntdll_export(name: &std::ffi::CStr) -> u64 {
        let module = host_module("ntdll.dll");
        // SAFETY: the module handle is live and the name is NUL-terminated.
        let address =
            unsafe { win32::GetProcAddress(module as win32::Handle, name.as_ptr() as *const u8) };
        assert!(
            !address.is_null(),
            "this host's ntdll does not export {name:?}, which every x64 Windows does"
        );
        address as u64
    }

    fn rtl_virtual_unwind() -> win32::RtlVirtualUnwind {
        // SAFETY: the export has the documented signature the type spells.
        unsafe { std::mem::transmute(ntdll_export(c"RtlVirtualUnwind")) }
    }

    /// A host arena: `ARENA_SIZE` bytes committed read-write-execute at a
    /// fixed address chosen per case (so the cases can run in parallel in
    /// one process), which the guest maps at the same address. Never
    /// freed.
    struct Arena {
        base: u64,
    }

    /// 32 MiB per case: the stubs, the records, a synthetic image, a small
    /// stack for the off-the-stack case, and a 16 MiB pattern stack.
    const ARENA_SIZE: usize = 0x0200_0000;
    const ARENA_FIRST: u64 = 0x3_0000_0000;
    /// Offsets inside an arena.
    const CODE: u64 = 0;
    const RECORDS: u64 = 0x1_0000;
    const SYNTH: u64 = 0x2_0000;
    const TINY_STACK: u64 = 0x4_0000;
    const PATTERN: u64 = 0x100_0000;
    const PATTERN_SIZE: usize = 16 << 20;
    /// Where `Rsp` starts inside the pattern stack.
    const PATTERN_RSP: u64 = 4 << 20;
    /// Spacing of the nonvolatiles above it.
    const REGISTER_SPACING: u64 = 0x1_0000;
    /// How far above `Rsp` a probed function may reach before it is
    /// skipped rather than risk the host reading past the buffer.
    const REACH_ROOM: u64 = 8 << 20;

    /// How many arenas the cases use (indices `0..ARENA_COUNT`).
    const ARENA_COUNT: u64 = 24;

    /// Set (to anything) in a run whose arenas must all take the host's
    /// placement: [`arena_span`] then occupies the preferred span itself
    /// before it reserves.
    const PREFERRED_TAKEN_ENV: &str = "RDEX_UNWIND_ARENAS_PREFERRED_TAKEN";

    /// Set (to anything) beside [`PREFERRED_TAKEN_ENV`] or
    /// [`OCCUPY_ROLE_ENV`]: before the child takes the preferred address, a
    /// region of its own is reserved inside it, standing for an image, heap
    /// or thread stack ASLR placed there first (task
    /// SEH-PREFERRED-TAKEN-FLAKE).
    const PREFERRED_SQUATTED_ENV: &str = "RDEX_UNWIND_ARENAS_PREFERRED_SQUATTED";

    /// **Every case passes with its arenas away from their preferred span**
    /// (task FLAKE-ROOT): the host's placement is held to the whole oracle,
    /// not to one arena. A re-run of this binary under
    /// [`PREFERRED_TAKEN_ENV`] puts every arena where the host chose.
    #[test]
    fn every_case_passes_with_its_arenas_away_from_their_preferred_span() {
        if !super::host_can_run_the_oracle() || std::env::var_os(PREFERRED_TAKEN_ENV).is_some() {
            return;
        }
        the_oracle_passes_with_its_preferred_span_taken(&[]);
    }

    /// **Every case passes when another region already holds part of the
    /// arenas' preferred span** (task SEH-PREFERRED-TAKEN-FLAKE): the child
    /// of the test above asserted that it got the whole span for itself,
    /// which a region ASLR placed inside it first would refuse; that region
    /// already keeps the arenas off the span. [`PREFERRED_SQUATTED_ENV`]
    /// places one there first.
    #[test]
    fn every_case_passes_with_their_preferred_span_already_held_by_another_region() {
        if !super::host_can_run_the_oracle() || std::env::var_os(PREFERRED_TAKEN_ENV).is_some() {
            return;
        }
        let text =
            the_oracle_passes_with_its_preferred_span_taken(&[(PREFERRED_SQUATTED_ENV, "1")]);
        assert!(
            text.contains("is already held by another region"),
            "the squatted child did not report the span as already held:\n{text}"
        );
    }

    /// Re-run this binary's cases under [`PREFERRED_TAKEN_ENV`] (and
    /// `extra_env`), and hold the run to its intent: it passes, it says who
    /// holds the preferred span, and the one span its arenas sit in is
    /// outside it. Returns the child's report (see
    /// [`crate::host_span::report`]): its stderr is shared with every case's
    /// panic message, written without the lock `eprintln!` holds, so the
    /// lines parsed here come from a file only the child's reporter writes,
    /// and a line in it of no known kind is a failure.
    fn the_oracle_passes_with_its_preferred_span_taken(extra_env: &[(&str, &str)]) -> String {
        let report = crate::host_span::ReportFile::new("unwind-preferred-taken");
        let mut command = std::process::Command::new(std::env::current_exe().expect("this binary"));
        command
            .args([
                "--nocapture",
                "--skip",
                "every_case_passes_with_",
                "--skip",
                "an_arena_is_placed_",
            ])
            .env(PREFERRED_TAKEN_ENV, "1")
            .env(crate::host_span::REPORT_ENV, report.path());
        for (name, value) in extra_env {
            command.env(name, value);
        }
        let output = command.output().expect("re-running this binary");
        let output_text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let text = report.read();
        assert!(
            output.status.success() && output_text.contains(" 0 failed"),
            "with the arenas away from their preferred span, the oracle did not pass ({}):\n{output_text}\nits report:\n{text}",
            output.status
        );
        for line in text.lines() {
            assert!(
                line.starts_with("unwind arenas: the preferred span ")
                    || line.starts_with("the arenas' preferred span at "),
                "a report line of no known kind: {line:?}\n{text}"
            );
        }
        assert!(
            text.lines()
                .filter(|line| line.starts_with("unwind arenas: the preferred span "))
                .count()
                == 1
                && (text.contains("is occupied by us")
                    || text.contains("is already held by another region")),
            "the child did not report who holds the preferred span, once ({}):\n{text}",
            output.status
        );
        let span_end = ARENA_FIRST + ARENA_COUNT * ARENA_SIZE as u64;
        let placed = the_arenas_span_lines(&text);
        assert_eq!(
            placed.len(),
            1,
            "the child must report the one span its arenas sit in, once:\n{text}"
        );
        assert!(
            placed[0] + ARENA_COUNT * ARENA_SIZE as u64 <= ARENA_FIRST || placed[0] >= span_end,
            "the arenas sit at {:#x}, overlapping their preferred span {ARENA_FIRST:#x}..{span_end:#x}:\n{text}",
            placed[0]
        );
        text
    }

    /// The addresses of every "they sit at 0x…" line in a child's output.
    fn the_arenas_span_lines(text: &str) -> Vec<u64> {
        text.lines()
            .filter_map(|line| line.split("they sit at ").nth(1).map(|rest| (line, rest)))
            .map(|(line, rest)| {
                rest.split_whitespace()
                    .next()
                    .and_then(|word| word.strip_prefix("0x"))
                    .and_then(|hex| u64::from_str_radix(hex, 16).ok())
                    .unwrap_or_else(|| panic!("a span line whose address does not parse: {line}"))
            })
            .collect()
    }

    /// The one reservation every arena is committed inside (task
    /// FLAKE-ROOT): taken once per process, at [`ARENA_FIRST`] when that
    /// span is free and wherever the host places it when it is not.
    ///
    /// The arenas used to be committed at fixed addresses one by one, and a
    /// thread stack ASLR had put inside the span made one of them fail with
    /// error 487 (measured: about one process in two thousand). Once the
    /// span is reserved nothing else in the process can be placed inside it,
    /// so a case's arena cannot be taken from under it; and where the span
    /// lies does not matter to the cases — each guest maps its arena at the
    /// host's address, far from every guest band at either placement (the
    /// host's own placement is above 0x100_0000_0000; the guest's images
    /// sit at their preferred bases, its stack near 0x7000_0000_0000).
    fn arena_span() -> u64 {
        static SPAN: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        *SPAN.get_or_init(|| {
            let size = (ARENA_COUNT * ARENA_SIZE as u64) as usize;
            let reserve = |at: u64| {
                // SAFETY: a fresh reservation, never freed; no access until
                // an arena commits part of it.
                unsafe {
                    win32::VirtualAlloc(
                        at as *mut _,
                        size,
                        win32::MEM_RESERVE,
                        win32::PAGE_NOACCESS,
                    ) as u64
                }
            };
            // Under PREFERRED_TAKEN_ENV the preferred span is occupied first,
            // so the whole run takes the host's placement (held by
            // `every_case_passes_with_its_arenas_away_from_their_preferred_span`).
            if std::env::var_os(PREFERRED_TAKEN_ENV).is_some() {
                if std::env::var_os(PREFERRED_SQUATTED_ENV).is_some() {
                    crate::host_span::squat(
                        ARENA_FIRST + 5 * ARENA_SIZE as u64 + 0x10_0000,
                        0x10_0000,
                        PREFERRED_SQUATTED_ENV,
                    );
                }
                // Held by this child or, where a region already sits in it,
                // by that region: either keeps the arenas off it (task
                // SEH-PREFERRED-TAKEN-FLAKE).
                let holding = crate::host_span::hold(ARENA_FIRST, size as u64);
                crate::host_span::report(&holding.describe("unwind arenas"));
            }
            let preferred = reserve(ARENA_FIRST);
            if preferred == ARENA_FIRST {
                return preferred;
            }
            let anywhere = reserve(0);
            assert!(
                anywhere != 0,
                "VirtualAlloc could not reserve {size:#x} bytes for the arenas anywhere (GetLastError = {})",
                // SAFETY: reading the calling thread's last error.
                unsafe { win32::GetLastError() }
            );
            crate::host_span::report(&format!(
                "the arenas' preferred span at {ARENA_FIRST:#x} is taken in this process; they sit at {anywhere:#x}"
            ));
            anywhere
        })
    }

    impl Arena {
        fn new(index: u64) -> Self {
            assert!(
                index < ARENA_COUNT,
                "arena {index} is past ARENA_COUNT ({ARENA_COUNT}): raise it"
            );
            let base = arena_span() + index * ARENA_SIZE as u64;
            // SAFETY: commits one arena's part of this process's own
            // reservation; each index is used by one case.
            let address = unsafe {
                win32::VirtualAlloc(
                    base as *mut _,
                    ARENA_SIZE,
                    win32::MEM_COMMIT,
                    win32::PAGE_EXECUTE_READWRITE,
                )
            };
            assert!(
                address as u64 == base,
                "VirtualAlloc could not commit arena {index} at {base:#x} inside the arenas' reservation (got {address:?}, GetLastError = {})",
                // SAFETY: reading the calling thread's last error.
                unsafe { win32::GetLastError() }
            );
            Arena { base }
        }

        fn at(&self, offset: u64) -> u64 {
            self.base + offset
        }

        /// Write `bytes` at the host address.
        fn host_put(&self, address: u64, bytes: &[u8]) {
            assert!(
                address >= self.base
                    && address + bytes.len() as u64 <= self.base + ARENA_SIZE as u64
            );
            // SAFETY: inside the committed arena, by the assertion.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
        }

        fn host_fill(&self, address: u64, len: usize, byte: u8) {
            self.host_put(address, &vec![byte; len]);
        }

        fn host_read(&self, address: u64, len: usize) -> Vec<u8> {
            assert!(address >= self.base && address + len as u64 <= self.base + ARENA_SIZE as u64);
            // SAFETY: inside the committed arena, by the assertion.
            unsafe { std::slice::from_raw_parts(address as *const u8, len).to_vec() }
        }

        fn host_u64(&self, address: u64) -> u64 {
            u64::from_le_bytes(self.host_read(address, 8).try_into().unwrap())
        }
    }

    /// Set in the child [`an_arena_is_placed_whatever_else_holds_its_preferred_address`]
    /// starts: the child occupies arena 16's preferred address before any
    /// arena is placed.
    const OCCUPY_ROLE_ENV: &str = "RDEX_UNWIND_ARENA_OCCUPIED_CHILD";

    /// **An arena is placed whatever else holds its preferred address**
    /// (task FLAKE-ROOT; the HOSTREAD gate of 2026-10-13 failed
    /// `a_control_only_restore_loads_what_the_host_loads` with
    /// "VirtualAlloc could not place arena 16 at 0x320000000 … 487").
    ///
    /// The arenas sat at fixed addresses inside a process whose own
    /// allocations ASLR places. Thread stacks are placed bottom-up from a
    /// random base anywhere in the low terabyte: in a probe of 4,000
    /// processes with libtest's shape (twenty threads), every stack of the
    /// process fell inside the arenas' span in 2 of them (at 0x3198ff700 and
    /// 0x31df6f800) — about once in two thousand processes, so about once in
    /// a thousand gates, which run this binary twice. Here the child makes
    /// that state deterministically, by reserving arena 16's preferred
    /// address before any arena exists, then asks for arena 16.
    #[test]
    fn an_arena_is_placed_whatever_else_holds_its_preferred_address() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        if std::env::var_os(OCCUPY_ROLE_ENV).is_some() {
            let preferred = ARENA_FIRST + 16 * ARENA_SIZE as u64;
            if std::env::var_os(PREFERRED_SQUATTED_ENV).is_some() {
                // A region ASLR placed in the middle of the arena's
                // address, not at its start.
                crate::host_span::squat(preferred + 0x20_0000, 0x10_0000, PREFERRED_SQUATTED_ENV);
            }
            // Held by this child or, where a region already sits in it, by
            // that region: either keeps arena 16 off it (task
            // SEH-PREFERRED-TAKEN-FLAKE).
            let holding = crate::host_span::hold(preferred, ARENA_SIZE as u64);
            crate::host_span::report(&holding.describe("unwind arena 16"));
            // The failing case itself, host and guest, wherever its arena
            // now lies.
            let (theirs, ours) = restore_on_both_sides(16, CONTEXT_CONTROL_ONLY);
            assert_eq!(theirs.rbx, GARBAGE, "the host leaves rbx alone");
            assert_eq!(theirs.rax, 0, "the host lands with rax = 0");
            assert_eq!(
                (ours.rax, ours.rbx, ours.r15, ours.flags),
                (theirs.rax, theirs.rbx, theirs.r15, theirs.flags),
                "the shim lands where the host lands"
            );
            assert_ne!(
                arena_span() + 16 * ARENA_SIZE as u64,
                preferred,
                "arena 16 sits at its preferred address although the child held it"
            );
            return;
        }
        the_arena_16_child_passes(&[]);
    }

    /// **An arena is placed when another region already holds part of its
    /// preferred address** (task SEH-PREFERRED-TAKEN-FLAKE): the child of
    /// the test above asserted that it got arena 16's address for itself,
    /// which a region ASLR placed there first would refuse.
    /// [`PREFERRED_SQUATTED_ENV`] places one inside it first.
    #[test]
    fn an_arena_is_placed_when_another_region_already_holds_part_of_its_preferred_address() {
        if !super::host_can_run_the_oracle() || std::env::var_os(OCCUPY_ROLE_ENV).is_some() {
            return;
        }
        let text = the_arena_16_child_passes(&[(PREFERRED_SQUATTED_ENV, "1")]);
        assert!(
            text.contains("is already held by another region"),
            "the squatted child did not report arena 16's address as already held:\n{text}"
        );
    }

    /// Re-run [`an_arena_is_placed_whatever_else_holds_its_preferred_address`]
    /// as its child (with `extra_env`); it must pass. Returns its report
    /// (see [`crate::host_span::report`]).
    fn the_arena_16_child_passes(extra_env: &[(&str, &str)]) -> String {
        let report = crate::host_span::ReportFile::new("unwind-arena-16");
        let mut command = std::process::Command::new(std::env::current_exe().expect("this binary"));
        command
            .args([
                "shim_oracle::an_arena_is_placed_whatever_else_holds_its_preferred_address",
                "--exact",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(OCCUPY_ROLE_ENV, "1")
            .env(crate::host_span::REPORT_ENV, report.path());
        for (name, value) in extra_env {
            command.env(name, value);
        }
        let output = command.output().expect("re-running this binary");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let reported = report.read();
        assert!(
            output.status.success() && text.contains("1 passed"),
            "with arena 16's preferred address taken, the child could not place arena 16 ({}):\n{text}\nits report:\n{reported}",
            output.status
        );
        assert!(
            reported.contains("unwind arena 16: the preferred span")
                && (reported.contains("is occupied by us")
                    || reported.contains("is already held by another region")),
            "the child did not report who holds arena 16's preferred address:\n{reported}\nits output:\n{text}"
        );
        reported
    }

    /// The counting pattern: every 8-byte slot at address `a` holds `a`.
    fn counting_pattern(address: u64, size: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; size];
        for (index, chunk) in bytes.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = (address + index as u64 * 8).to_le_bytes();
        }
        bytes
    }

    // -----------------------------------------------------------------------
    // The guest
    // -----------------------------------------------------------------------

    /// A process with no modules and no memory of its own.
    struct BareProcess;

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

    static BARE: BareProcess = BareProcess;

    /// The guest side: an executor with the Windows environment installed
    /// over `process`, and the arena's address range mapped.
    struct Guest {
        executor: FunctionExecutor<'static>,
    }

    impl Guest {
        fn over(process: &'static dyn ProcessTrait, arena: &Arena) -> Self {
            let mut executor = FunctionExecutor::new(process).unwrap();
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

        fn bare(arena: &Arena) -> Self {
            Self::over(&BARE, arena)
        }

        fn trampoline(&mut self, name: &str) -> u64 {
            self.executor
                .windows_environment()
                .expect("install_windows_environment has run")
                .trampoline(name)
                .unwrap_or_else(|| panic!("`{name}` should be registered by default"))
        }

        fn put(&mut self, address: u64, bytes: &[u8]) {
            self.executor
                .vm_context
                .engine
                .memory
                .write(address, bytes)
                .unwrap();
        }

        fn fill(&mut self, address: u64, len: usize, byte: u8) {
            self.put(address, &vec![byte; len]);
        }

        fn read(&self, address: u64, len: usize) -> Vec<u8> {
            let mut bytes = vec![0u8; len];
            self.executor
                .vm_context
                .engine
                .memory
                .read(address, &mut bytes)
                .unwrap();
            bytes
        }

        fn u64(&self, address: u64) -> u64 {
            u64::from_le_bytes(self.read(address, 8).try_into().unwrap())
        }

        fn run(&mut self, entry: u64, args: Vec<ArgumentType>) -> Result<u64, String> {
            self.executor
                .execute_function(entry, args)
                .map(|()| self.executor.get_return_value())
                .map_err(|error| error.to_string())
        }
    }

    /// Write `bytes` at `address` on both sides.
    fn put_both(arena: &Arena, guest: &mut Guest, address: u64, bytes: &[u8]) {
        arena.host_put(address, bytes);
        guest.put(address, bytes);
    }

    fn fill_both(arena: &Arena, guest: &mut Guest, address: u64, len: usize, byte: u8) {
        arena.host_fill(address, len, byte);
        guest.fill(address, len, byte);
    }

    // -----------------------------------------------------------------------
    // Assembling
    // -----------------------------------------------------------------------

    /// Assemble at `address`, returning the bytes and the address of each
    /// label handed back by `build`.
    fn assemble(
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

    const NONVOLATILE_XMMS: [AsmRegisterXmm; 10] = [
        xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14, xmm15,
    ];
    const ALL_XMMS: [AsmRegisterXmm; 16] = [
        xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13,
        xmm14, xmm15,
    ];

    /// The frame the capture and restore stubs build: eight pushes, then
    /// `sub rsp, 0xe8` — the ten nonvolatile XMMs saved at `+0x30`, two
    /// call slots at `+0x20`/`+0x28`, three locals at `+0xd0`/`+0xd8`/`+0xe0`
    /// — leaving `rsp` 16-aligned for the calls.
    const FRAME: i32 = 0xe8;
    const SLOT_XMM: i32 = 0x30;
    const SLOT_SCRATCH: i32 = 0xd0;
    const SLOT_CTX: i32 = 0xd8;

    fn prologue(a: &mut CodeAssembler) -> Result<(), IcedError> {
        a.push(rbx)?;
        a.push(rbp)?;
        a.push(rsi)?;
        a.push(rdi)?;
        a.push(r12)?;
        a.push(r13)?;
        a.push(r14)?;
        a.push(r15)?;
        a.sub(rsp, FRAME)?;
        for (i, reg) in NONVOLATILE_XMMS.iter().enumerate() {
            a.movaps(ptr(rsp + SLOT_XMM + 16 * i as i32), *reg)?;
        }
        Ok(())
    }

    fn epilogue(a: &mut CodeAssembler) -> Result<(), IcedError> {
        for (i, reg) in NONVOLATILE_XMMS.iter().enumerate() {
            a.movaps(*reg, ptr(rsp + SLOT_XMM + 16 * i as i32))?;
        }
        a.add(rsp, FRAME)?;
        a.pop(r15)?;
        a.pop(r14)?;
        a.pop(r13)?;
        a.pop(r12)?;
        a.pop(rdi)?;
        a.pop(rsi)?;
        a.pop(rbp)?;
        a.pop(rbx)?;
        a.ret()
    }

    /// The flags the stubs set before a capture: CF, PF, AF, ZF, SF and OF,
    /// with the reserved bit and IF.
    const KNOWN_FLAGS: u64 = 0xad7;

    /// Put a known value in every register but `rcx` and `rsp`: the flags,
    /// the sixteen XMMs (low halves, through `r11`), then the GPRs.
    fn set_known_registers(a: &mut CodeAssembler) -> Result<(), IcedError> {
        a.mov(r11, KNOWN_FLAGS)?;
        a.push(r11)?;
        a.popfq()?;
        for (i, reg) in ALL_XMMS.iter().enumerate() {
            a.mov(r11, 0x1111_0000_0000_0000u64 + i as u64)?;
            a.movq(*reg, r11)?;
        }
        a.mov(rax, 0xAAAA_0000_0000_0000u64)?;
        a.mov(rdx, 0xDDDD_0000_0000_0002u64)?;
        a.mov(rbx, 0xBBBB_0000_0000_0003u64)?;
        a.mov(rbp, 0xBBBB_0000_0000_0005u64)?;
        a.mov(rsi, 0xBBBB_0000_0000_0006u64)?;
        a.mov(rdi, 0xBBBB_0000_0000_0007u64)?;
        a.mov(r8, 0xDDDD_0000_0000_0008u64)?;
        a.mov(r9, 0xDDDD_0000_0000_0009u64)?;
        a.mov(r10, 0xDDDD_0000_0000_000Au64)?;
        a.mov(r11, 0xDDDD_0000_0000_000Bu64)?;
        a.mov(r12, 0xBBBB_0000_0000_000Cu64)?;
        a.mov(r13, 0xBBBB_0000_0000_000Du64)?;
        a.mov(r14, 0xBBBB_0000_0000_000Eu64)?;
        a.mov(r15, 0xBBBB_0000_0000_000Fu64)
    }

    // -----------------------------------------------------------------------
    // RtlCaptureContext
    // -----------------------------------------------------------------------

    /// Scratch slots the capture stub writes: its `rsp` at the call.
    const SCRATCH_RSP_AT_CALL: u64 = 0x40;
    /// Scratch slots the test fills before a run: the address of the
    /// capture callee and of the restore callee — the host's `ntdll` export
    /// on one side, the guest's trampoline on the other.
    const SCRATCH_CAPTURE_FN: u64 = 0x70;
    const SCRATCH_RESTORE_FN: u64 = 0x78;
    /// The frame's two call slots, where the stubs copy the callees to
    /// before calling through them.
    const SLOT_CALL_CAPTURE: i32 = 0x20;
    const SLOT_CALL_RESTORE: i32 = 0x28;

    /// Where each side writes the callees the stubs call: slots in the
    /// scratch page, copied by the stub into its frame's call slots and
    /// called with `call qword ptr [rsp+20h]` — the natural form, and the
    /// one MSVC emits for a call through a saved pointer. Not a register,
    /// which the capture would then report differently on the two sides.
    /// The first draft (2026-09-18) used RIP-relative slots inside the
    /// stub's page instead, because the engine read `[rsp+18h]` for that
    /// call — it pushed the return address before evaluating the operand —
    /// which `cc17316` fixed (`call [rsp+disp]` evaluates its operand
    /// first, with a differential case); this stub is what the defect was
    /// found by, and it calls the natural way again.
    struct CalleeSlots {
        capture: u64,
        restore: u64,
    }

    impl CalleeSlots {
        fn in_scratch(scratch: u64) -> Self {
            CalleeSlots {
                capture: scratch + SCRATCH_CAPTURE_FN,
                restore: scratch + SCRATCH_RESTORE_FN,
            }
        }
    }

    /// Copy the callee addresses from the scratch page (`scratch_register`)
    /// into the frame's call slots. Clobbers `rax`.
    fn load_call_slots(
        a: &mut CodeAssembler,
        scratch_register: AsmRegister64,
    ) -> Result<(), IcedError> {
        a.mov(rax, ptr(scratch_register + SCRATCH_CAPTURE_FN as i32))?;
        a.mov(ptr(rsp + SLOT_CALL_CAPTURE), rax)?;
        a.mov(rax, ptr(scratch_register + SCRATCH_RESTORE_FN as i32))?;
        a.mov(ptr(rsp + SLOT_CALL_RESTORE), rax)
    }

    /// `stub(rcx = record, rdx = unused, r8 = scratch)`: build a frame,
    /// record the stack pointer the call will be made with, set every
    /// register to a known value, call the capture callee through the
    /// frame's call slot, return. Returns the return address the capture
    /// should report as `Rip`.
    fn capture_stub(address: u64) -> (Vec<u8>, u64) {
        let (bytes, labels) = assemble(address, |a| {
            prologue(a)?;
            a.mov(ptr(r8 + SCRATCH_RSP_AT_CALL as i32), rsp)?;
            load_call_slots(a, r8)?;
            set_known_registers(a)?;
            a.call(qword_ptr(rsp + SLOT_CALL_CAPTURE))?;
            let mut after = a.create_label();
            a.set_label(&mut after)?;
            a.nop()?;
            epilogue(a)?;
            Ok(vec![after])
        });
        (bytes, labels[0])
    }

    /// A field of a captured record, for the message that names one.
    fn field_name(offset: usize) -> String {
        let gpr = [
            "Rax", "Rcx", "Rdx", "Rbx", "Rsp", "Rbp", "Rsi", "Rdi", "R8", "R9", "R10", "R11",
            "R12", "R13", "R14", "R15",
        ];
        match offset {
            0x00..=0x2f => format!("P{}Home", offset / 8 + 1),
            0x30..=0x33 => "ContextFlags".into(),
            0x34..=0x37 => "MxCsr".into(),
            0x38..=0x43 => {
                ["SegCs", "SegDs", "SegEs", "SegFs", "SegGs", "SegSs"][(offset - 0x38) / 2].into()
            }
            0x44..=0x47 => "EFlags".into(),
            0x48..=0x77 => format!("Dr{}", [0, 1, 2, 3, 6, 7][(offset - 0x48) / 8]),
            0x78..=0xf7 => gpr[(offset - 0x78) / 8].into(),
            0xf8..=0xff => "Rip".into(),
            0x100..=0x101 => "FltSave.ControlWord".into(),
            0x102..=0x103 => "FltSave.StatusWord".into(),
            0x104 => "FltSave.TagWord".into(),
            0x105..=0x117 => format!("FltSave header byte {:#x}", offset - 0x100),
            0x118..=0x11b => "FltSave.MxCsr".into(),
            0x11c..=0x11f => "FltSave.MxCsr_Mask".into(),
            0x120..=0x19f => format!("FltSave.FloatRegisters[{}]", (offset - 0x120) / 16),
            0x1a0..=0x29f => format!("Xmm{}", (offset - 0x1a0) / 16),
            0x2a0..=0x2ff => "FltSave.Reserved4".into(),
            0x300..=0x49f => format!("VectorRegister[{}]", (offset - 0x300) / 16),
            0x4a0..=0x4a7 => "VectorControl".into(),
            0x4a8..=0x4af => "DebugControl".into(),
            0x4b0..=0x4b7 => "LastBranchToRip".into(),
            0x4b8..=0x4bf => "LastBranchFromRip".into(),
            0x4c0..=0x4c7 => "LastExceptionToRip".into(),
            _ => "LastExceptionFromRip".into(),
        }
    }

    /// Compare two records byte for byte, naming the first differing field,
    /// skipping the byte ranges in `except`.
    fn assert_records_agree(
        ours: &[u8],
        theirs: &[u8],
        except: &[std::ops::Range<usize>],
        what: &str,
    ) {
        assert_eq!(ours.len(), CONTEXT_SIZE);
        assert_eq!(theirs.len(), CONTEXT_SIZE);
        for offset in 0..CONTEXT_SIZE {
            if except.iter().any(|range| range.contains(&offset)) {
                continue;
            }
            if ours[offset] != theirs[offset] {
                let aligned = offset & !7;
                let ours_word = u64::from_le_bytes(ours[aligned..aligned + 8].try_into().unwrap());
                let theirs_word =
                    u64::from_le_bytes(theirs[aligned..aligned + 8].try_into().unwrap());
                panic!(
                    "{what}: the record differs at offset {offset:#x} ({}): the shim's qword at {aligned:#x} is {ours_word:#x}, the host's {theirs_word:#x}",
                    field_name(offset)
                );
            }
        }
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }

    /// The x87 control word a 64-bit Windows thread starts with, `0x27f`
    /// (53-bit precision), which `VMContext::new` sets since wave 5 task 3.
    /// Until then the engine started at the architectural `0x37f` and this
    /// byte was the one range the capture comparison exempted; it is
    /// compared like every other now, and pinned on the host first so a
    /// host that changed is reported by name.
    const HOST_INITIAL_FCW: u16 = 0x27f;

    /// Translate the one CPU-profile field in an otherwise byte-exact capture.
    /// AMD64 APM vol. 1: CPUID.80000001H:ECX[7] adds MXCSR bit 17 (MM).
    /// Validate the complete native mask before projecting it; do not ignore
    /// the field or derive the expected guest value from the shim under test.
    fn project_capture_mask(host: &mut [u8], misalign_sse: bool) {
        const GUEST_MASK: u32 = 0x0000_ffff;
        let host_mask = GUEST_MASK | if misalign_sse { 1 << 17 } else { 0 };
        assert_eq!(
            u32_at(host, CONTEXT_MXCSR_MASK),
            host_mask,
            "native FltSave.MxCsr_Mask disagrees with the host CPUID profile"
        );
        host[CONTEXT_MXCSR_MASK..CONTEXT_MXCSR_MASK + 4].copy_from_slice(&GUEST_MASK.to_le_bytes());
    }

    #[test]
    fn capture_mask_projects_only_the_enumerated_bit() {
        let mut guest = vec![0xa5; CONTEXT_SIZE];
        guest[CONTEXT_MXCSR_MASK..CONTEXT_MXCSR_MASK + 4]
            .copy_from_slice(&0x0000_ffff_u32.to_le_bytes());
        for (mm, mask) in [(false, 0x0000_ffff_u32), (true, 0x0002_ffff)] {
            let mut host = guest.clone();
            host[CONTEXT_MXCSR_MASK..CONTEXT_MXCSR_MASK + 4].copy_from_slice(&mask.to_le_bytes());
            project_capture_mask(&mut host, mm);
            assert_eq!(host, guest);
        }
    }

    /// The shim's captured record is the host's, byte for byte — the flags
    /// (`CONTEXT_FULL | CONTEXT_SEGMENTS`), the segment selectors, the flags
    /// register, every GPR including the volatiles and `Rax`, `Rcx` as the
    /// record's own address, `Rip` as the return address, the whole FXSAVE
    /// image, and every byte the host leaves alone left alone — with `Rsp`
    /// compared to each side's own stack pointer at the call, and the MXCSR
    /// mask compared against the respective CPU profile.
    #[test]
    fn the_captured_context_is_the_hosts_byte_for_byte() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(0);
        let mut guest = Guest::bare(&arena);
        let stub = arena.at(CODE);
        let record = arena.at(RECORDS);
        let scratch = arena.at(RECORDS + 0x1000);
        let (bytes, return_address) = capture_stub(stub);
        let slots = CalleeSlots::in_scratch(scratch);
        put_both(&arena, &mut guest, stub, &bytes);
        fill_both(&arena, &mut guest, record, CONTEXT_SIZE, 0xcc);
        fill_both(&arena, &mut guest, scratch, 0x100, 0);

        // The host.
        let host_capture = ntdll_export(c"RtlCaptureContext");
        arena.host_put(slots.capture, &host_capture.to_le_bytes());
        // SAFETY: the stub is complete machine code in an executable arena,
        // preserves every nonvolatile, and its arguments are live.
        let stub_fn: win32::Stub = unsafe { std::mem::transmute(stub) };
        // SAFETY: as above.
        unsafe { stub_fn(record, 0, scratch, 0) };
        let theirs = arena.host_read(record, CONTEXT_SIZE);
        let host_rsp_at_call = arena.host_u64(scratch + SCRATCH_RSP_AT_CALL);

        // The guest.
        let capture = guest.trampoline("RtlCaptureContext");
        guest.put(slots.capture, &capture.to_le_bytes());
        guest
            .run(
                stub,
                vec![
                    ArgumentType::Pointer(record),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(scratch),
                    ArgumentType::Integer(0),
                ],
            )
            .unwrap_or_else(|error| panic!("the RtlCaptureContext shim failed: {error}"));
        let ours = guest.read(record, CONTEXT_SIZE);
        let guest_rsp_at_call = guest.u64(scratch + SCRATCH_RSP_AT_CALL);

        // Pinned by hand first, so a host that changed is reported by name
        // rather than as an agreement with a changed shim.
        assert_eq!(
            u32_at(&theirs, CONTEXT_FLAGS),
            CONTEXT_FULL_AND_SEGMENTS,
            "the host's capture writes CONTEXT_FULL | CONTEXT_SEGMENTS"
        );
        assert_eq!(
            u64_at(&theirs, CONTEXT_RIP),
            return_address,
            "the host's Rip is the return address"
        );
        assert_eq!(
            u64_at(&theirs, CONTEXT_RSP),
            host_rsp_at_call,
            "the host's Rsp is the caller's stack pointer at the call"
        );
        assert_eq!(
            u64_at(&theirs, CONTEXT_RAX),
            0xAAAA_0000_0000_0000,
            "the host captures Rax as it was"
        );
        assert_eq!(
            u64_at(&theirs, CONTEXT_RAX + 8),
            record,
            "the host captures Rcx as its own argument"
        );
        assert_eq!(
            u32_at(&theirs, CONTEXT_EFLAGS),
            KNOWN_FLAGS as u32,
            "the host captures the flags as set"
        );
        assert_eq!(
            u16_at(&theirs, CONTEXT_SEG_CS),
            0x33,
            "SegCs of a 64-bit user-mode thread"
        );
        assert_eq!(
            u16_at(&theirs, CONTEXT_FCW),
            HOST_INITIAL_FCW,
            "the host's initial x87 control word"
        );
        assert_eq!(
            u16_at(&ours, CONTEXT_FCW),
            HOST_INITIAL_FCW,
            "the engine starts at the host's x87 control word"
        );
        assert_eq!(
            &theirs[0..0x30],
            &[0xcc; 0x30],
            "the host leaves P1Home..P6Home alone"
        );
        assert_eq!(
            &theirs[0x48..0x78],
            &[0xcc; 0x30],
            "the host leaves Dr0..Dr7 alone"
        );
        assert!(
            theirs[0x2a0..].iter().all(|&b| b == 0xcc),
            "the host leaves everything from Reserved4 on alone"
        );

        // Then the whole record, `Rsp` aside.
        assert_eq!(
            u64_at(&ours, CONTEXT_RSP),
            guest_rsp_at_call,
            "the shim's Rsp is not the caller's stack pointer at the call ({guest_rsp_at_call:#x})"
        );
        let rsp_only = std::slice::from_ref(&(CONTEXT_RSP..CONTEXT_RSP + 8));
        use std::arch::x86_64::__cpuid;
        let misalign_sse =
            __cpuid(0x8000_0000).eax >= 0x8000_0001 && __cpuid(0x8000_0001).ecx & (1 << 7) != 0;
        let mut expected = theirs;
        project_capture_mask(&mut expected, misalign_sse);
        assert_records_agree(&ours, &expected, rsp_only, "RtlCaptureContext");
        eprintln!(
            "context oracle (RtlCaptureContext): {} of {CONTEXT_SIZE} bytes agree with the guest-profile expectation (host MXCSR mask checked before projection; Rsp compared per side: host {host_rsp_at_call:#x}, guest {guest_rsp_at_call:#x}; FCW {HOST_INITIAL_FCW:#x} on both since wave 5 task 3); ContextFlags {:#x}, Rip {return_address:#x}",
            CONTEXT_SIZE - 8,
            u32_at(&ours, CONTEXT_FLAGS)
        );
    }

    // -----------------------------------------------------------------------
    // RtlRestoreContext
    // -----------------------------------------------------------------------

    /// What the restore stub plants in the record it restores, and the
    /// garbage it puts in the registers first.
    const RESTORED_RAX: u64 = 0x5E5E_0000_0000_0001;
    const RESTORED_RBX: u64 = 0x5E5E_0000_0000_0003;
    const RESTORED_R15: u64 = 0x5E5E_0000_0000_000F;
    const RESTORED_XMM6: u64 = 0x5E5E_0000_0000_0106;
    const GARBAGE: u64 = 0xBAD0_BAD0_BAD0_BAD0;
    /// Scratch slots the restore stub reads and writes.
    const SCRATCH_FLAGS_OVERRIDE: u64 = 0x50;
    const SCRATCH_ARRIVED: u64 = 0x60;
    /// An x87 control word no thread starts with.
    const RESTORED_FCW: u64 = 0xb7f;
    /// `stub(rcx = record, rdx = unused, r8 = unused, r9 = scratch)`:
    /// capture into `record` through the frame's call slot, copy it to
    /// `record + 0x1000`,
    /// plant a `Rip` inside this stub, new `Rax`, `Rbx`, `R15` and `Xmm6`
    /// values and the `ContextFlags` the test wrote at
    /// `scratch + SCRATCH_FLAGS_OVERRIDE`, put garbage in those registers,
    /// and restore. Where the restore lands, the stub writes what it finds
    /// in `rax`, `rbx`, `r15`, `rsp`, `xmm6` and the flags to
    /// `scratch + SCRATCH_ARRIVED`, then returns through the frame the
    /// capture recorded. A restore that returned would hit `ud2`.
    fn restore_stub(address: u64) -> Vec<u8> {
        let (bytes, _) = assemble(address, |a| {
            prologue(a)?;
            a.mov(ptr(rsp + SLOT_SCRATCH), r9)?;
            a.mov(ptr(rsp + SLOT_CTX), rcx)?;
            a.mov(ptr(r9 + SCRATCH_RSP_AT_CALL as i32), rsp)?;
            load_call_slots(a, r9)?;
            set_known_registers(a)?;
            a.call(qword_ptr(rsp + SLOT_CALL_CAPTURE))?;
            // Copy the record to the one that will be restored.
            a.mov(rsi, ptr(rsp + SLOT_CTX))?;
            a.lea(rdi, ptr(rsi + 0x1000))?;
            a.mov(ecx, CONTEXT_SIZE as u32)?;
            a.rep().movsb()?;
            // Plant the values.
            a.mov(rdx, ptr(rsp + SLOT_CTX))?;
            a.add(rdx, 0x1000)?;
            let mut landing = a.create_label();
            a.lea(rax, ptr(landing))?;
            a.mov(ptr(rdx + CONTEXT_RIP as i32), rax)?;
            a.mov(rax, RESTORED_RAX)?;
            a.mov(ptr(rdx + CONTEXT_RAX as i32), rax)?;
            a.mov(rax, RESTORED_RBX)?;
            a.mov(ptr(rdx + CONTEXT_RBX as i32), rax)?;
            a.mov(rax, RESTORED_R15)?;
            a.mov(ptr(rdx + CONTEXT_R15 as i32), rax)?;
            a.mov(rax, RESTORED_XMM6)?;
            a.mov(ptr(rdx + CONTEXT_XMM6 as i32), rax)?;
            a.mov(qword_ptr(rdx + CONTEXT_XMM6 as i32 + 8), 0)?;
            a.mov(rax, ptr(rsp + SLOT_SCRATCH))?;
            a.mov(eax, ptr(rax + SCRATCH_FLAGS_OVERRIDE as i32))?;
            a.mov(ptr(rdx + CONTEXT_FLAGS as i32), eax)?;
            a.mov(word_ptr(rdx + CONTEXT_FCW as i32), RESTORED_FCW as i32)?;
            // Garbage where the restore must write.
            a.mov(rax, GARBAGE)?;
            a.mov(rbx, GARBAGE)?;
            a.mov(r15, GARBAGE)?;
            a.mov(r11, GARBAGE)?;
            a.movq(xmm6, r11)?;
            a.mov(rcx, rdx)?;
            a.xor(edx, edx)?;
            a.call(qword_ptr(rsp + SLOT_CALL_RESTORE))?;
            a.ud2()?;
            a.set_label(&mut landing)?;
            a.mov(r10, ptr(rsp + SLOT_SCRATCH))?;
            a.mov(ptr(r10 + SCRATCH_ARRIVED as i32), rax)?;
            a.mov(ptr(r10 + SCRATCH_ARRIVED as i32 + 8), rbx)?;
            a.mov(ptr(r10 + SCRATCH_ARRIVED as i32 + 16), r15)?;
            a.mov(ptr(r10 + SCRATCH_ARRIVED as i32 + 24), rsp)?;
            a.movq(ptr(r10 + SCRATCH_ARRIVED as i32 + 32), xmm6)?;
            a.pushfq()?;
            a.pop(rax)?;
            a.mov(ptr(r10 + SCRATCH_ARRIVED as i32 + 40), rax)?;
            a.fnstcw(word_ptr(r10 + SCRATCH_ARRIVED as i32 + 48))?;
            // Back to the control word this thread came with.
            a.mov(rax, ptr(rsp + SLOT_CTX))?;
            a.fldcw(word_ptr(rax + CONTEXT_FCW as i32))?;
            epilogue(a)?;
            Ok(vec![])
        });
        bytes
    }

    /// What the landing recorded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Arrived {
        rax: u64,
        rbx: u64,
        r15: u64,
        stack_pointer: u64,
        xmm6_low: u64,
        flags: u64,
        x87_control: u64,
    }

    fn arrived(bytes: &[u8]) -> Arrived {
        Arrived {
            rax: u64_at(bytes, 0),
            rbx: u64_at(bytes, 8),
            r15: u64_at(bytes, 16),
            stack_pointer: u64_at(bytes, 24),
            xmm6_low: u64_at(bytes, 32),
            flags: u64_at(bytes, 40),
            x87_control: u64_at(bytes, 48),
        }
    }

    /// Run the restore stub on both sides with `flags` planted in the
    /// restored record; returns `(host, guest)` landings with `rsp`
    /// replaced by its offset from each side's own captured `Rsp`.
    fn restore_on_both_sides(index: u64, flags: u32) -> (Arrived, Arrived) {
        let arena = Arena::new(index);
        let mut guest = Guest::bare(&arena);
        let stub = arena.at(CODE);
        let record = arena.at(RECORDS);
        let scratch = arena.at(RECORDS + 0x2000);
        let bytes = restore_stub(stub);
        let slots = CalleeSlots::in_scratch(scratch);
        put_both(&arena, &mut guest, stub, &bytes);
        fill_both(&arena, &mut guest, record, 2 * CONTEXT_SIZE, 0xcc);
        fill_both(&arena, &mut guest, scratch, 0x100, 0);
        put_both(
            &arena,
            &mut guest,
            scratch + SCRATCH_FLAGS_OVERRIDE,
            &flags.to_le_bytes(),
        );

        arena.host_put(
            slots.capture,
            &ntdll_export(c"RtlCaptureContext").to_le_bytes(),
        );
        arena.host_put(
            slots.restore,
            &ntdll_export(c"RtlRestoreContext").to_le_bytes(),
        );
        // SAFETY: the stub is complete machine code in an executable arena;
        // the restore lands inside the stub's own live frame, which it then
        // tears down as its epilogue.
        let stub_fn: win32::Stub = unsafe { std::mem::transmute(stub) };
        // SAFETY: as above.
        unsafe { stub_fn(record, 0, 0, scratch) };
        let mut theirs = arrived(&arena.host_read(scratch + SCRATCH_ARRIVED, 56));
        let host_rsp = arena.host_u64(scratch + SCRATCH_RSP_AT_CALL);
        assert_eq!(
            theirs.stack_pointer, host_rsp,
            "the host lands with the captured Rsp"
        );
        theirs.stack_pointer = 0;

        let capture = guest.trampoline("RtlCaptureContext");
        let restore = guest.trampoline("RtlRestoreContext");
        guest.put(slots.capture, &capture.to_le_bytes());
        guest.put(slots.restore, &restore.to_le_bytes());
        guest
            .run(
                stub,
                vec![
                    ArgumentType::Pointer(record),
                    ArgumentType::Integer(0),
                    ArgumentType::Integer(0),
                    ArgumentType::Pointer(scratch),
                ],
            )
            .unwrap_or_else(|error| {
                panic!("the restore stub failed under the emulator (flags {flags:#x}): {error}")
            });
        let mut ours = arrived(&guest.read(scratch + SCRATCH_ARRIVED, 56));
        let guest_rsp = guest.u64(scratch + SCRATCH_RSP_AT_CALL);
        assert_eq!(
            ours.stack_pointer, guest_rsp,
            "the shim lands with rsp {:#x}, not the captured Rsp {guest_rsp:#x}",
            ours.stack_pointer
        );
        ours.stack_pointer = 0;
        (theirs, ours)
    }

    /// A full record restored: the run continues at the planted `Rip` with
    /// the planted `Rax`, `Rbx`, `R15` and `Xmm6`, the captured `Rsp` and
    /// flags — on both sides.
    #[test]
    fn a_restored_context_continues_where_the_host_continues() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let (theirs, ours) = restore_on_both_sides(1, CONTEXT_FULL_AND_SEGMENTS);
        assert_eq!(theirs.rax, RESTORED_RAX, "the host loads Rax");
        assert_eq!(theirs.rbx, RESTORED_RBX, "the host loads Rbx");
        assert_eq!(theirs.r15, RESTORED_R15, "the host loads R15");
        assert_eq!(theirs.xmm6_low, RESTORED_XMM6, "the host loads Xmm6");
        assert_eq!(theirs.flags, KNOWN_FLAGS, "the host loads EFlags");
        assert_eq!(
            theirs.x87_control, RESTORED_FCW,
            "the host loads the x87 state"
        );
        assert_eq!(
            ours, theirs,
            "where the RtlRestoreContext shim landed (left) is not where the host landed (right)"
        );
        eprintln!(
            "context oracle (RtlRestoreContext, CONTEXT_FULL): landed at the planted Rip with {ours:x?} on both sides"
        );
    }

    /// A record without `CONTEXT_INTEGER`: what the host loads besides
    /// `Rip`, `Rsp` and the flags is measured here, and the shim does the
    /// same. **Measured 2026-09-18:** the host leaves `rbx`, `r15` and (with
    /// no `CONTEXT_FLOATING_POINT`) `xmm6` as they were — the flags rule the
    /// brief assumed — but lands with **`rax = 0`**, neither the record's
    /// `Rax` nor the register's previous value: its own scratch use of
    /// `rax` shows through when the integer set is not loaded. The shim
    /// does the same, and this pins it on both sides so a host build that
    /// changes it is reported here by name.
    #[test]
    fn a_control_only_restore_loads_what_the_host_loads() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        for (index, flags, name) in [
            (2u64, CONTEXT_CONTROL_ONLY, "CONTEXT_CONTROL"),
            (
                16,
                CONTEXT_CONTROL_ONLY | 0x8,
                "CONTEXT_CONTROL | CONTEXT_FLOATING_POINT",
            ),
        ] {
            let (theirs, ours) = restore_on_both_sides(index, flags);
            assert_eq!(theirs.flags, KNOWN_FLAGS, "{name}: the host loads EFlags");
            assert_eq!(theirs.rbx, GARBAGE, "{name}: the host leaves rbx alone");
            assert_eq!(theirs.r15, GARBAGE, "{name}: the host leaves r15 alone");
            assert_eq!(theirs.rax, 0, "{name}: the host lands with rax = 0");
            if flags & 0x8 != 0 {
                assert_eq!(
                    theirs.xmm6_low, RESTORED_XMM6,
                    "{name}: the host loads xmm6"
                );
            } else {
                assert_eq!(
                    theirs.xmm6_low, GARBAGE,
                    "{name}: the host leaves xmm6 alone"
                );
            }
            assert_eq!(
                ours, theirs,
                "{name}: the shim landed with (left) what the host did not (right)"
            );
            eprintln!(
                "context oracle (RtlRestoreContext, {name}): the host lands with Rax {:#x}, Rbx {:#x}, R15 {:#x}, Xmm6 {:#x} (planted {RESTORED_RAX:#x}, {RESTORED_RBX:#x}, {RESTORED_R15:#x}, {RESTORED_XMM6:#x}; garbage {GARBAGE:#x}); the shim agrees",
                theirs.rax, theirs.rbx, theirs.r15, theirs.xmm6_low
            );
        }
    }

    // -----------------------------------------------------------------------
    // RtlUnwindEx: a synthetic module of three frames
    // -----------------------------------------------------------------------

    /// The synthetic module: a PE32+ header at its base, the three stubs
    /// from `+0x1000`, their `UNWIND_INFO`s from `+0x2000`, the
    /// `RUNTIME_FUNCTION`s from `+0x3000`; `SYNTH_SIZE` in all.
    const SYNTH_SIZE: usize = 0x4000;
    const SYNTH_CODE: u32 = 0x1000;
    const SYNTH_INFO: u32 = 0x2000;
    const SYNTH_ENTRIES: u32 = 0x3000;
    const OUTER: u32 = SYNTH_CODE;
    const INNER: u32 = SYNTH_CODE + 0x100;
    const INNERMOST: u32 = SYNTH_CODE + 0x200;
    /// A `ret`, for a handler RVA that is never called.
    const HANDLER_STUB: u32 = SYNTH_CODE + 0x300;

    /// Scratch slots the three frames share (`r15` holds the scratch).
    const UX_UNWIND_EX: i32 = 0x00;
    const UX_RECORD: i32 = 0x08;
    const UX_TARGET_IP: i32 = 0x10;
    const UX_TARGET_FRAME: i32 = 0x40;
    const UX_RETURNED_NORMALLY: i32 = 0x48;
    const UX_ARRIVED: i32 = 0x50;
    /// Six qwords: the target frame from its first push up, i.e. r15, r12,
    /// rsi, rbx, rbp as pushed, then its return address.
    const UX_FRAME_COPY: i32 = 0x90;
    /// What `inner`'s unwind handler recorded when the unwind called it:
    /// a hit count, the record's code and flags, the establisher frame,
    /// the dispatcher context's `ControlPc` and `TargetIp`, and `rsp` at
    /// entry.
    const UX_HANDLER_HITS: i32 = 0xc0;
    const UX_HANDLER_CODE: i32 = 0xc8;
    const UX_HANDLER_FLAGS: i32 = 0xd0;
    const UX_HANDLER_FRAME: i32 = 0xd8;
    const UX_HANDLER_CONTROL_PC: i32 = 0xe0;
    const UX_HANDLER_TARGET_IP: i32 = 0xe8;

    /// What `inner`'s unwind handler answers: `ExceptionContinueSearch`,
    /// as a language handler does on the unwind pass, or a value that is
    /// no disposition at all.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum HandlerAnswer {
        ContinueSearch,
        Garbage,
    }

    const OUTER_RBX: u64 = 0x0071_0000_0000_0003;
    const OUTER_RBP: u64 = 0x0071_0000_0000_0005;
    const OUTER_RSI: u64 = 0x0071_0000_0000_0006;
    const OUTER_R12: u64 = 0x0071_0000_0000_000C;
    const RETURN_VALUE: u64 = 0x0000_4E7E_0000_0001;

    /// What the target frame recorded when the unwind arrived.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Landing {
        rax: u64,
        rbx: u64,
        rbp: u64,
        rsi: u64,
        r12: u64,
        /// `rsp` at the landing minus the target frame.
        rsp_offset: u64,
    }

    /// The module on both sides, with `inner`'s info carrying `inner_flags`
    /// (and a handler RVA when they are not zero).
    struct SynthModule {
        base: u64,
        entries: u32,
    }

    fn build_synth_module(arena: &Arena, guest: &mut Guest, inner_flags: u8) -> SynthModule {
        build_synth_module_with(arena, guest, inner_flags, HandlerAnswer::ContinueSearch)
    }

    fn build_synth_module_with(
        arena: &Arena,
        guest: &mut Guest,
        inner_flags: u8,
        answer: HandlerAnswer,
    ) -> SynthModule {
        let base = arena.at(SYNTH);
        let scratch = arena.at(RECORDS + 0x2000);
        fill_both(arena, guest, base, SYNTH_SIZE, 0);

        // outer(rcx = record, rdx = RtlUnwindEx, r8 = scratch): five
        // pushes (r12 and r15 among them: it sets both and the host's
        // caller expects them back) and `sub rsp, 0x40`, the target frame,
        // then `call inner`.
        let outer_at = base + u64::from(OUTER);
        let (outer_bytes, outer_labels) = assemble(outer_at, |a| {
            a.push(rbp)?;
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(r12)?;
            a.push(r15)?;
            a.sub(rsp, 0x40)?;
            a.mov(ptr(r8 + UX_UNWIND_EX), rdx)?;
            a.mov(ptr(r8 + UX_RECORD), rcx)?;
            a.mov(ptr(r8 + UX_TARGET_FRAME), rsp)?;
            // A copy of the frame above the locals — the five pushes and
            // the return address — for the record comparison, since the
            // host stack below the caller does not survive the return.
            for slot in 0..6i32 {
                a.mov(rax, ptr(rsp + 0x40 + 8 * slot))?;
                a.mov(ptr(r8 + UX_FRAME_COPY + 8 * slot), rax)?;
            }
            a.mov(r15, r8)?;
            a.mov(rbx, OUTER_RBX)?;
            a.mov(rbp, OUTER_RBP)?;
            a.mov(rsi, OUTER_RSI)?;
            a.mov(r12, OUTER_R12)?;
            a.mov(rax, base + u64::from(INNER))?;
            a.call(rax)?;
            a.mov(qword_ptr(r15 + UX_RETURNED_NORMALLY), 1)?;
            let mut done = a.create_label();
            a.jmp(done)?;
            let mut target = a.create_label();
            a.set_label(&mut target)?;
            a.mov(ptr(r15 + UX_ARRIVED), rax)?;
            a.mov(ptr(r15 + UX_ARRIVED + 8), rbx)?;
            a.mov(ptr(r15 + UX_ARRIVED + 16), rbp)?;
            a.mov(ptr(r15 + UX_ARRIVED + 24), rsi)?;
            a.mov(ptr(r15 + UX_ARRIVED + 32), r12)?;
            a.mov(ptr(r15 + UX_ARRIVED + 40), rsp)?;
            a.set_label(&mut done)?;
            a.add(rsp, 0x40)?;
            a.pop(r15)?;
            a.pop(r12)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.pop(rbp)?;
            a.ret()?;
            Ok(vec![target])
        });
        let target_ip = outer_labels[0];
        put_both(arena, guest, outer_at, &outer_bytes);

        // inner: four pushes and `sub rsp, 0x38` (16-aligned for the call
        // below), garbage in the pushed
        // registers, `call innermost`, never returns normally.
        let inner_at = base + u64::from(INNER);
        let (inner_bytes, _) = assemble(inner_at, |a| {
            a.push(rbp)?;
            a.push(rbx)?;
            a.push(rsi)?;
            a.push(rdi)?;
            a.sub(rsp, 0x38)?;
            a.mov(rbx, GARBAGE)?;
            a.mov(rbp, GARBAGE)?;
            a.mov(rsi, GARBAGE)?;
            a.mov(rdi, GARBAGE)?;
            a.mov(rax, base + u64::from(INNERMOST))?;
            a.call(rax)?;
            a.ud2()?;
            a.add(rsp, 0x38)?;
            a.pop(rdi)?;
            a.pop(rsi)?;
            a.pop(rbx)?;
            a.pop(rbp)?;
            a.ret()?;
            Ok(vec![])
        });
        put_both(arena, guest, inner_at, &inner_bytes);

        // innermost: `push r12; sub rsp, 0x30`, garbage in r12, then
        // `RtlUnwindEx(TargetFrame, TargetIp, NULL, RETURN_VALUE, record, NULL)`.
        let innermost_at = base + u64::from(INNERMOST);
        let (innermost_bytes, _) = assemble(innermost_at, |a| {
            a.push(r12)?;
            a.sub(rsp, 0x30)?;
            a.mov(r12, GARBAGE)?;
            a.mov(rcx, ptr(r15 + UX_TARGET_FRAME))?;
            a.mov(rdx, ptr(r15 + UX_TARGET_IP))?;
            a.xor(r8d, r8d)?;
            a.mov(r9, RETURN_VALUE)?;
            a.mov(rax, ptr(r15 + UX_RECORD))?;
            a.mov(ptr(rsp + 0x20), rax)?;
            a.mov(qword_ptr(rsp + 0x28), 0)?;
            a.call(qword_ptr(r15 + UX_UNWIND_EX))?;
            a.ud2()?;
            a.add(rsp, 0x30)?;
            a.pop(r12)?;
            a.ret()?;
            Ok(vec![])
        });
        put_both(arena, guest, innermost_at, &innermost_bytes);

        // inner's language handler, called on the unwind pass when its info
        // carries `UNW_FLAG_UHANDLER`:
        // `handler(rcx = record, rdx = establisher, r8 = context, r9 = dispatcher)`
        // records what it was handed and answers `ExceptionContinueSearch`
        // — or garbage, for the refusal case. A leaf: no frame, no entry.
        let handler_at = base + u64::from(HANDLER_STUB);
        let (handler_bytes, _) = assemble(handler_at, |a| {
            a.mov(rax, scratch)?;
            a.inc(qword_ptr(rax + UX_HANDLER_HITS))?;
            a.mov(r10d, dword_ptr(rcx))?;
            a.mov(ptr(rax + UX_HANDLER_CODE), r10)?;
            a.mov(r10d, dword_ptr(rcx + 4))?;
            a.mov(ptr(rax + UX_HANDLER_FLAGS), r10)?;
            a.mov(ptr(rax + UX_HANDLER_FRAME), rdx)?;
            a.mov(r10, ptr(r9))?;
            a.mov(ptr(rax + UX_HANDLER_CONTROL_PC), r10)?;
            a.mov(r10, ptr(r9 + 0x20))?;
            a.mov(ptr(rax + UX_HANDLER_TARGET_IP), r10)?;
            match answer {
                HandlerAnswer::ContinueSearch => a.mov(eax, 1)?,
                HandlerAnswer::Garbage => a.mov(rax, 0x0BAD_0BAD_0000_0007u64)?,
            }
            a.ret()?;
            Ok(vec![])
        });
        put_both(arena, guest, handler_at, &handler_bytes);

        // The unwind infos, last code first as the file stores them.
        let outer_info = fx::unwind_info(
            1,
            0,
            11,
            None,
            &[
                fx::code(11, fx::UWOP_ALLOC_SMALL, 7),
                fx::code(7, fx::UWOP_PUSH_NONVOL, fx::R15),
                fx::code(5, fx::UWOP_PUSH_NONVOL, fx::R12),
                fx::code(3, fx::UWOP_PUSH_NONVOL, fx::RSI),
                fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
            ],
            Trailer::None,
        );
        let inner_trailer = if inner_flags == 0 {
            Trailer::None
        } else {
            Trailer::Handler(HANDLER_STUB, &[0, 0, 0, 0])
        };
        let inner_info = fx::unwind_info(
            1,
            inner_flags,
            8,
            None,
            &[
                fx::code(8, fx::UWOP_ALLOC_SMALL, 6),
                fx::code(4, fx::UWOP_PUSH_NONVOL, fx::RDI),
                fx::code(3, fx::UWOP_PUSH_NONVOL, fx::RSI),
                fx::code(2, fx::UWOP_PUSH_NONVOL, fx::RBX),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBP),
            ],
            inner_trailer,
        );
        let innermost_info = fx::unwind_info(
            1,
            0,
            6,
            None,
            &[
                fx::code(6, fx::UWOP_ALLOC_SMALL, 5),
                fx::code(2, fx::UWOP_PUSH_NONVOL, fx::R12),
            ],
            Trailer::None,
        );
        let mut info_rva = SYNTH_INFO;
        let mut entries = Vec::new();
        for (begin, length, info) in [
            (OUTER, outer_bytes.len() as u32, &outer_info),
            (INNER, inner_bytes.len() as u32, &inner_info),
            (INNERMOST, innermost_bytes.len() as u32, &innermost_info),
        ] {
            put_both(arena, guest, base + u64::from(info_rva), info);
            entries.extend_from_slice(&fx::runtime_function(begin, begin + length, info_rva));
            info_rva += (info.len() as u32).next_multiple_of(4);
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

        // The host finds the frames through a dynamic table; the guest
        // through the environment's module list and the header.
        // SAFETY: the table lives in the arena, holds three twelve-byte
        // entries in begin order, and the base is the arena block.
        let registered = unsafe {
            win32::RtlAddFunctionTable((base + u64::from(SYNTH_ENTRIES)) as *const u8, 3, base)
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
                name: "synthetic-frames.dll".to_string(),
                base_address: base,
                size: SYNTH_SIZE as u64,
                path: None,
            });

        // The target ip the innermost frame will name.
        put_both(
            arena,
            guest,
            arena.at(RECORDS + 0x2000 + UX_TARGET_IP as u64),
            &target_ip.to_le_bytes(),
        );
        SynthModule {
            base,
            entries: SYNTH_ENTRIES,
        }
    }

    fn landing(bytes: &[u8], target_frame: u64) -> Landing {
        Landing {
            rax: u64_at(bytes, 0),
            rbx: u64_at(bytes, 8),
            rbp: u64_at(bytes, 16),
            rsi: u64_at(bytes, 24),
            r12: u64_at(bytes, 32),
            rsp_offset: u64_at(bytes, 40).wrapping_sub(target_frame),
        }
    }

    /// Three frames deep, `RtlUnwindEx` to the outermost: the run continues
    /// at `TargetIp` inside the target frame with `Rax = ReturnValue`, the
    /// target frame's own `rsp`, and the nonvolatiles the two inner frames
    /// pushed restored to the target frame's values — on both sides.
    #[test]
    fn an_unwind_through_frames_without_handlers_lands_where_the_host_lands() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(3);
        let mut guest = Guest::bare(&arena);
        let module = build_synth_module(&arena, &mut guest, 0);
        let record = arena.at(RECORDS);
        let scratch = arena.at(RECORDS + 0x2000);
        fill_both(&arena, &mut guest, record, CONTEXT_SIZE, 0xcc);
        // (`scratch + UX_TARGET_IP` was written by the builder.)
        fill_both(&arena, &mut guest, scratch + UX_ARRIVED as u64, 48, 0xcc);
        arena.host_put(scratch + UX_RETURNED_NORMALLY as u64, &[0; 8]);
        guest.put(scratch + UX_RETURNED_NORMALLY as u64, &[0; 8]);

        let outer = module.base + u64::from(OUTER);
        let host_unwind_ex = ntdll_export(c"RtlUnwindEx");
        // SAFETY: `outer` is complete machine code with registered unwind
        // data; the unwind lands inside its live frame, which it tears down.
        let outer_fn: win32::Stub = unsafe { std::mem::transmute(outer) };
        // SAFETY: as above.
        unsafe { outer_fn(record, host_unwind_ex, scratch, 0) };
        assert_eq!(
            arena.host_u64(scratch + UX_RETURNED_NORMALLY as u64),
            0,
            "on the host, `inner` returned normally: RtlUnwindEx did not unwind"
        );
        let host_target_frame = arena.host_u64(scratch + UX_TARGET_FRAME as u64);
        let theirs = landing(
            &arena.host_read(scratch + UX_ARRIVED as u64, 48),
            host_target_frame,
        );
        let host_record = arena.host_read(record, CONTEXT_SIZE);

        let unwind_ex = guest.trampoline("RtlUnwindEx");
        guest
            .run(
                outer,
                vec![
                    ArgumentType::Pointer(record),
                    ArgumentType::Integer(unwind_ex),
                    ArgumentType::Pointer(scratch),
                    ArgumentType::Integer(0),
                ],
            )
            .unwrap_or_else(|error| panic!("the RtlUnwindEx shim failed: {error}"));
        assert_eq!(
            guest.u64(scratch + UX_RETURNED_NORMALLY as u64),
            0,
            "under the emulator, `inner` returned normally: the shim did not continue at TargetIp"
        );
        let guest_target_frame = guest.u64(scratch + UX_TARGET_FRAME as u64);
        let ours = landing(
            &guest.read(scratch + UX_ARRIVED as u64, 48),
            guest_target_frame,
        );
        let guest_record = guest.read(record, CONTEXT_SIZE);

        assert_eq!(
            theirs.rax, RETURN_VALUE,
            "the host lands with Rax = ReturnValue"
        );
        assert_eq!(
            theirs.rbx, OUTER_RBX,
            "the host restores rbx to the target frame's"
        );
        assert_eq!(theirs.rbp, OUTER_RBP, "rbp");
        assert_eq!(theirs.rsi, OUTER_RSI, "rsi");
        assert_eq!(theirs.r12, OUTER_R12, "r12, pushed by the innermost frame");
        assert_eq!(
            theirs.rsp_offset, 0,
            "the host lands with rsp at the target frame"
        );
        assert_eq!(
            ours, theirs,
            "where the RtlUnwindEx shim landed (left) is not where the host landed (right)"
        );
        // The working record. **Measured 2026-09-18, and not what the brief
        // said:** the host does not leave the target frame's context with
        // `Rip = TargetIp` in it — it leaves the context *one unwind past*
        // the target (the target's caller: `Rsp` at `target + 0x70` here,
        // the five pushed registers restored from the target's frame, `Rip`
        // the target's return address) with `Rax = ReturnValue` and the
        // capture's `ContextFlags`. The shim leaves the same, and each side
        // is checked structurally against its own stack, because the
        // caller's context differs between the sides by construction (a
        // Rust frame on the host, the executor's sentinel in the guest).
        let outer_frame_bytes = 5 * 8 + 0x40;
        let host_frame_copy = arena.host_read(scratch + UX_FRAME_COPY as u64, 48);
        let guest_frame_copy = guest.read(scratch + UX_FRAME_COPY as u64, 48);
        for (side, record, target_frame, frame_copy) in [
            ("host", &host_record, host_target_frame, &host_frame_copy),
            ("shim", &guest_record, guest_target_frame, &guest_frame_copy),
        ] {
            assert_eq!(
                u32_at(record, CONTEXT_FLAGS),
                CONTEXT_FULL_AND_SEGMENTS,
                "{side}: the record keeps the capture's ContextFlags"
            );
            assert_eq!(
                u64_at(record, CONTEXT_RSP),
                target_frame + outer_frame_bytes + 8,
                "{side}: the record's Rsp is the target's caller's"
            );
            assert_eq!(
                u64_at(record, CONTEXT_RIP),
                u64_at(frame_copy, 40),
                "{side}: the record's Rip is the target's return address, not TargetIp"
            );
            assert_eq!(
                u64_at(record, CONTEXT_RAX),
                RETURN_VALUE,
                "{side}: the record's Rax is ReturnValue"
            );
            // The pushes, top of the frame first: r15, r12, rsi, rbx, rbp.
            for (offset, what, slot) in [
                (CONTEXT_R15, "R15", 0),
                (CONTEXT_R12, "R12", 1),
                (CONTEXT_RSI, "Rsi", 2),
                (CONTEXT_RBX, "Rbx", 3),
                (CONTEXT_RBP, "Rbp", 4),
            ] {
                assert_eq!(
                    u64_at(record, offset),
                    u64_at(frame_copy, slot * 8),
                    "{side}: the record's {what} is the value the target frame pushed"
                );
            }
        }
        let target_ip = arena.host_u64(scratch + UX_TARGET_IP as u64);
        assert_ne!(
            u64_at(&host_record, CONTEXT_RIP),
            target_ip,
            "the host's record does not carry TargetIp (measured)"
        );
        eprintln!(
            "context oracle (RtlUnwindEx): three frames unwound to the target on both sides, landing with {ours:x?}; the record left holds the target's caller with Rax = ReturnValue on both; entries at {:#x}",
            module.base + u64::from(module.entries)
        );
    }

    /// Three frames deep with `inner`'s info carrying `UNW_FLAG_UHANDLER`:
    /// the unwind calls its language handler on the way to the target —
    /// once, with a `STATUS_UNWIND` record built for the `NULL` one the
    /// caller passed, `EXCEPTION_UNWINDING` in its flags, `inner`'s
    /// establisher frame, and a dispatcher context whose `ControlPc` is the
    /// return address into `inner` and whose `TargetIp` is the target — and
    /// lands as before. Measured 2026-09-18 on both sides; until wave 5
    /// task 3 the shim refused such a frame by name, and this is the pin
    /// that refusal became. With `UNW_FLAG_EHANDLER` alone the handler is
    /// not called on the unwind pass, on either side.
    #[test]
    fn an_unwind_through_a_frame_with_an_unwind_handler_calls_it_as_the_host_does() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        for (index, flags, expected_hits) in [
            (20u64, fx::UNW_FLAG_UHANDLER, 1u64),
            (21, fx::UNW_FLAG_EHANDLER | fx::UNW_FLAG_UHANDLER, 1),
            (22, fx::UNW_FLAG_EHANDLER, 0),
        ] {
            let arena = Arena::new(index);
            let mut guest = Guest::bare(&arena);
            let module = build_synth_module(&arena, &mut guest, flags);
            let record = arena.at(RECORDS);
            let scratch = arena.at(RECORDS + 0x2000);
            fill_both(&arena, &mut guest, record, CONTEXT_SIZE, 0xcc);
            fill_both(&arena, &mut guest, scratch + UX_ARRIVED as u64, 48, 0xcc);
            let outer = module.base + u64::from(OUTER);
            let inner_return = {
                // The return address into `inner`: the byte after its
                // `call rax` — four one-byte pushes, a four-byte `sub rsp`,
                // four ten-byte `mov reg, imm64`s of the garbage, a ten-byte
                // `mov rax, imm64` and the two-byte `call rax`.
                let inner_at = module.base + u64::from(INNER);
                inner_at + 4 + 4 + 4 * 10 + 10 + 2
            };

            let host_unwind_ex = ntdll_export(c"RtlUnwindEx");
            // SAFETY: as in the no-handler case; the handler is a leaf that
            // writes only into the scratch page.
            let outer_fn: win32::Stub = unsafe { std::mem::transmute(outer) };
            // SAFETY: as above.
            unsafe { outer_fn(record, host_unwind_ex, scratch, 0) };
            let host_target_frame = arena.host_u64(scratch + UX_TARGET_FRAME as u64);
            let theirs = landing(
                &arena.host_read(scratch + UX_ARRIVED as u64, 48),
                host_target_frame,
            );
            let host_handler = arena.host_read(scratch + UX_HANDLER_HITS as u64, 48);

            let unwind_ex = guest.trampoline("RtlUnwindEx");
            guest
                .run(
                    outer,
                    vec![
                        ArgumentType::Pointer(record),
                        ArgumentType::Integer(unwind_ex),
                        ArgumentType::Pointer(scratch),
                        ArgumentType::Integer(0),
                    ],
                )
                .unwrap_or_else(|error| {
                    panic!("the RtlUnwindEx shim failed (inner flags {flags:#x}): {error}")
                });
            let guest_target_frame = guest.u64(scratch + UX_TARGET_FRAME as u64);
            let ours = landing(
                &guest.read(scratch + UX_ARRIVED as u64, 48),
                guest_target_frame,
            );
            let guest_handler = guest.read(scratch + UX_HANDLER_HITS as u64, 48);

            assert_eq!(
                ours, theirs,
                "inner flags {flags:#x}: where the shim landed (left) is not where the host landed (right)"
            );
            assert_eq!(
                u64_at(&host_handler, 0),
                expected_hits,
                "inner flags {flags:#x}: the host called the unwind handler this many times"
            );
            assert_eq!(
                u64_at(&guest_handler, 0),
                expected_hits,
                "inner flags {flags:#x}: the shim called the unwind handler this many times"
            );
            if expected_hits == 0 {
                eprintln!(
                    "context oracle (RtlUnwindEx, inner flags {flags:#x}): the handler is not called on the unwind pass, on either side"
                );
                continue;
            }
            // The record and dispatcher context the handler was handed,
            // pinned on the host first.
            assert_eq!(
                u64_at(&host_handler, 8) as u32,
                0xC000_0027,
                "the host builds a STATUS_UNWIND record for a NULL ExceptionRecord"
            );
            assert_eq!(
                u64_at(&host_handler, 16) as u32,
                0x2,
                "the host's record carries EXCEPTION_UNWINDING alone for a non-target frame"
            );
            assert_eq!(
                u64_at(&host_handler, 32),
                inner_return,
                "the host's DispatcherContext.ControlPc is the return address into inner"
            );
            let target_ip = arena.host_u64(scratch + UX_TARGET_IP as u64);
            assert_eq!(
                u64_at(&host_handler, 40),
                target_ip,
                "the host's DispatcherContext.TargetIp is the target"
            );
            // inner's frame: four pushes and 0x38 below its return address,
            // which sits one slot below the target frame's 0x40 locals…
            // stated as an offset from the target frame, the same on both
            // sides by construction.
            let host_frame = u64_at(&host_handler, 24).wrapping_sub(host_target_frame);
            let guest_frame = u64_at(&guest_handler, 24).wrapping_sub(guest_target_frame);
            assert_eq!(
                host_frame,
                (-(8i64 + 4 * 8 + 0x38)) as u64,
                "the host's establisher frame for inner is inner's rsp after its prologue"
            );
            for (offset, what) in [
                (8, "ExceptionCode"),
                (16, "ExceptionFlags"),
                (32, "DispatcherContext.ControlPc"),
                (40, "DispatcherContext.TargetIp"),
            ] {
                assert_eq!(
                    u64_at(&guest_handler, offset),
                    u64_at(&host_handler, offset),
                    "inner flags {flags:#x}: the shim's handler saw a different {what} (left) from the host's (right)"
                );
            }
            assert_eq!(
                guest_frame, host_frame,
                "the shim's establisher frame for inner (left, relative to the target frame) is not the host's (right)"
            );
            eprintln!(
                "context oracle (RtlUnwindEx, inner flags {flags:#x}): the unwind handler was called once on both sides with STATUS_UNWIND, flags {:#x}, ControlPc {inner_return:#x}, TargetIp {target_ip:#x}, establisher target-{host_frame:#x}; landed with {ours:x?} on both",
                u64_at(&host_handler, 16),
                host_frame = host_frame.wrapping_neg()
            );
        }
    }

    /// The refusals the walk makes, each by name: an unwind handler that
    /// answers no disposition (`STATUS_INVALID_DISPOSITION` on the host), a
    /// `NULL` target (an exit unwind), a target the walk passes, a walk
    /// that runs off a stack, and one that exceeds the frame cap.
    /// Guest-only — the host raises for these, which a native call cannot
    /// catch — but the module is the one the host unwound above.
    #[test]
    fn the_walk_refuses_what_it_cannot_unwind_by_name() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        // `ret_chain`: how many slots above `outer`'s frame — its own
        // return address first — are overwritten with the address of a
        // bare `ret`, so the walk past `outer` meets leaf frames rather
        // than the executor's return sentinel, at which the walk now stops
        // by name (task 3). A chain longer than the cap is the cap's case;
        // a short one on a stack with nothing mapped above it is the
        // off-the-stack case.
        let refusal = |index: u64,
                       inner_flags: u8,
                       target_frame: Option<u64>,
                       tiny_stack: bool,
                       ret_chain: u32|
         -> String {
            let arena = Arena::new(index);
            let mut guest = Guest::bare(&arena);
            let answer = if inner_flags == 0 {
                HandlerAnswer::ContinueSearch
            } else {
                HandlerAnswer::Garbage
            };
            let module = build_synth_module_with(&arena, &mut guest, inner_flags, answer);
            let record = arena.at(RECORDS);
            let scratch = arena.at(RECORDS + 0x2000);
            guest.fill(record, CONTEXT_SIZE, 0xcc);
            let outer = module.base + u64::from(OUTER);
            // A bare `ret`, for the leaf chain.
            let ret_stub = module.base + u64::from(HANDLER_STUB) + 0x80;
            guest.put(ret_stub, &[0xc3]);
            // The builder's `outer` names its own frame as the target; a
            // case that wants another target gets an `outer` that stores
            // that constant instead and never expects to be landed in.
            if let Some(target) = target_frame {
                let (bytes, _) = assemble(outer, |a| {
                    a.push(rbp)?;
                    a.push(rbx)?;
                    a.push(rsi)?;
                    a.push(r12)?;
                    a.push(r15)?;
                    a.sub(rsp, 0x40)?;
                    a.mov(ptr(r8 + UX_UNWIND_EX), rdx)?;
                    a.mov(ptr(r8 + UX_RECORD), rcx)?;
                    a.mov(rax, target)?;
                    a.mov(ptr(r8 + UX_TARGET_FRAME), rax)?;
                    if ret_chain > 0 {
                        // Overwrite the return address and the slots above
                        // it with the `ret` stub.
                        a.lea(rdi, ptr(rsp + 0x40 + 5 * 8))?;
                        a.mov(rax, ret_stub)?;
                        a.mov(ecx, ret_chain)?;
                        a.rep().stosq()?;
                    }
                    a.mov(r15, r8)?;
                    a.mov(rax, module.base + u64::from(INNER))?;
                    a.call(rax)?;
                    a.ud2()?;
                    a.add(rsp, 0x40)?;
                    a.pop(r15)?;
                    a.pop(r12)?;
                    a.pop(rsi)?;
                    a.pop(rbx)?;
                    a.pop(rbp)?;
                    a.ret()?;
                    Ok(vec![])
                });
                guest.put(outer, &bytes);
            }
            if tiny_stack {
                // A page with nothing mapped above it: the chain runs there
                // and a walk past `outer`'s return address leaves it.
                let top = arena.at(TINY_STACK) + 0x1000;
                guest
                    .executor
                    .vm_context
                    .engine
                    .memory
                    .unmap(top, 0x1000)
                    .unwrap();
                guest
                    .executor
                    .vm_context
                    .engine
                    .reg_write(Register::RSP, top - 0x40);
            }
            let unwind_ex = guest.trampoline("RtlUnwindEx");
            guest
                .run(
                    outer,
                    vec![
                        ArgumentType::Pointer(record),
                        ArgumentType::Integer(unwind_ex),
                        ArgumentType::Pointer(scratch),
                        ArgumentType::Integer(0),
                    ],
                )
                .expect_err("the walk must fail the run")
        };

        let handler = refusal(4, fx::UNW_FLAG_UHANDLER, None, false, 0);
        for needle in [
            "RtlUnwindEx",
            "the unwind handler at",
            "frame 1",
            "answered 0x7",
            "STATUS_INVALID_DISPOSITION",
        ] {
            assert!(
                handler.contains(needle),
                "the invalid-disposition refusal must say `{needle}`; it says: {handler}"
            );
        }
        let exit = refusal(5, 0, Some(0), false, 0);
        for needle in ["RtlUnwindEx", "TargetFrame is NULL", "exit unwind"] {
            assert!(
                exit.contains(needle),
                "the exit-unwind refusal must say `{needle}`; it says: {exit}"
            );
        }
        let passed = refusal(6, 0, Some(8), false, 0);
        for needle in ["RtlUnwindEx", "frame 0", "passed the target"] {
            assert!(
                passed.contains(needle),
                "the passed-target refusal must say `{needle}`; it says: {passed}"
            );
        }
        let off = refusal(7, 0, Some(0x7fff_ffff_fff0), true, 4);
        for needle in ["RtlUnwindEx", "ran off the stack", "leaf"] {
            assert!(
                off.contains(needle),
                "the off-the-stack refusal must say `{needle}`; it says: {off}"
            );
        }
        let capped = refusal(8, 0, Some(0x7fff_ffff_fff0), false, 100);
        for needle in ["RtlUnwindEx", "walked 64 frames", "not on this stack"] {
            assert!(
                capped.contains(needle),
                "the frame-cap refusal must say `{needle}`; it says: {capped}"
            );
        }
        eprintln!(
            "context oracle (RtlUnwindEx refusals): an invalid disposition, exit unwind, passed target, off the stack and the 64-frame cap are each refused by name"
        );
    }

    // -----------------------------------------------------------------------
    // RtlVirtualUnwind: the shim through its trampoline, against the host
    // -----------------------------------------------------------------------

    /// A thunk forwarding eight arguments to `target`: the four register
    /// arguments as they are, the four stack arguments copied from the
    /// caller's slots (`[entry rsp + 0x28 …]`, above the return address and
    /// the shadow space) into this frame's call-site slots (`[rsp + 0x20 …]`,
    /// above the shadow space alone).
    fn forwarding_thunk_8(address: u64, target: u64) -> Vec<u8> {
        let (bytes, _) = assemble(address, |a| {
            a.sub(rsp, 0x48)?;
            for i in 0..4i32 {
                a.mov(rax, ptr(rsp + 0x48 + 0x28 + 8 * i))?;
                a.mov(ptr(rsp + 0x20 + 8 * i), rax)?;
            }
            a.mov(rax, target)?;
            a.call(rax)?;
            a.add(rsp, 0x48)?;
            a.ret()?;
            Ok(vec![])
        });
        bytes
    }

    /// The starting record both sides are handed: `CONTEXT_ALL`, `Rsp`
    /// inside the pattern stack, the nonvolatiles spaced above it, the rest
    /// recognisable — task 1's starting frame, as bytes.
    fn starting_record(rip: u64, stack_pointer: u64) -> Vec<u8> {
        let mut record = vec![0u8; CONTEXT_SIZE];
        record[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&CONTEXT_ALL.to_le_bytes());
        let gpr: [u64; 16] = [
            0xA0A0_A0A0_A0A0_A0A0,
            0xC1C1_C1C1_C1C1_C1C1,
            0xD2D2_D2D2_D2D2_D2D2,
            stack_pointer + REGISTER_SPACING,
            stack_pointer,
            stack_pointer + 2 * REGISTER_SPACING,
            stack_pointer + 3 * REGISTER_SPACING,
            stack_pointer + 4 * REGISTER_SPACING,
            0x0808_0808_0808_0808,
            0x0909_0909_0909_0909,
            0x0A0A_0A0A_0A0A_0A0A,
            0x0B0B_0B0B_0B0B_0B0B,
            stack_pointer + 5 * REGISTER_SPACING,
            stack_pointer + 6 * REGISTER_SPACING,
            stack_pointer + 7 * REGISTER_SPACING,
            stack_pointer + 8 * REGISTER_SPACING,
        ];
        for (index, value) in gpr.iter().enumerate() {
            let at = CONTEXT_RAX + index * 8;
            record[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        record[CONTEXT_RIP..CONTEXT_RIP + 8].copy_from_slice(&rip.to_le_bytes());
        for index in 0..16usize {
            let value = (0xF0u128 + index as u128) << 120
                | 0x0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0F0F_0000
                | index as u128;
            let at = CONTEXT_XMM0 + index * 16;
            record[at..at + 16].copy_from_slice(&value.to_le_bytes());
        }
        record
    }

    /// What one side answered for a probe.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Answer {
        record: Vec<u8>,
        handler: Option<u64>,
        handler_data: u64,
        establisher_frame: u64,
        pointers: [u64; POINTERS_SLOTS],
    }

    impl Answer {
        fn filled_pointers(&self) -> Vec<(&'static str, u64)> {
            self.pointers
                .iter()
                .enumerate()
                .filter(|(_, slot)| **slot != SENTINEL)
                .map(|(index, slot)| (POINTER_NAMES[index], *slot))
                .collect()
        }
    }

    /// One probe on the host: `RtlVirtualUnwind(handler_type, base, pc,
    /// entry, record, &data, &frame, pointers)` with the record and the
    /// pointers in the arena.
    // Eight arguments: the eight `RtlVirtualUnwind` takes, in its order.
    #[allow(clippy::too_many_arguments)]
    fn host_probe(
        arena: &Arena,
        unwind: win32::RtlVirtualUnwind,
        handler_type: u32,
        base: u64,
        control_pc: u64,
        entry_address: u64,
        record: u64,
        pointers: u64,
    ) -> Answer {
        let mut handler_data = SENTINEL;
        let mut establisher_frame = SENTINEL;
        // SAFETY: the entry is a RUNTIME_FUNCTION in a live image or the
        // arena, the record and the pointer block are in the arena, the two
        // out-slots are live locals, and the stack the record points into is
        // sized so no replay reaches past it.
        let handler = unsafe {
            unwind(
                handler_type,
                base,
                control_pc,
                entry_address as *const u8,
                record as *mut u8,
                &mut handler_data,
                &mut establisher_frame,
                pointers as *mut u64,
            )
        };
        let raw = arena.host_read(pointers, POINTERS_SLOTS * 8);
        Answer {
            record: arena.host_read(record, CONTEXT_SIZE),
            handler: (!handler.is_null()).then_some(handler as u64),
            handler_data,
            establisher_frame,
            pointers: std::array::from_fn(|index| u64_at(&raw, index * 8)),
        }
    }

    /// The same probe through the shim's trampoline, with the two out-slots
    /// in the arena beside the record.
    #[allow(clippy::too_many_arguments)]
    fn guest_probe(
        guest: &mut Guest,
        thunk: u64,
        handler_type: u32,
        base: u64,
        control_pc: u64,
        entry_address: u64,
        record: u64,
        pointers: u64,
    ) -> Result<Answer, String> {
        let handler_data_slot = record + CONTEXT_SIZE as u64;
        let establisher_slot = handler_data_slot + 8;
        guest.put(handler_data_slot, &SENTINEL.to_le_bytes());
        guest.put(establisher_slot, &SENTINEL.to_le_bytes());
        let handler = guest.run(
            thunk,
            vec![
                ArgumentType::Integer(u64::from(handler_type)),
                ArgumentType::Integer(base),
                ArgumentType::Integer(control_pc),
                ArgumentType::Pointer(entry_address),
                ArgumentType::Pointer(record),
                ArgumentType::Pointer(handler_data_slot),
                ArgumentType::Pointer(establisher_slot),
                ArgumentType::Pointer(pointers),
            ],
        )?;
        let raw = guest.read(pointers, POINTERS_SLOTS * 8);
        Ok(Answer {
            record: guest.read(record, CONTEXT_SIZE),
            handler: (handler != 0).then_some(handler),
            handler_data: guest.u64(handler_data_slot),
            establisher_frame: guest.u64(establisher_slot),
            pointers: std::array::from_fn(|index| u64_at(&raw, index * 8)),
        })
    }

    /// The two answers agree: the record byte for byte, the handler (as an
    /// RVA of each side's image), `*HandlerData` likewise, the establisher
    /// frame, and the thirty-two pointer slots as values.
    fn assert_answers_agree(
        ours: &Answer,
        theirs: &Answer,
        our_base: u64,
        their_base: u64,
        what: &str,
    ) {
        assert_records_agree(&ours.record, &theirs.record, &[], what);
        let rva = |value: u64, base: u64| value.wrapping_sub(base);
        assert_eq!(
            ours.handler.map(|h| rva(h, our_base)),
            theirs.handler.map(|h| rva(h, their_base)),
            "{what}: the shim's handler (left, RVA) and the host's (right)"
        );
        let data = |value: u64, base: u64| {
            if value == SENTINEL {
                None
            } else {
                Some(rva(value, base))
            }
        };
        assert_eq!(
            data(ours.handler_data, our_base),
            data(theirs.handler_data, their_base),
            "{what}: the shim's *HandlerData (left, RVA; None = left alone) and the host's (right)"
        );
        assert_eq!(
            ours.establisher_frame, theirs.establisher_frame,
            "{what}: the shim's *EstablisherFrame (left) and the host's (right)"
        );
        assert_eq!(
            ours.filled_pointers(),
            theirs.filled_pointers(),
            "{what}: the KNONVOLATILE_CONTEXT_POINTERS slots the shim filled (left) and the host filled (right)"
        );
    }

    /// The pattern stack on both sides, and `Rsp` inside it.
    fn pattern_stack(arena: &Arena, guest: &mut Guest) -> u64 {
        let stack = arena.at(PATTERN);
        let pattern = counting_pattern(stack, PATTERN_SIZE);
        put_both(arena, guest, stack, &pattern);
        stack + PATTERN_RSP
    }

    /// Probe both sides at `control_pc` and compare.
    #[allow(clippy::too_many_arguments)]
    fn compare_probe(
        arena: &Arena,
        guest: &mut Guest,
        unwind: win32::RtlVirtualUnwind,
        thunk: u64,
        handler_type: u32,
        (our_base, their_base): (u64, u64),
        rva: u32,
        (our_entry, their_entry): (u64, u64),
        stack_pointer: u64,
        what: &str,
    ) -> Answer {
        let record = arena.at(RECORDS);
        let pointers = arena.at(RECORDS + 0x1000);
        let their_record = starting_record(their_base + u64::from(rva), stack_pointer);
        let our_record = starting_record(our_base + u64::from(rva), stack_pointer);
        let sentinels: Vec<u8> = SENTINEL.to_le_bytes().repeat(POINTERS_SLOTS);
        arena.host_put(record, &their_record);
        arena.host_put(pointers, &sentinels);
        let theirs = host_probe(
            arena,
            unwind,
            handler_type,
            their_base,
            their_base + u64::from(rva),
            their_entry,
            record,
            pointers,
        );
        guest.put(record, &our_record);
        guest.put(pointers, &sentinels);
        let ours = guest_probe(
            guest,
            thunk,
            handler_type,
            our_base,
            our_base + u64::from(rva),
            our_entry,
            record,
            pointers,
        )
        .unwrap_or_else(|error| panic!("{what}: the host unwound it and the shim failed: {error}"));
        // Every address the unwound record holds is a stack address — the
        // return address and every restored register come out of the
        // pattern buffer, which sits at one address on both sides — so the
        // record is compared as bytes, `Rip` included; a `Rip` that landed
        // inside either image would be a case this comparison cannot make.
        let our_rip = u64_at(&ours.record, CONTEXT_RIP);
        assert!(
            our_base == their_base || !(our_base..our_base + (1 << 32)).contains(&our_rip),
            "{what}: the unwound Rip {our_rip:#x} is inside the guest image; the record comparison assumes stack addresses"
        );
        assert_answers_agree(&ours, &theirs, our_base, their_base, what);
        theirs
    }

    /// The canonical fixture and a `SAVE_XMM128` one, probed at every byte
    /// under every handler type with a non-`NULL` `ContextPointers`, against
    /// the host; the pointer slots pinned by hand at the offsets the module
    /// docs of `rdex::unwind` cite.
    #[test]
    fn the_fixtures_unwind_through_the_shim_as_the_host_unwinds_them() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let arena = Arena::new(9);
        let mut guest = Guest::bare(&arena);
        let stack_pointer = pattern_stack(&arena, &mut guest);
        let base = arena.at(SYNTH);
        fill_both(&arena, &mut guest, base, SYNTH_SIZE, 0);

        // The canonical function at +0x1000, its info at +0x2000, its
        // entry at +0x3000.
        put_both(&arena, &mut guest, base + 0x1000, &canonical::CODE);
        put_both(
            &arena,
            &mut guest,
            base + 0x2000,
            &canonical::info(0, Trailer::None),
        );
        let canonical_end = 0x1000 + canonical::CODE.len() as u32;
        put_both(
            &arena,
            &mut guest,
            base + 0x3000,
            &fx::runtime_function(0x1000, canonical_end, 0x2000),
        );
        // `push rbx; sub rsp, 0x40; movaps [rsp+0x20], xmm6; nop; nop;
        // add rsp, 0x40; pop rbx; ret` at +0x1100, info at +0x2100, entry
        // at +0x300c.
        let xmm_code: [u8; 18] = [
            0x53, 0x48, 0x83, 0xec, 0x40, 0x0f, 0x29, 0x74, 0x24, 0x20, 0x90, 0x90, 0x48, 0x83,
            0xc4, 0x40, 0x5b, 0xc3,
        ];
        put_both(&arena, &mut guest, base + 0x1100, &xmm_code);
        let xmm_info = fx::unwind_info(
            1,
            0,
            10,
            None,
            &[
                fx::code(10, fx::UWOP_SAVE_XMM128, 6),
                fx::slot(2),
                fx::code(5, fx::UWOP_ALLOC_SMALL, 7),
                fx::code(1, fx::UWOP_PUSH_NONVOL, fx::RBX),
            ],
            Trailer::None,
        );
        put_both(&arena, &mut guest, base + 0x2100, &xmm_info);
        put_both(
            &arena,
            &mut guest,
            base + 0x300c,
            &fx::runtime_function(0x1100, 0x1100 + xmm_code.len() as u32, 0x2100),
        );

        let target = guest.trampoline("RtlVirtualUnwind");
        let thunk = arena.at(CODE);
        guest.put(thunk, &forwarding_thunk_8(thunk, target));

        let mut probes = 0usize;
        let mut pinned = 0usize;
        for (entry_rva, begin, length, name) in [
            (
                0x3000u64,
                0x1000u32,
                canonical::CODE.len() as u32,
                "canonical",
            ),
            (0x300c, 0x1100, xmm_code.len() as u32, "xmm"),
        ] {
            for offset in 0..length {
                for handler_type in 0..3u32 {
                    let what =
                        format!("{name} fixture at offset {offset} (HandlerType {handler_type})");
                    let answer = compare_probe(
                        &arena,
                        &mut guest,
                        unwind,
                        thunk,
                        handler_type,
                        (base, base),
                        begin + offset,
                        (base + entry_rva, base + entry_rva),
                        stack_pointer,
                        &what,
                    );
                    probes += 1;
                    let filled = answer.filled_pointers();
                    let slot =
                        |name: &str| filled.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
                    let frame_register = stack_pointer + 2 * REGISTER_SPACING;
                    match (name, offset) {
                        // The prologue replayed from the body: rbx and rbp
                        // popped, rsi restored from the frame base.
                        ("canonical", 15 | 16) => {
                            let frame_base = frame_register - 0x20;
                            assert_eq!(slot("Rsi"), Some(frame_base + 0x28), "{what}: Rsi's slot");
                            assert_eq!(slot("Rbx"), Some(frame_base + 0x30), "{what}: Rbx's slot");
                            assert_eq!(slot("Rbp"), Some(frame_base + 0x38), "{what}: Rbp's slot");
                            assert_eq!(filled.len(), 3, "{what}: {filled:x?}");
                            pinned += 1;
                        }
                        // The epilogue emulated forward: the two pops fill
                        // their slots, rsi's is not touched.
                        ("canonical", 17) => {
                            assert_eq!(
                                slot("Rbx"),
                                Some(frame_register + 0x10),
                                "{what}: Rbx's slot on the epilogue path"
                            );
                            assert_eq!(
                                slot("Rbp"),
                                Some(frame_register + 0x18),
                                "{what}: Rbp's slot on the epilogue path"
                            );
                            assert_eq!(filled.len(), 2, "{what}: {filled:x?}");
                            pinned += 1;
                        }
                        ("canonical", 22) => {
                            assert_eq!(slot("Rbp"), Some(stack_pointer), "{what}: `pop rbp; ret`");
                            assert_eq!(filled.len(), 1, "{what}: {filled:x?}");
                            pinned += 1;
                        }
                        ("canonical", 0 | 23) => {
                            assert!(
                                filled.is_empty(),
                                "{what}: nothing restored, nothing filled: {filled:x?}"
                            );
                            pinned += 1;
                        }
                        ("xmm", 10 | 11) => {
                            assert_eq!(
                                slot("Xmm6"),
                                Some(stack_pointer + 0x20),
                                "{what}: Xmm6's slot"
                            );
                            assert_eq!(
                                slot("Rbx"),
                                Some(stack_pointer + 0x40),
                                "{what}: Rbx's slot"
                            );
                            assert_eq!(filled.len(), 2, "{what}: {filled:x?}");
                            pinned += 1;
                        }
                        _ => {}
                    }
                }
            }
        }
        assert!(probes >= 3 * (canonical::CODE.len() + xmm_code.len()));
        eprintln!(
            "context oracle (RtlVirtualUnwind, fixtures): {probes} probes agreed with the host, the KNONVOLATILE_CONTEXT_POINTERS slots among them; {pinned} pinned by hand"
        );
    }

    /// A guest's `ContextPointers` through the shim is the host's for a
    /// `UWOP_SAVE_NONVOL_FAR` too: no slot written for that register, though
    /// `Unwound::restored_from` names it. A near save of the same register
    /// writes its slot in either order, and the far save takes nothing back.
    #[test]
    fn a_far_integer_save_writes_no_pointer_through_the_shim_as_on_the_host() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let arena = Arena::new(23);
        let mut guest = Guest::bare(&arena);
        let stack_pointer = pattern_stack(&arena, &mut guest);
        let base = arena.at(SYNTH);
        fill_both(&arena, &mut guest, base, SYNTH_SIZE, 0);
        put_both(&arena, &mut guest, base + 0x1000, &[0x90; 0x60]);
        let far = |offset, reg| {
            [
                fx::code(offset, fx::UWOP_SAVE_NONVOL_FAR, reg),
                fx::slot(0x2340),
                fx::slot(0x0001),
            ]
        };
        let near = |offset, reg| [fx::code(offset, fx::UWOP_SAVE_NONVOL, reg), fx::slot(0x10)];
        let fixtures: [(&str, Vec<u16>, usize); 3] = [
            ("far alone", far(5, fx::R12).to_vec(), 0),
            (
                "far, then near, in file order",
                [&far(5, fx::R12)[..], &near(4, fx::R12)[..]].concat(),
                1,
            ),
            (
                "near, then far, in file order",
                [&near(5, fx::R12)[..], &far(4, fx::R12)[..]].concat(),
                1,
            ),
        ];
        let target = guest.trampoline("RtlVirtualUnwind");
        let thunk = arena.at(CODE);
        guest.put(thunk, &forwarding_thunk_8(thunk, target));
        for (index, (name, slots, filled)) in fixtures.iter().enumerate() {
            let index = index as u32;
            let info_rva = 0x2000 + 0x100 * index;
            let begin = 0x1000 + 0x20 * index;
            let info = fx::unwind_info(1, 0, 6, None, slots, Trailer::None);
            put_both(&arena, &mut guest, base + u64::from(info_rva), &info);
            let entry_rva = 0x3000 + 12 * u64::from(index);
            put_both(
                &arena,
                &mut guest,
                base + entry_rva,
                &fx::runtime_function(begin, begin + 0x20, info_rva),
            );
            let answer = compare_probe(
                &arena,
                &mut guest,
                unwind,
                thunk,
                0,
                (base, base),
                begin + 8,
                (base + entry_rva, base + entry_rva),
                stack_pointer,
                name,
            );
            assert_eq!(
                answer.filled_pointers().len(),
                *filled,
                "{name}: {:x?}",
                answer.filled_pointers()
            );
        }
    }

    /// A `FunctionEntry` that does not contain `ControlPc`: the host trusts
    /// the caller and answers as for a pc past the prologue (every code
    /// replayed) — pinned — and the shim refuses by name rather than answer
    /// for a frame nobody described.
    #[test]
    fn a_function_entry_that_does_not_contain_the_pc_is_answered_by_the_host_and_refused_by_the_shim()
     {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let arena = Arena::new(10);
        let mut guest = Guest::bare(&arena);
        let stack_pointer = pattern_stack(&arena, &mut guest);
        let base = arena.at(SYNTH);
        fill_both(&arena, &mut guest, base, SYNTH_SIZE, 0);
        put_both(&arena, &mut guest, base + 0x1000, &canonical::CODE);
        put_both(
            &arena,
            &mut guest,
            base + 0x2000,
            &canonical::info(0, Trailer::None),
        );
        let end = 0x1000 + canonical::CODE.len() as u32;
        put_both(
            &arena,
            &mut guest,
            base + 0x3000,
            &fx::runtime_function(0x1000, end, 0x2000),
        );
        // Two nops well past the entry's end, and two before its begin.
        put_both(&arena, &mut guest, base + 0x1100, &[0x90, 0x90]);
        put_both(&arena, &mut guest, base + 0x0f00, &[0x90, 0x90]);
        let target = guest.trampoline("RtlVirtualUnwind");
        let thunk = arena.at(CODE);
        guest.put(thunk, &forwarding_thunk_8(thunk, target));
        let record = arena.at(RECORDS);
        let pointers = arena.at(RECORDS + 0x1000);
        let sentinels: Vec<u8> = SENTINEL.to_le_bytes().repeat(POINTERS_SLOTS);

        // The reference: the host at the body, where the prologue is
        // complete and every code replays.
        arena.host_put(record, &starting_record(base + 0x1000 + 16, stack_pointer));
        arena.host_put(pointers, &sentinels);
        let at_body = host_probe(
            &arena,
            unwind,
            0,
            base,
            base + 0x1000 + 16,
            base + 0x3000,
            record,
            pointers,
        );

        for (rva, where_) in [
            (0x1100u64, "past the entry's end"),
            (0x0f00, "below the entry's begin"),
        ] {
            arena.host_put(record, &starting_record(base + rva, stack_pointer));
            arena.host_put(pointers, &sentinels);
            let wrong = host_probe(
                &arena,
                unwind,
                0,
                base,
                base + rva,
                base + 0x3000,
                record,
                pointers,
            );
            assert_eq!(
                (
                    &wrong.record[CONTEXT_RAX..CONTEXT_RIP],
                    wrong.establisher_frame,
                    wrong.filled_pointers()
                ),
                (
                    &at_body.record[CONTEXT_RAX..CONTEXT_RIP],
                    at_body.establisher_frame,
                    at_body.filled_pointers()
                ),
                "the host, handed the canonical entry for a pc {where_}, answered other than it answers at the body — the shim's refusal message describes a host that replays every code"
            );
            guest.put(record, &starting_record(base + rva, stack_pointer));
            guest.put(pointers, &sentinels);
            let error = guest_probe(
                &mut guest,
                thunk,
                0,
                base,
                base + rva,
                base + 0x3000,
                record,
                pointers,
            )
            .expect_err("the shim must refuse an entry that does not contain the pc");
            for needle in [
                "RtlVirtualUnwind",
                "is not inside the RUNTIME_FUNCTION",
                "the host trusts the caller",
                "RtlLookupFunctionEntry",
            ] {
                assert!(
                    error.contains(needle),
                    "the refusal for a pc {where_} must say `{needle}`; it says: {error}"
                );
            }
        }
        eprintln!(
            "context oracle (RtlVirtualUnwind, wrong entry): the host answers a pc past the end and one below the begin as it answers the body (Rip {:#x} of the pattern, establisher {:#x}); the shim refuses both by name",
            u64_at(&at_body.record, CONTEXT_RIP),
            at_body.establisher_frame
        );
    }

    /// The reference modules of the other unwind oracles.
    const REFERENCE_MODULES: &[(&str, &str)] = &[
        ("C:\\Windows\\System32\\wintrust.dll", "wintrust.dll"),
        ("C:\\Windows\\System32\\netapi32.dll", "netapi32.dll"),
        ("C:\\Windows\\System32\\winhttp.dll", "winhttp.dll"),
        ("C:\\Windows\\System32\\esent.dll", "esent.dll"),
    ];
    /// Every `PROBE_STRIDE`th entry, plus every flagged one, at three pcs.
    const PROBE_STRIDE: usize = 64;

    /// How far above `Rsp` replaying an info and its chain can read, from
    /// the reader's view of it — a bound for the host's sake, not an input
    /// to the comparison.
    fn reach(memory: &dyn MemoryTrait, base: u64, info_rva: u32) -> u64 {
        use rdex::UnwindCode;
        let mut total = 0u64;
        let mut rva = info_rva;
        for _ in 0..40 {
            let Ok(info) = read_unwind_info(memory, base, rva) else {
                return u64::MAX;
            };
            for code in &info.codes {
                total += match *code {
                    UnwindCode::PushNonvol { .. } => 8,
                    UnwindCode::AllocLarge { size, .. } | UnwindCode::AllocSmall { size, .. } => {
                        u64::from(size)
                    }
                    UnwindCode::SaveNonvol { disp, .. } => u64::from(disp) + 8,
                    UnwindCode::SaveXmm128 { disp, .. } => u64::from(disp) + 16,
                    UnwindCode::PushMachframe { .. } => 48,
                    _ => 0,
                };
            }
            match info.chained {
                Some(parent) => rva = parent.unwind_info,
                None => break,
            }
        }
        total + 9 * REGISTER_SPACING
    }

    /// The shim against the host on the shipped sample: every 64th entry and
    /// every flagged or version-2 one of the four reference modules, at
    /// `begin`, `begin + 1` and `begin + SizeOfProlog`, the handler type
    /// cycling, `ContextPointers` always supplied — the record, the handler,
    /// `*HandlerData`, `*EstablisherFrame` and the pointer slots compared.
    #[test]
    fn the_shim_unwinds_the_shipped_sample_as_the_host_does() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let unwind = rtl_virtual_unwind();
        let mut probes = 0usize;
        let mut functions = 0usize;
        let mut too_far = 0usize;
        let mut with_pointers = 0usize;
        let mut handlers = 0usize;
        let mut per_type: BTreeMap<u32, usize> = BTreeMap::new();

        for (index, (path, module)) in REFERENCE_MODULES.iter().enumerate() {
            let arena = Arena::new(11 + index as u64);
            let file = crate::host_files::read_or_panic(path);
            let image = rdex::PeImage::load(&file).unwrap();
            let table = read_pe_exception_directory(&image).unwrap();
            let directory_rva = image
                .data_directory(3)
                .expect("an x64 system DLL has an exception directory")
                .0;
            let their_base = host_module(module);
            let process: &'static PeProcess = Box::leak(Box::new(
                PeProcess::open(path).unwrap_or_else(|error| panic!("`{path}`: {error:#}")),
            ));
            let our_base = process.base();
            let mut guest = Guest::over(process, &arena);
            let stack_pointer = pattern_stack(&arena, &mut guest);
            let target = guest.trampoline("RtlVirtualUnwind");
            let thunk = arena.at(CODE);
            guest.put(thunk, &forwarding_thunk_8(thunk, target));
            let memory_reach: Vec<(usize, u64, u8, u8)> = {
                let memory = &guest.executor.vm_context.engine.memory;
                table
                    .iter()
                    .enumerate()
                    .filter(|(i, entry)| {
                        entry.begin < entry.end
                            && (i % PROBE_STRIDE == 0
                                || read_unwind_info(memory, our_base, entry.unwind_info)
                                    .map(|info| info.flags != 0 || info.version == 2)
                                    .unwrap_or(false))
                    })
                    .map(|(i, entry)| {
                        let info = read_unwind_info(memory, our_base, entry.unwind_info)
                            .unwrap_or_else(|error| {
                                panic!("`{module}` entry {i} {entry:?}: {error:#}")
                            });
                        (
                            i,
                            reach(memory, our_base, entry.unwind_info),
                            info.size_of_prolog,
                            info.version,
                        )
                    })
                    .collect()
            };
            for (i, reach, size_of_prolog, _version) in memory_reach {
                if reach > REACH_ROOM {
                    too_far += 1;
                    continue;
                }
                let entry: PeRuntimeFunction = table[i];
                let entry_offset = u64::from(directory_rva) + i as u64 * 12;
                let mut pcs = vec![entry.begin];
                if entry.begin + 1 < entry.end {
                    pcs.push(entry.begin + 1);
                }
                let after = entry.begin + u32::from(size_of_prolog);
                if size_of_prolog > 1 && after < entry.end {
                    pcs.push(after);
                }
                for rva in pcs {
                    let handler_type = (probes % 3) as u32;
                    let what = format!(
                        "`{module}` entry {i} {entry:?} at RVA {rva:#x} (HandlerType {handler_type})"
                    );
                    let answer = compare_probe(
                        &arena,
                        &mut guest,
                        unwind,
                        thunk,
                        handler_type,
                        (our_base, their_base),
                        rva,
                        (our_base + entry_offset, their_base + entry_offset),
                        stack_pointer,
                        &what,
                    );
                    probes += 1;
                    *per_type.entry(handler_type).or_default() += 1;
                    if !answer.filled_pointers().is_empty() {
                        with_pointers += 1;
                    }
                    if answer.handler.is_some() {
                        handlers += 1;
                    }
                }
                functions += 1;
            }
        }
        // Floors at half the measurement, as `virtual_unwind_host_oracle.rs`
        // floors its sweep: the sample is this host's System32, and the
        // numbers move with it. Measured 2026-09-18: 16,166 probes on 6,260
        // functions, 9,131 filling pointer slots, 3,843 returning a handler.
        assert!(
            functions >= 3_000 && probes >= 8_000 && with_pointers >= 4_500 && handlers >= 1_900,
            "{functions} functions, {probes} probes, {with_pointers} with pointer slots filled, {handlers} with a handler: too few to have compared the shim's marshalling (measured 6,260 / 16,166 / 9,131 / 3,843)"
        );
        eprintln!(
            "context oracle (RtlVirtualUnwind, shipped sample): {probes} probes on {functions} functions of {} modules agreed with the host through the trampoline — {with_pointers} filled KNONVOLATILE_CONTEXT_POINTERS slots, {handlers} returned a handler; per HandlerType {per_type:?}; {too_far} functions skipped for reaching past the pattern stack",
            REFERENCE_MODULES.len()
        );
    }

    /// The rows' conventions are what the x86 import libraries say (see the
    /// registration): the two 64-bit-only names refuse a 32-bit caller as
    /// `RtlLookupFunctionEntry` does, and the two that exist on x86 refuse
    /// naming the unmodelled record. `tests/win32_abi_oracle.rs` holds the
    /// conventions to the libraries; this pins which refusal each makes.
    #[test]
    fn the_four_rows_carry_the_conventions_the_x86_libraries_decorate() {
        if !super::host_can_run_the_oracle() {
            return;
        }
        let arena = Arena::new(15);
        let mut guest = Guest::bare(&arena);
        let abis: Vec<(String, ShimAbi)> = guest
            .executor
            .windows_environment()
            .unwrap()
            .registered_abis()
            .into_iter()
            .map(|(name, abi)| (name.to_string(), abi))
            .collect();
        let abi = |name: &str| {
            abis.iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .unwrap_or_else(|| panic!("{name} is registered"))
                .1
        };
        assert_eq!(abi("RtlVirtualUnwind"), ShimAbi::X64Only);
        assert_eq!(abi("RtlUnwindEx"), ShimAbi::X64Only);
        assert_eq!(
            abi("RtlCaptureContext"),
            ShimAbi::stdcall(1),
            "`_RtlCaptureContext@4` in the x86 ntdll.lib"
        );
        assert_eq!(
            abi("RtlRestoreContext"),
            ShimAbi::Cdecl,
            "`_RtlRestoreContext` undecorated in the x86 ntdll.lib"
        );
    }
}

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED, shim_oracle::COMPILED];
