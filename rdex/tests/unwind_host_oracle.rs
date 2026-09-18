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
        let file = std::fs::read(path)
            .unwrap_or_else(|error| panic!("this host cannot read `{path}`: {error}"));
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
        let first = std::fs::read(first_path).unwrap();
        let second = std::fs::read(second_path).unwrap();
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

// The comparisons this file's gate claims are running must actually be
// compiled. The condition below is the gate's own, so the two cannot drift.
#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
