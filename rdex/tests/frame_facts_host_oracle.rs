//! Task FACADE4 (VectRE R19′): `rdex::facts::frame_facts` held to two
//! unwinders on shipped x64 images, and its handler kind held to the
//! compiler.
//!
//! # What is compared
//!
//! Every `RUNTIME_FUNCTION` of `kernelbase.dll`, `ntdll.dll`, `combase.dll`
//! and `mshtml.dll`, and of a sweep of System32 (every [`SWEEP_STEP`]th DLL
//! by name), each loaded into this process with `LoadLibraryExW` and
//! `DONT_RESOLVE_DLL_REFERENCES` (mapped, its `DllMain` not run) and copied,
//! page for page as the host mapped it, into an engine memory at the same
//! base. For every entry the facts are taken over that copy; then a frame is
//! built from them ([`frame_check::probe`]): a pc in the body — past
//! `SizeOfProlog` and every code of the entry, in no epilogue by the
//! unwinder's own matcher — the stack pointer `stack_allocation` below the
//! entry's, the frame register at the value the facts give it, and a stack
//! filled with a counting pattern (every slot holds its own address),
//! mapped at the same address on the host and in the copy. That frame goes
//! to two unwinders:
//!
//! - **(a) the internal one**, rdex's `virtual_unwind` over the copy;
//! - **(b) the host's** `RtlVirtualUnwind` over the real module, with a
//!   `KNONVOLATILE_CONTEXT_POINTERS` to say which slot each register came
//!   back from.
//!
//! Each must restore exactly the registers the facts name, each from the slot
//! they name, and leave `Rsp` at the entry's plus eight with `Rip` the value
//! at the entry's stack pointer ([`frame_check::compare`]). The host is also
//! asked for the exception handler (`UNW_FLAG_EHANDLER`): it must return the
//! facts' handler exactly when the primary has that flag. A lone machine
//! frame is compared too (fix round 1, review I1): `Rip` and `Rsp` then come
//! out of the frame, where the stack pattern predicts them. Every "could not
//! compare" — a function too short for a body pc, a frame reaching past the
//! pattern stack — is counted by its reason and each reason capped at its
//! measured size; the named images are held to no refusal at all (review
//! M2).
//!
//! # The handler kind held to a name
//!
//! `frame_facts` is asked with no name resolver, so a handler's kind is the
//! one its code's shape gives. That kind is held to the handler's name where
//! one is known (review M4): the module's export at the handler's RVA, and
//! the image's PDB publics at that RVA, read from the local symbol store
//! (`symbol_store`, GUID and age the image's). The exports never name one —
//! the `__GSHandlerCheck*` family is linked statically and not exported — so
//! the PDB is the witness that compares. Every compared kind must equal
//! [`HandlerKind::from_name`] of a public at its RVA, and the comparisons
//! are floored ([`FLOOR_KINDS_BY_PDB`]) over the named images whose PDB the
//! gate's pre-flight guarantees (`symbol_store::GATE_IMAGES`), so a run that
//! compared nothing is red, not `0 of 0`. A PDB is read only with the
//! `pdb-symbols` feature (rdex's default, the gate's suite).
//!
//! # The `/GS` witness
//!
//! `seh.c`, compiled at test time by this host's `cl.exe` (x64, `/GS`, `/Od`
//! and `/O2`), has a function whose only handler is the cookie check
//! (`seh_gs_only`) beside `__try` functions with and without a `/GS` buffer:
//! the source says which is which, and the facts' `HandlerKind` must agree —
//! `GsHandlerCheck`, `GsHandlerCheckSeh`, `CSpecificHandler`. Over the
//! System32 images the `/GS`-only count is printed and floored.
//!
//! # Host requirements
//!
//! **Windows on x86-64** with `cl.exe`. `RDEX_REQUIRE_FRAME_FACTS_ORACLE=1`
//! turns a skip into a failure, and `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `tests/` is a separate crate, exempt from rdex's `deny(unsafe_code)`:
//! asking the host's own unwinder is the point.

mod frame_check;

#[path = "cxx_fixture/mod.rs"]
mod cxx_fixture;

/// The local symbol store: the PDB names a handler's kind by shape is held
/// to (task FACADE4 M4).
mod symbol_store;

use std::sync::atomic::{AtomicUsize, Ordering};

const STRICT: &str = "RDEX_REQUIRE_FRAME_FACTS_ORACLE";

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(STRICT).as_deref() == Ok("1"),
    )
}

/// The decision behind [`host_can_run_the_oracle`], both inputs as
/// arguments so the strict-mode panic can be exercised on a Windows host.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{STRICT}=1 but this host is not Windows on x86-64: the frame-facts comparisons against RtlVirtualUnwind did not run, so this test verified nothing"
        );
    }
    eprintln!("skipping: this host is not Windows on x86-64");
    false
}

#[test]
fn strict_mode_panics_on_skip() {
    let before = ORACLE_SKIPPED.load(Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| oracle_check(false, true));
    assert!(result.is_err(), "strict mode must panic on a skip");
    assert!(ORACLE_SKIPPED.load(Ordering::Relaxed) > before);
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
fn the_frame_facts_oracle_needs_a_windows_x86_64_host() {
    assert!(!host_can_run_the_oracle());
}

/// Every how-manyth System32 DLL, by name, the sweep takes.
#[cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]
const SWEEP_STEP: usize = 80;

#[cfg(all(windows, target_arch = "x86_64"))]
mod oracle {
    /// Ties this module's `#[cfg]` to the gate's claim, as the other host
    /// oracles do: compiled out on a host the gate says can run it is a
    /// build error, not an `ok` that compared nothing.
    pub(super) const COMPILED: () = ();

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use rdex::facts::{
        ContextPointers, FrameFacts, HandlerKind, HandlerNames, MemoryTrait, PeImage,
        PeRuntimeFunction, Permission, frame_facts, frame_facts_resolving,
        read_pe_exception_directory, read_pe_exception_directory_from_memory, read_pe_exports,
        read_pe_exports_from_memory, read_pe_imports,
    };
    use remu64::memory::OwnedMemory;

    use super::frame_check::{self, Stack, Verdict};
    use super::{STRICT, SWEEP_STEP, cxx_fixture};

    #[allow(non_snake_case)]
    mod win32 {
        use core::ffi::c_void;

        pub type Handle = *mut c_void;
        pub const MEM_COMMIT: u32 = 0x1000;
        pub const MEM_RESERVE: u32 = 0x2000;
        pub const PAGE_READWRITE: u32 = 0x04;
        pub const DONT_RESOLVE_DLL_REFERENCES: u32 = 0x1;

        unsafe extern "system" {
            pub fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
            pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
            pub fn GetCurrentProcess() -> Handle;
            pub fn ReadProcessMemory(
                process: Handle,
                address: *const c_void,
                buffer: *mut c_void,
                size: usize,
                read: *mut usize,
            ) -> i32;
            pub fn VirtualAlloc(
                address: *mut c_void,
                size: usize,
                allocation_type: u32,
                protect: u32,
            ) -> *mut c_void;
        }

        /// `RtlVirtualUnwind(HandlerType, ImageBase, ControlPc, FunctionEntry,
        /// ContextRecord, HandlerData, EstablisherFrame, ContextPointers)`.
        pub type RtlVirtualUnwind = unsafe extern "system" fn(
            u32,
            u64,
            u64,
            *const u8,
            *mut u8,
            *mut u64,
            *mut u64,
            *mut c_void,
        ) -> *const c_void;
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// The module at `path`, mapped into this process without its `DllMain`;
    /// never freed.
    fn load(path: &Path) -> Option<u64> {
        let name = wide(&path.to_string_lossy());
        // SAFETY: `name` is NUL-terminated; the handle is checked.
        let handle = unsafe {
            win32::LoadLibraryExW(
                name.as_ptr(),
                std::ptr::null_mut(),
                win32::DONT_RESOLVE_DLL_REFERENCES,
            )
        };
        (!handle.is_null()).then_some(handle as u64)
    }

    fn rtl_virtual_unwind() -> win32::RtlVirtualUnwind {
        let ntdll = load(Path::new("C:\\Windows\\System32\\ntdll.dll")).expect("ntdll");
        // SAFETY: a live module handle and a NUL-terminated name.
        let address = unsafe {
            win32::GetProcAddress(
                ntdll as win32::Handle,
                c"RtlVirtualUnwind".as_ptr() as *const u8,
            )
        };
        assert!(!address.is_null(), "ntdll exports RtlVirtualUnwind");
        // SAFETY: the export has the documented signature the type spells.
        unsafe { std::mem::transmute::<*const core::ffi::c_void, win32::RtlVirtualUnwind>(address) }
    }

    /// `size` bytes of this process at `address`, or `None` where the
    /// process does not let them be read.
    fn read_host(address: u64, size: usize) -> Option<Vec<u8>> {
        let mut buffer = vec![0u8; size];
        let mut read = 0usize;
        // SAFETY: ReadProcessMemory on this process copies into `buffer`,
        // which holds `size` bytes, and fails rather than faults on a page
        // that cannot be read.
        let ok = unsafe {
            win32::ReadProcessMemory(
                win32::GetCurrentProcess(),
                address as *const core::ffi::c_void,
                buffer.as_mut_ptr().cast(),
                size,
                &mut read,
            )
        };
        (ok != 0 && read == size).then_some(buffer)
    }

    /// The module mapped at `base`, copied page for page as the host mapped
    /// it into an engine memory at the same base: every page the process
    /// lets be read, nothing else.
    fn copy_module(memory: &mut OwnedMemory, base: u64) {
        let header = read_host(base, 0x1000).expect("a module's header page");
        let e_lfanew = u32::from_le_bytes(header[0x3c..0x40].try_into().unwrap()) as usize;
        let field = e_lfanew + 0x18 + 0x38;
        let size_of_image = u64::from(u32::from_le_bytes(
            header[field..field + 4].try_into().unwrap(),
        ));
        // Runs of readable pages, each mapped once.
        let mut run: Vec<u8> = Vec::new();
        let mut run_start = 0u64;
        let flush = |memory: &mut OwnedMemory, start: u64, bytes: &mut Vec<u8>| {
            if !bytes.is_empty() {
                memory
                    .map(
                        start,
                        bytes.len(),
                        Permission::READ | Permission::WRITE | Permission::EXEC,
                    )
                    .unwrap();
                memory.write(start, bytes).unwrap();
                bytes.clear();
            }
        };
        let mut offset = 0u64;
        while offset < size_of_image {
            match read_host(base + offset, 0x1000) {
                Some(page) => {
                    if run.is_empty() {
                        run_start = base + offset;
                    }
                    run.extend_from_slice(&page);
                }
                None => flush(memory, run_start, &mut run),
            }
            offset += 0x1000;
        }
        flush(memory, run_start, &mut run);
    }

    /// The pattern stack on the host, written once.
    struct HostStack {
        stack: Stack,
        pattern: Vec<u8>,
    }

    fn host_stack(size: usize) -> HostStack {
        // SAFETY: a fresh anonymous allocation, checked against null; never
        // freed, one per test.
        let low = unsafe {
            win32::VirtualAlloc(
                std::ptr::null_mut(),
                size,
                win32::MEM_COMMIT | win32::MEM_RESERVE,
                win32::PAGE_READWRITE,
            )
        } as u64;
        assert!(low != 0, "VirtualAlloc of the pattern stack");
        let pattern = frame_check::counting_pattern(low, size);
        // SAFETY: `low` is a committed read-write buffer of `size` bytes.
        unsafe { std::ptr::copy_nonoverlapping(pattern.as_ptr(), low as *mut u8, size) };
        HostStack {
            stack: Stack {
                low,
                high: low + size as u64,
                entry: low + size as u64 - 0x1_0000,
            },
            pattern,
        }
    }

    /// The host's pattern stack, the same bytes at the same address in
    /// `memory`. The host's copy is written again: an unwind reads it only.
    fn map_stack(memory: &mut OwnedMemory, host: &HostStack) {
        memory
            .map(
                host.stack.low,
                host.pattern.len(),
                Permission::READ | Permission::WRITE,
            )
            .unwrap();
        memory.write(host.stack.low, &host.pattern).unwrap();
    }

    /// `sizeof(CONTEXT)` on AMD64, and the offsets used.
    const CONTEXT_SIZE: usize = 0x4d0;
    const CONTEXT_FLAGS: usize = 0x30;
    const CONTEXT_ALL: u32 = 0x0010_001f;
    const CONTEXT_RAX: usize = 0x78;
    const CONTEXT_RIP: usize = 0xf8;
    const CONTEXT_XMM0: usize = 0x1a0;
    const HANDLER_DATA_SENTINEL: u64 = 0xD00D_D00D_D00D_D00D;

    #[repr(C, align(16))]
    struct HostContext([u8; CONTEXT_SIZE]);

    impl HostContext {
        fn from_probe(probe: &frame_check::Probe) -> Self {
            let mut host = HostContext([0u8; CONTEXT_SIZE]);
            host.0[CONTEXT_FLAGS..CONTEXT_FLAGS + 4].copy_from_slice(&CONTEXT_ALL.to_le_bytes());
            for (index, value) in probe.context.gpr.iter().enumerate() {
                let at = CONTEXT_RAX + index * 8;
                host.0[at..at + 8].copy_from_slice(&value.to_le_bytes());
            }
            host.0[CONTEXT_RIP..CONTEXT_RIP + 8].copy_from_slice(&probe.context.rip.to_le_bytes());
            for (index, value) in probe.context.xmm.iter().enumerate() {
                let at = CONTEXT_XMM0 + index * 16;
                host.0[at..at + 16].copy_from_slice(&value.to_le_bytes());
            }
            host
        }

        fn u64_at(&self, at: usize) -> u64 {
            u64::from_le_bytes(self.0[at..at + 8].try_into().unwrap())
        }
    }

    /// What the host answered for one probe.
    struct HostAnswer {
        restored_from: ContextPointers,
        gpr: [u64; 16],
        rip: u64,
        handler: Option<u64>,
    }

    fn host_unwind(
        unwind: win32::RtlVirtualUnwind,
        base: u64,
        entry_address: u64,
        probe: &frame_check::Probe,
    ) -> HostAnswer {
        let mut context = HostContext::from_probe(probe);
        let mut handler_data = HANDLER_DATA_SENTINEL;
        let mut establisher = 0u64;
        // KNONVOLATILE_CONTEXT_POINTERS: FloatingContext[16], then
        // IntegerContext[16].
        let mut pointers = [0u64; 32];
        // SAFETY: `entry_address` is a RUNTIME_FUNCTION of a module mapped
        // for the life of this process; the context is a full aligned
        // CONTEXT; the out-pointers are live locals; the frame the context
        // describes lies inside the committed pattern stack, which
        // `frame_check::probe` checked against every slot the facts name.
        let handler = unsafe {
            unwind(
                1,
                base,
                probe.pc,
                entry_address as *const u8,
                context.0.as_mut_ptr(),
                &mut handler_data,
                &mut establisher,
                pointers.as_mut_ptr().cast(),
            )
        };
        let as_slot = |pointer: u64| (pointer != 0).then_some(pointer);
        HostAnswer {
            restored_from: ContextPointers {
                integer: std::array::from_fn(|index| as_slot(pointers[16 + index])),
                xmm: std::array::from_fn(|index| as_slot(pointers[index])),
            },
            gpr: std::array::from_fn(|index| context.u64_at(CONTEXT_RAX + index * 8)),
            rip: context.u64_at(CONTEXT_RIP),
            handler: (!handler.is_null()).then_some(handler as u64),
        }
    }

    /// Why a comparison could not be made, by its kind.
    fn reason_class(why: &str) -> String {
        for (prefix, class) in [
            ("a machine frame", "machine frame"),
            ("the frame reaches", "frame past the pattern stack"),
            ("no offset from", "no body pc outside an epilogue"),
            ("epilogue_at", "epilogue matcher refused"),
            ("virtual_unwind refused", "rdex's unwinder refused"),
        ] {
            if why.starts_with(prefix) {
                return class.to_string();
            }
        }
        format!("other: {why}")
    }

    #[derive(Default)]
    struct Tally {
        images: Vec<String>,
        records: usize,
        primaries: usize,
        fragments: usize,
        refused: BTreeMap<&'static str, usize>,
        internal_agreed: usize,
        internal_primaries_agreed: usize,
        internal_could_not: BTreeMap<String, usize>,
        host_agreed: usize,
        host_primaries_agreed: usize,
        host_could_not: BTreeMap<String, usize>,
        handlers_compared: usize,
        disagreements: Vec<String>,
        kinds: BTreeMap<String, usize>,
        gs_only: usize,
        /// Refusals on the four named images, pinned at zero (review M2).
        named_refused: Vec<String>,
        /// Handlers whose kind the code's shape gave and an export names,
        /// and how many of those the name confirmed (review M4).
        kinds_by_name: usize,
        kinds_confirmed: usize,
        /// The same against the image's PDB publics: compared, and confirmed
        /// (task FACADE4 M4). `_on_gate` counts those on the named images
        /// whose PDB the gate's pre-flight guarantees, by the kind the code
        /// gave, which the floors hold.
        kinds_by_pdb: usize,
        kinds_by_pdb_confirmed: usize,
        kinds_by_pdb_on_gate: BTreeMap<String, usize>,
        /// A shape-given kind whose handler RVA the PDB has no public for.
        kinds_pdb_unnamed: usize,
        /// Handlers the PDB names as a known kind the code's shape did not
        /// give (`None`): reported, not judged — the shape is not claimed
        /// to know every build.
        kinds_pdb_only: BTreeMap<String, usize>,
        /// Images whose PDB was read, and the named gate images whose PDB
        /// was not (with why).
        pdb_images: Vec<String>,
        pdb_missing_on_gate: Vec<String>,
    }

    /// The PDB publics of the image at `path`, by RVA, from the local symbol
    /// store (only a PDB whose GUID and age are the image's).
    #[cfg(feature = "pdb-symbols")]
    fn pdb_publics(path: &Path) -> Result<BTreeMap<u32, Vec<String>>, String> {
        use pdb::FallibleIterator;
        let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let image = PeImage::load(&bytes).map_err(|e| format!("{}: {e:#}", path.display()))?;
        let pdb_path = super::symbol_store::store_pdb(&image)?;
        let file =
            std::fs::File::open(&pdb_path).map_err(|e| format!("{}: {e}", pdb_path.display()))?;
        let mut pdb = pdb::PDB::open(file).map_err(|e| format!("{}: {e}", pdb_path.display()))?;
        let address_map = pdb.address_map().map_err(|e| e.to_string())?;
        let globals = pdb.global_symbols().map_err(|e| e.to_string())?;
        let mut iter = globals.iter();
        let mut publics: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        while let Some(symbol) = iter.next().map_err(|e| e.to_string())? {
            if let Ok(pdb::SymbolData::Public(data)) = symbol.parse()
                && let Some(rva) = data.offset.to_rva(&address_map)
            {
                publics
                    .entry(rva.0)
                    .or_default()
                    .push(data.name.to_string().into_owned());
            }
        }
        Ok(publics)
    }

    #[cfg(not(feature = "pdb-symbols"))]
    fn pdb_publics(_: &Path) -> Result<BTreeMap<u32, Vec<String>>, String> {
        Err("this test was built without rdex's pdb-symbols feature".to_string())
    }

    /// Whether `name` is the file name of an image in
    /// `symbol_store::GATE_IMAGES` under System32: one whose PDB the gate's
    /// pre-flight guarantees.
    fn on_gate(name: &str) -> bool {
        super::symbol_store::GATE_IMAGES.iter().any(|image| {
            image
                .strip_prefix("C:\\Windows\\System32\\")
                .is_some_and(|file| file.eq_ignore_ascii_case(name))
        })
    }

    /// The System32 DLLs of the sweep: every [`SWEEP_STEP`]th by name,
    /// the named four excluded.
    fn sweep(named: &[&str]) -> Vec<PathBuf> {
        let mut all: Vec<PathBuf> = std::fs::read_dir("C:\\Windows\\System32")
            .expect("System32 lists")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("dll"))
                    && path.is_file()
            })
            .filter(|path| {
                let name = path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_ascii_lowercase();
                !named.contains(&name.as_str())
            })
            .collect();
        all.sort_by_key(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .to_ascii_lowercase()
        });
        all.into_iter().step_by(SWEEP_STEP).collect()
    }

    fn one_image(
        tally: &mut Tally,
        unwind: win32::RtlVirtualUnwind,
        path: &Path,
        host_stack: &HostStack,
        required: bool,
    ) {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let Some(base) = load(path) else {
            assert!(!required, "{name} does not load into this process");
            return;
        };
        let mut memory = OwnedMemory::new();
        copy_module(&mut memory, base);
        map_stack(&mut memory, host_stack);
        let stack = host_stack.stack;
        let table = match read_pe_exception_directory_from_memory(&memory, base) {
            Ok(table) if !table.is_empty() => table,
            Ok(_) | Err(_) => {
                assert!(!required, "{name} has no readable .pdata");
                return;
            }
        };
        let (pdata_rva, _) = rdex::pe_image::mapped_data_directory(&memory, base, 3)
            .expect("headers")
            .expect("an exception directory");
        tally.images.push(name.clone());
        // The module's exports by RVA: the names a handler's kind by shape is
        // held to where the module exports the handler.
        let exports: BTreeMap<u32, String> = read_pe_exports_from_memory(&memory, base)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|export| match (export.target, export.name) {
                (rdex::facts::PeExportTarget::Address { rva }, Some(name)) => Some((rva, name)),
                _ => None,
            })
            .collect();
        // The image's PDB publics by RVA (M4): the witness that names the
        // statically linked handlers the exports never do.
        let gate = required && on_gate(&name);
        let publics = match pdb_publics(path) {
            Ok(publics) => {
                tally.pdb_images.push(name.clone());
                Some(publics)
            }
            Err(why) => {
                if gate {
                    tally.pdb_missing_on_gate.push(format!("{name}: {why}"));
                }
                None
            }
        };
        for (index, function) in table.iter().enumerate() {
            tally.records += 1;
            let facts = match frame_facts(&memory, base, function) {
                Ok(facts) => facts,
                Err(error) => {
                    *tally.refused.entry(error.code()).or_default() += 1;
                    if required {
                        tally
                            .named_refused
                            .push(format!("{name} entry {index} {function:x?}: {error}"));
                    }
                    continue;
                }
            };
            if let Some(handler) = &facts.handler
                && let Some(kind) = &handler.kind
                && let Some(exported) = exports.get(&handler.rva)
            {
                tally.kinds_by_name += 1;
                if HandlerKind::from_name(exported) == *kind {
                    tally.kinds_confirmed += 1;
                } else {
                    tally.disagreements.push(format!(
                        "{name} entry {index}: the handler at RVA {:#x} is {kind} by its code and exported as `{exported}`",
                        handler.rva
                    ));
                }
            }
            if let Some(handler) = &facts.handler
                && let Some(publics) = &publics
            {
                let named = publics.get(&handler.rva);
                match (&handler.kind, named) {
                    (Some(kind), Some(names)) => {
                        tally.kinds_by_pdb += 1;
                        if gate {
                            *tally
                                .kinds_by_pdb_on_gate
                                .entry(kind.to_string())
                                .or_default() += 1;
                        }
                        if names.iter().any(|n| HandlerKind::from_name(n) == *kind) {
                            tally.kinds_by_pdb_confirmed += 1;
                        } else {
                            tally.disagreements.push(format!(
                                "{name} entry {index}: the handler at RVA {:#x} is {kind} by its code and the PDB names it {names:?}",
                                handler.rva
                            ));
                        }
                    }
                    (Some(_), None) => tally.kinds_pdb_unnamed += 1,
                    (None, Some(names)) => {
                        for n in names {
                            if !matches!(HandlerKind::from_name(n), HandlerKind::Other(_)) {
                                *tally.kinds_pdb_only.entry(n.clone()).or_default() += 1;
                            }
                        }
                    }
                    (None, None) => {}
                }
            }
            let primary = facts.chain.len() == 1;
            if primary {
                tally.primaries += 1;
            } else {
                tally.fragments += 1;
            }
            if let Some(handler) = &facts.handler {
                let kind = handler
                    .kind
                    .as_ref()
                    .map_or("(by name only)".to_string(), |kind| kind.to_string());
                *tally.kinds.entry(kind).or_default() += 1;
                if handler.kind == Some(HandlerKind::GsHandlerCheck) {
                    tally.gs_only += 1;
                }
            }
            let what = || format!("{name} entry {index} {function:x?}");
            match frame_check::against_virtual_unwind(&memory, base, &facts, &stack) {
                Verdict::Agrees => {
                    tally.internal_agreed += 1;
                    tally.internal_primaries_agreed += usize::from(primary);
                }
                Verdict::CouldNotCompare(why) => {
                    *tally
                        .internal_could_not
                        .entry(reason_class(&why))
                        .or_default() += 1;
                }
                Verdict::Disagrees(why) => {
                    tally.disagreements.push(format!("(a) {}: {why}", what()))
                }
            }
            let probe = match frame_check::probe(&memory, base, &facts, &stack) {
                Ok(probe) => probe,
                Err(why) => {
                    *tally.host_could_not.entry(reason_class(&why)).or_default() += 1;
                    continue;
                }
            };
            let entry_address = if function.unwind_info & 1 != 0 {
                base + u64::from(function.unwind_info & !1)
            } else {
                base + u64::from(pdata_rva) + 12 * index as u64
            };
            let host = host_unwind(unwind, base, entry_address, &probe);
            match frame_check::compare(&facts, &probe, &host.restored_from, &host.gpr, host.rip) {
                Verdict::Agrees => {
                    tally.host_agreed += 1;
                    tally.host_primaries_agreed += usize::from(primary);
                }
                Verdict::CouldNotCompare(why) => {
                    *tally.host_could_not.entry(reason_class(&why)).or_default() += 1;
                }
                Verdict::Disagrees(why) => {
                    tally.disagreements.push(format!("(b) {}: {why}", what()))
                }
            }
            let expected_handler = facts
                .handler
                .as_ref()
                .filter(|handler| handler.flags & 1 != 0)
                .map(|handler| base + u64::from(handler.rva));
            tally.handlers_compared += 1;
            if host.handler != expected_handler {
                tally.disagreements.push(format!(
                    "(b) {}: the host's EHANDLER answer is {:#x?}, the facts' is {expected_handler:#x?}",
                    what(),
                    host.handler
                ));
            }
        }
    }

    /// The named images and the sweep, every record against both unwinders.
    #[test]
    fn every_record_restores_from_the_slots_the_facts_name_on_both_unwinders() {
        let named = ["kernelbase.dll", "ntdll.dll", "combase.dll", "mshtml.dll"];
        let unwind = rtl_virtual_unwind();
        let mut tally = Tally::default();
        let system32 = Path::new("C:\\Windows\\System32");
        let stack = host_stack(8 << 20);
        for name in named {
            one_image(&mut tally, unwind, &system32.join(name), &stack, true);
        }
        let swept = sweep(&named);
        for path in &swept {
            one_image(&mut tally, unwind, path, &stack, false);
        }
        let could_not = |map: &BTreeMap<String, usize>| map.values().sum::<usize>();
        let refused: usize = tally.refused.values().sum();
        eprintln!(
            "frame facts oracle: {} images ({} named, {} of {} swept loaded), {} records ({} primaries, {} fragments), {} refused {:?}",
            tally.images.len(),
            named.len(),
            tally.images.len() - named.len(),
            swept.len(),
            tally.records,
            tally.primaries,
            tally.fragments,
            refused,
            tally.refused
        );
        eprintln!(
            "  (a) rdex's virtual_unwind: {} agreed ({} primaries), could not compare {} {:?}",
            tally.internal_agreed,
            tally.internal_primaries_agreed,
            could_not(&tally.internal_could_not),
            tally.internal_could_not
        );
        eprintln!(
            "  (b) the host's RtlVirtualUnwind: {} agreed ({} primaries), could not compare {} {:?}; {} EHANDLER answers compared",
            tally.host_agreed,
            tally.host_primaries_agreed,
            could_not(&tally.host_could_not),
            tally.host_could_not,
            tally.handlers_compared
        );
        eprintln!(
            "  handler kinds {:?}; /GS-only (GsHandlerCheck): {}; kinds by code held to an export's name: {} of {}",
            tally.kinds, tally.gs_only, tally.kinds_confirmed, tally.kinds_by_name
        );
        eprintln!(
            "  kinds by code held to the PDB's name: {} of {} (on the gate images {:?}), {} with no public at the handler; named by the PDB only (the shape gave none): {:?}; PDBs read for {} images: {}",
            tally.kinds_by_pdb_confirmed,
            tally.kinds_by_pdb,
            tally.kinds_by_pdb_on_gate,
            tally.kinds_pdb_unnamed,
            tally.kinds_pdb_only,
            tally.pdb_images.len(),
            tally.pdb_images.join(", ")
        );
        eprintln!("  images: {}", tally.images.join(", "));
        assert!(
            tally.disagreements.is_empty(),
            "{} disagreement(s), the first:\n{}",
            tally.disagreements.len(),
            tally
                .disagreements
                .iter()
                .take(20)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        // Floors and caps: measured on this host's System32 (the report of
        // task FACADE4), a margin below and above.
        assert!(
            tally.images.len() >= FLOOR_IMAGES,
            "{} images",
            tally.images.len()
        );
        assert!(
            tally.internal_primaries_agreed >= FLOOR_PRIMARIES,
            "{} primaries agreed with rdex's unwinder",
            tally.internal_primaries_agreed
        );
        assert!(
            tally.host_primaries_agreed >= FLOOR_PRIMARIES,
            "{} primaries agreed with the host's unwinder",
            tally.host_primaries_agreed
        );
        assert!(
            tally.gs_only >= FLOOR_GS_ONLY,
            "{} /GS-only functions",
            tally.gs_only
        );
        // M4: the shape-given kinds held to the PDB's names, floored over
        // the named images whose PDB the gate guarantees. Without those
        // PDBs the comparison did not run: red under the strict variable.
        if tally.pdb_missing_on_gate.is_empty() {
            for (kind, floor) in FLOORS_KINDS_BY_PDB {
                let compared = tally
                    .kinds_by_pdb_on_gate
                    .get(&kind.to_string())
                    .copied()
                    .unwrap_or(0);
                assert!(
                    compared >= *floor,
                    "{compared} handler(s) the code gives {kind} held to the PDB's name on the gate images, under the floor of {floor}: {:?}",
                    tally.kinds_by_pdb_on_gate
                );
            }
        } else {
            let why = format!(
                "the PDB of {} named gate image(s) was not read, so the handler kinds were not held to a name: {}",
                tally.pdb_missing_on_gate.len(),
                tally.pdb_missing_on_gate.join("; ")
            );
            assert!(
                std::env::var(STRICT).as_deref() != Ok("1"),
                "{STRICT}=1 but {why}"
            );
            eprintln!("skipping the PDB floor: {why}");
        }
        // Review M2: no refusal on the named images, and every bucket capped
        // by its own reason at its measured size, not one share of all.
        assert!(
            tally.named_refused.is_empty(),
            "{} refusal(s) on the named images:\n{}",
            tally.named_refused.len(),
            tally.named_refused.join("\n")
        );
        // The refusals over all images, swept ones too: measured 0
        // (2026-10-20, again 2026-10-23), so pinned at zero rather than capped.
        assert_eq!(
            refused, 0,
            "refusals over the sweep, measured 0: {:?}",
            tally.refused
        );
        for (which, buckets) in [
            ("(a)", &tally.internal_could_not),
            ("(b)", &tally.host_could_not),
        ] {
            for (reason, count) in buckets {
                let cap = CAPS_COULD_NOT
                    .iter()
                    .find(|(class, _)| class == reason)
                    .map_or(0, |(_, cap)| *cap);
                assert!(
                    *count <= cap,
                    "{which} could not compare, {reason}: {count}, above its cap of {cap}"
                );
            }
        }
    }

    /// The floors: measured 2026-10-20 on Windows 10.0.26200 (39 images,
    /// 155,320 records, 148,642 primaries agreeing with both unwinders,
    /// 16,201 `/GS`-only functions), then set below the measurement so a
    /// System32 update does not trip them while a lost image or a lost
    /// comparison does.
    const FLOOR_IMAGES: usize = 36;
    const FLOOR_PRIMARIES: usize = 140_000;
    const FLOOR_GS_ONLY: usize = 15_000;
    /// Handler kinds by code held to the PDB's name on the named images
    /// whose PDB the gate guarantees (ntdll, kernelbase, combase; task
    /// FACADE4 M4), each kind the code gives floored on its own, so a shape
    /// that read one kind as the other cannot keep the total. Measured
    /// 2026-10-23 on Windows 10.0.26200: 4,051 `__GSHandlerCheck` and 104
    /// `__GSHandlerCheck_SEH`, every one confirmed, none without a public;
    /// set about 7% below, as the floors above are.
    const FLOORS_KINDS_BY_PDB: &[(HandlerKind, usize)] = &[
        (HandlerKind::GsHandlerCheck, 3_800),
        (HandlerKind::GsHandlerCheckSeh, 95),
    ];
    /// Each "could not compare" reason's cap, from the measurement of
    /// 2026-10-20 (94 records with no body pc outside an epilogue); a reason
    /// not listed is capped at zero. The 4 machine frames that were a
    /// bucket are compared since fix round 1 (review I1).
    const CAPS_COULD_NOT: &[(&str, usize)] = &[("no body pc outside an epilogue", 110)];

    /// `seh.c`'s functions, with the handler the source and `/GS` give them.
    const SEH_KINDS: &[(&str, HandlerKind)] = &[
        ("seh_gs_only", HandlerKind::GsHandlerCheck),
        ("seh_with_gs_buffer", HandlerKind::GsHandlerCheckSeh),
        ("seh_aligned_gs", HandlerKind::GsHandlerCheckSeh),
        ("seh_simple", HandlerKind::CSpecificHandler),
        ("seh_finally", HandlerKind::CSpecificHandler),
        ("seh_nested", HandlerKind::CSpecificHandler),
    ];

    fn kinds_of(built: &cxx_fixture::Built, label: &str) {
        let image = PeImage::load(&built.bytes()).expect("the fixture loads");
        let memory = image.as_memory();
        let base = image.base();
        let table = read_pe_exception_directory(&image).expect(".pdata");
        let exports = read_pe_exports(&image).expect("exports");
        let imports = read_pe_imports(&image).expect("imports");
        let names = HandlerNames::new(&image, &imports, &exports);
        for (function, kind) in SEH_KINDS {
            let rva = exports
                .iter()
                .find(|export| export.name.as_deref() == Some(*function))
                .and_then(|export| match export.target {
                    rdex::facts::PeExportTarget::Address { rva } => Some(rva),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{label}: {function} is exported"));
            let entry: &PeRuntimeFunction =
                rdex::pe_exception::lookup_runtime_function(&table, rva)
                    .unwrap_or_else(|| panic!("{label}: {function} has a RUNTIME_FUNCTION"));
            let facts: FrameFacts =
                frame_facts_resolving(&memory, base, entry, &|va| names.resolve(va))
                    .unwrap_or_else(|error| panic!("{label} {function}: {error}"));
            assert_eq!(
                facts.handler.as_ref().and_then(|h| h.kind.clone()).as_ref(),
                Some(kind),
                "{label} {function}: {facts:#?}"
            );
            // The two the CRT links statically are known by their code
            // alone, with no resolver.
            if *kind != HandlerKind::CSpecificHandler {
                let by_shape = frame_facts(&memory, base, entry).unwrap();
                assert_eq!(
                    by_shape.handler.and_then(|h| h.kind).as_ref(),
                    Some(kind),
                    "{label} {function}, by shape"
                );
            }
        }
        eprintln!(
            "{label}: the handler kinds of {} seh.c functions agree with the source",
            SEH_KINDS.len()
        );
    }

    #[test]
    fn a_gs_only_function_is_gs_handler_check_as_the_compiler_built_it() {
        for target in [
            cxx_fixture::Target::MSVC_X64,
            cxx_fixture::Target::MSVC_X64.optimized(),
        ] {
            let built = match cxx_fixture::build("seh.c", target) {
                Ok(built) => built,
                Err(skip) => {
                    skip.require(STRICT);
                    return;
                }
            };
            kinds_of(&built, &format!("{target:?}"));
        }
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: &[()] = &[oracle::COMPILED];
