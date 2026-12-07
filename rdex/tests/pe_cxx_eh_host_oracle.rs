//! The C++ EH readers against the host — wave 6, task 3 (VectRE item 10b;
//! audit decisions D2, D8).
//!
//! # What the oracle is, and why it is the strongest one available
//!
//! There is no `Rtl*` API that decodes a `FuncInfo`: the CRT's
//! `__CxxFrameHandler3/4` read it privately, and the only thing the OS hands
//! back is `RtlLookupFunctionEntry`'s `RUNTIME_FUNCTION`. So this file's
//! reference is the host's own data agreeing with itself, in three legs of
//! increasing distance from the source:
//!
//! 1. **Fixtures compiled by the host's own `cl.exe`** (D2):
//!    `tests/cxx_fixture/src/hierarchy.cpp` (typed catches, `catch(...)`, a
//!    nested try with a rethrow) and `cxx_eh.cpp` (a `/GS` buffer beside a
//!    try, a try inside a catch, destructors without a try, a catch by
//!    pointer, `noexcept`), built with `/EHsc` (`__CxxFrameHandler4`) and
//!    with `/d2FH4-` (`__CxxFrameHandler3`), at `/Od` and `/O2`, and for
//!    x86. What the tables must say is known **because we wrote the
//!    source** (how many try blocks, which types are caught, which
//!    functions have no try at all), the PDB names every catch funclet
//!    (`?catch$0@?0??rdex_catch_typed@@9@4HA`) and unwind funclet
//!    (`?dtor$2@?0???eh_unwind_actions…`), and — the third reference —
//!    **Microsoft's own decoder**: `dumpbin /unwindinfo` (the toolset's,
//!    found beside `cl.exe`) prints every FuncInfo of both formats when a
//!    PDB is beside the DLL, and its printout is parsed here and held to
//!    this reader field for field: every IP-map entry, every unwind entry's
//!    target state and action, every try block's three states, every catch
//!    clause's adjectives, type descriptor, catch-object offset and funclet.
//!    A `/MT` build of `hierarchy.cpp` is the fourth fixture: its whole CRT
//!    is statically linked, the PDB names every handler, and the
//!    **code-shape identification** (`identify_handler_by_code`, STATUS row
//!    31) is held to those names with the PDB withheld.
//! 2. **The shipped CRT images**, really loaded: `vcruntime140.dll`
//!    (`__CxxFrameHandler3` by export), `vcruntime140_1.dll`
//!    (`__CxxFrameHandler4` by export, through an `E9` stub),
//!    `msvcp140.dll` (`__CxxFrameHandler4` by import thunk) and
//!    `ucrtbase.dll` (Windows' own build: a nameless, statically linked
//!    `__CxxFrameHandler3` and `__GSHandlerCheck_EH` — identified by shape).
//!    For every function whose handler is a C++ kind, the FuncInfo is decoded
//!    from the file image **and** from the module the host mapped, and the
//!    two must agree; then the four invariants of the brief: (a) every
//!    catch funclet and unwind action lies in a code section and in a
//!    `RUNTIME_FUNCTION`; (b) every type descriptor names a type; (c) the
//!    IP map is sorted and lies inside the function (or the funclet that
//!    shares its FuncInfo); (d) every state the maps name is below the
//!    state count.
//!
//! # What the host settled
//!
//! - **A type descriptor's name starts with `.`, not always `.?A`.** The
//!   brief's invariant (b) said `.?A`; `rdex_catch_typed`'s `catch (int)`
//!   has the descriptor `.H`, and a `catch (char*)` would have `.PEAD`. The
//!   invariant here is the MSVC rule — the first byte is `.` — and the
//!   `.?A` share is printed.
//! - **The CRT handlers are whole functions, not stubs.** See
//!   `HandlerShape` in `pe_exception.rs`: the `/MT` build links
//!   `frame.cpp`'s `__CxxFrameHandler3/4` in as 0x70/0xBA-byte functions,
//!   and the shape table pins the 14.44 and the 14.51/14.52 layouts, the
//!   first of which is what Windows 11's `ucrtbase.dll` carries.
//! - **`extern "C"` hides a handler under `/EHsc`.** A C-linkage function
//!   with destructors and no `try` gets no handler at all (`Unwind flags:
//!   None`); the same body with C++ linkage gets one. `cxx_eh.cpp`'s
//!   `eh_unwind_actions` and `eh_noexcept` are C++-linkage for that reason.
//! - **x86 has no `__CxxFrameHandler4`** and no `.pdata`: the FuncInfo is
//!   named by the `__ehhandler$` thunk's `mov eax, imm32` and holds
//!   absolute pointers; it is decoded through the PDB's `__ehfuncinfo$`
//!   symbols with `Layout::X86Absolute`.
//!
//! # Host requirements
//!
//! Windows on x86-64, the compilers `cxx_fixture` finds (with `dumpbin.exe`
//! beside them), and the PDB feature for the name comparisons.
//! `RDEX_REQUIRE_CXX_EH_ORACLE=1` turns every skip into a failure; `cargo
//! xtask gate` sets it.

mod cxx_fixture;
mod host_files;

use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable this file answers to.
const REQUIRE_CXX_EH_ORACLE: &str = "RDEX_REQUIRE_CXX_EH_ORACLE";

/// The shipped images of the second leg — the CRT itself, every one in
/// `structure_census.rs`'s `PE_SAMPLE`.
const REFERENCE_MODULES: &[(&str, &str)] = &[
    (
        "C:\\Windows\\System32\\vcruntime140.dll",
        "vcruntime140.dll",
    ),
    (
        "C:\\Windows\\System32\\vcruntime140_1.dll",
        "vcruntime140_1.dll",
    ),
    ("C:\\Windows\\System32\\msvcp140.dll", "msvcp140.dll"),
    ("C:\\Windows\\System32\\ucrtbase.dll", "ucrtbase.dll"),
];

/// How many tests here skipped for want of a Windows x86-64 host.
static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(cfg!(all(windows, target_arch = "x86_64")), strict())
}

/// Whether `RDEX_REQUIRE_CXX_EH_ORACLE=1` is set.
fn strict() -> bool {
    std::env::var(REQUIRE_CXX_EH_ORACLE).as_deref() == Ok("1")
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
            "{REQUIRE_CXX_EH_ORACLE}=1 but this host is not Windows on x86-64: the FuncInfo comparisons against the host's compiler, its dumpbin and its loaded CRT did not run, so this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so its compiler and CRT cannot be the reference for the C++ EH data"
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

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_oracle_is_skipped_here() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod host {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use rdex::pe_cxx_eh::{
        CxxFuncInfo, CxxHandlerKind, Layout, UnwindAction, cxx_func_info_of, read_func_info3,
        x86_eh_thunk,
    };
    use rdex::pe_exception::{
        HandlerKind, HandlerNames, UNW_FLAG_CHAININFO, UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER,
        chain_parent, gs_handler_data_of, identify_handler_by_code, lookup_runtime_function,
        lookup_runtime_function_index, read_pe_exception_directory, read_unwind_info,
        resolve_handler_kind,
    };
    use rdex::pe_seeds::{CxxFuncletKind, EntryKind, cxx_seeds};
    use rdex::{PeImage, RUNTIME_FUNCTION_INDIRECT, read_pe_exports, read_pe_imports};
    use remu64::memory::{MemoryTrait, OwnedMemory, Permission};

    use crate::cxx_fixture::{self, Built, Target};
    use crate::{REFERENCE_MODULES, REQUIRE_CXX_EH_ORACLE};

    #[allow(non_snake_case)]
    mod win32 {
        pub type Handle = *mut core::ffi::c_void;
        unsafe extern "system" {
            pub fn LoadLibraryW(name: *const u16) -> Handle;
            pub fn FreeLibrary(module: Handle) -> i32;
            pub fn GetLastError() -> u32;
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A module the host really loaded, freed on drop.
    struct Loaded {
        handle: win32::Handle,
    }

    impl Loaded {
        fn load(path: &str) -> Loaded {
            // SAFETY: `wide` NUL-terminates; the handle is freed once, in
            // `Drop`.
            let handle = unsafe { win32::LoadLibraryW(wide(path).as_ptr()) };
            assert!(
                !handle.is_null(),
                "LoadLibraryW({path}) failed: error {}",
                // SAFETY: reading this thread's last error.
                unsafe { win32::GetLastError() }
            );
            Loaded { handle }
        }

        fn base(&self) -> u64 {
            self.handle as u64
        }

        /// `SizeOfImage` from the header page — the one read made before
        /// the bound exists; a mapped module's header page is readable.
        fn size_of_image(&self) -> u64 {
            let read = |offset: u64| -> u32 {
                // SAFETY: the first page of a module LoadLibraryW mapped.
                let bytes =
                    unsafe { std::slice::from_raw_parts((self.base() + offset) as *const u8, 4) };
                u32::from_le_bytes(bytes.try_into().unwrap())
            };
            let e_lfanew = u64::from(read(0x3C));
            u64::from(read(e_lfanew + 0x18 + 0x38))
        }

        /// The whole mapped image, copied, as a memory at the loaded base:
        /// what the host's loader produced, read by the same reader as
        /// the file image.
        fn memory(&self) -> OwnedMemory {
            let size = self.size_of_image() as usize;
            // SAFETY: `[base, base + SizeOfImage)` is the module this
            // process mapped and holds until `Drop`; an image's pages are
            // readable (a `NOACCESS` section would fault — none of the CRT
            // images has one, and a fault here is a loud test failure, not
            // a wrong answer).
            let bytes = unsafe { std::slice::from_raw_parts(self.base() as *const u8, size) };
            let mut memory = OwnedMemory::new();
            let rounded = (size as u64).div_ceil(0x1000) * 0x1000;
            memory
                .map(
                    self.base(),
                    rounded as usize,
                    Permission::READ | Permission::WRITE,
                )
                .expect("map the copy");
            memory.write(self.base(), bytes).expect("copy the image");
            memory
        }
    }

    impl Drop for Loaded {
        fn drop(&mut self) {
            // SAFETY: the handle came from `LoadLibraryW` and is released once.
            unsafe {
                win32::FreeLibrary(self.handle);
            }
        }
    }

    // -----------------------------------------------------------------------
    // Names from the PDB
    // -----------------------------------------------------------------------

    /// What the PDB names: `rva -> names` for public, procedure and data
    /// symbols.
    #[derive(Default)]
    struct Names {
        at: BTreeMap<u32, Vec<String>>,
        available: bool,
    }

    impl Names {
        #[cfg(feature = "pdb-symbols")]
        fn read(pdb_path: &Path) -> Names {
            use pdb::FallibleIterator as _;
            let file = std::fs::File::open(pdb_path)
                .unwrap_or_else(|error| panic!("opening {}: {error}", pdb_path.display()));
            let mut pdb = pdb::PDB::open(file)
                .unwrap_or_else(|error| panic!("parsing {}: {error}", pdb_path.display()));
            let address_map = pdb.address_map().expect("address map");
            let mut names = Names {
                available: true,
                ..Names::default()
            };
            let mut take = |symbols: &mut pdb::SymbolIter<'_>| {
                while let Some(symbol) = symbols.next().expect("symbol") {
                    let (offset, name) = match symbol.parse() {
                        Ok(pdb::SymbolData::Public(data)) => {
                            (data.offset, data.name.to_string().into_owned())
                        }
                        Ok(pdb::SymbolData::Procedure(data)) => {
                            (data.offset, data.name.to_string().into_owned())
                        }
                        Ok(pdb::SymbolData::Data(data)) => {
                            (data.offset, data.name.to_string().into_owned())
                        }
                        // x86: the `__ehhandler$<f>` thunk and the
                        // `__catch$<f>$N` funclets are `S_LABEL32` labels
                        // inside the function's block, not procedures
                        // (measured on the x86 PDB: 722 procedure and
                        // public names, no thunk among them).
                        Ok(pdb::SymbolData::Label(data)) => {
                            (data.offset, data.name.to_string().into_owned())
                        }
                        _ => continue,
                    };
                    if let Some(rva) = offset.to_rva(&address_map) {
                        names.at.entry(rva.0).or_default().push(name);
                    }
                }
            };
            let globals = pdb.global_symbols().expect("global symbols");
            take(&mut globals.iter());
            let dbi = pdb.debug_information().expect("DBI");
            let mut modules = dbi.modules().expect("modules");
            while let Some(module) = modules.next().expect("module") {
                if let Some(info) = pdb.module_info(&module).expect("module info") {
                    take(&mut info.symbols().expect("module symbols"));
                }
            }
            for names in names.at.values_mut() {
                names.sort();
                names.dedup();
            }
            names
        }

        #[cfg(not(feature = "pdb-symbols"))]
        fn read(_pdb_path: &Path) -> Names {
            eprintln!(
                "built without the pdb-symbols feature: the name comparisons of this oracle are not made"
            );
            Names::default()
        }

        fn describe(&self, rva: u32) -> String {
            match self.at.get(&rva) {
                Some(names) => names.join(" / "),
                None => "(unnamed)".to_string(),
            }
        }

        fn any_contains(&self, rva: u32, needle: &str) -> bool {
            self.at
                .get(&rva)
                .is_some_and(|names| names.iter().any(|n| n.contains(needle)))
        }

        /// The RVA of the one symbol named exactly `name`.
        fn rva_of(&self, name: &str) -> Option<u32> {
            self.at
                .iter()
                .find(|(_, names)| names.iter().any(|n| n == name))
                .map(|(rva, _)| *rva)
        }

        /// Every `(rva, name)` whose name starts with `prefix`.
        fn with_prefix(&self, prefix: &str) -> Vec<(u32, String)> {
            let mut out = Vec::new();
            for (rva, names) in &self.at {
                for name in names {
                    if name.starts_with(prefix) {
                        out.push((*rva, name.clone()));
                    }
                }
            }
            out
        }

        /// The resolver a handler-name resolver consults first: the first
        /// name at `va - base`.
        fn resolver<'a>(&'a self, base: u64) -> impl Fn(u64) -> Option<String> + 'a {
            move |va: u64| {
                let rva = u32::try_from(va.checked_sub(base)?).ok()?;
                self.at.get(&rva).and_then(|names| names.first().cloned())
            }
        }
    }

    // -----------------------------------------------------------------------
    // dumpbin /unwindinfo, parsed
    // -----------------------------------------------------------------------

    /// What `dumpbin` calls an unwind action, and what this reader calls it
    /// — one value per `UnwindMapEntry4::Type` plus v3's single form, so a
    /// reader that swapped two of the four variants cannot compare equal
    /// (fix round 1, H3). The texts were measured on this host's `dumpbin`
    /// 14.52: `No unwind state`, `Dtor RVA: <rva>` (v3's every action and
    /// v4's type 3), `Dtor with Object: RVA: <rva> Frame offset for object
    /// pointer: <off>` (type 1), `Dtor with Object Pointer: RVA: <rva>
    /// Frame offset for object pointer: <off>` (type 2). An action text this
    /// list does not know is a panic in the parser, never a silent collapse.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ActionTag {
        None,
        Funclet,
        DtorWithObj,
        DtorWithPtrToObj,
    }

    impl ActionTag {
        /// The tag of what this reader decoded.
        fn of(action: &UnwindAction) -> ActionTag {
            match action {
                UnwindAction::None => ActionTag::None,
                UnwindAction::Funclet { .. } => ActionTag::Funclet,
                UnwindAction::DtorWithObj { .. } => ActionTag::DtorWithObj,
                UnwindAction::DtorWithPtrToObj { .. } => ActionTag::DtorWithPtrToObj,
                _ => panic!("an UnwindAction this test does not know"),
            }
        }
    }

    /// One catch clause as `dumpbin` prints it.
    #[derive(Debug, Default, Clone, PartialEq, Eq)]
    struct DumpbinCatch {
        adjectives: u32,
        type_descriptor: Option<u32>,
        catch_object: Option<u32>,
        handler: u32,
    }

    /// One FuncInfo as `dumpbin /unwindinfo` prints it, by the
    /// `RUNTIME_FUNCTION` it hangs off.
    #[derive(Debug, Default, Clone)]
    struct DumpbinFunc {
        begin: u32,
        end: u32,
        handler_name: String,
        func_info_rva: u32,
        is_fh4: bool,
        is_catch_funclet: bool,
        frame_disp: Option<u32>,
        ehs: bool,
        noexcept: bool,
        /// `(ip offset from the function start, state)`.
        ip_map: Vec<(u32, i32)>,
        /// `(next state, action tag, action RVA or None, object offset or
        /// None)` — the tag is `dumpbin`'s own word for the action type, so
        /// the `UnwindMapEntry4::Type` discriminant is compared and not just
        /// its fields (fix round 1, H3).
        unwind: Vec<(i32, ActionTag, Option<u32>, Option<u32>)>,
        /// `(low, high, catch_high, catches)`.
        try_blocks: Vec<(i32, i32, i32, Vec<DumpbinCatch>)>,
        gs_cookie_offset: Option<u32>,
        /// FH3: `Max State`.
        max_state: Option<u32>,
        /// FH3: `EH Flags`.
        eh_flags: Option<u32>,
        /// FH3: per catch, `Distance Between Handler and Parent FP`.
        catch_frame_disps: Vec<u32>,
        /// Whether the IP map's IPs are absolute RVAs (FH3) or offsets
        /// from the function start (FH4).
        ip_absolute: bool,
    }

    /// `dumpbin.exe` beside the x64 `cl.exe`, through the same finder.
    fn find_dumpbin() -> Option<std::process::Command> {
        let tool = cc::windows_registry::find_tool("x86_64-pc-windows-msvc", "dumpbin.exe")?;
        Some(tool.to_command())
    }

    /// `dumpbin /unwindinfo <dll>`, or `None` when the tool is absent.
    fn dumpbin_unwindinfo(dll: &Path) -> Option<String> {
        let mut command = find_dumpbin()?;
        let output = command
            .arg("/nologo")
            .arg("/unwindinfo")
            .arg(dll)
            .output()
            .ok()?;
        assert!(
            output.status.success(),
            "dumpbin /unwindinfo {} failed: {}",
            dll.display(),
            String::from_utf8_lossy(&output.stderr)
        );
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn hex(text: &str) -> Option<u32> {
        u32::from_str_radix(text.trim(), 16).ok()
    }

    fn dec(text: &str) -> Option<i32> {
        text.trim().parse().ok()
    }

    /// The value after `label:` on `line`, trimmed.
    fn after<'a>(line: &'a str, label: &str) -> Option<&'a str> {
        line.trim_start()
            .strip_prefix(label)
            .map(|rest| rest.trim())
    }

    /// Parse the `/unwindinfo` printout into one record per
    /// `RUNTIME_FUNCTION` that has a FuncInfo.
    fn parse_dumpbin(text: &str) -> BTreeMap<u32, DumpbinFunc> {
        let mut out = BTreeMap::new();
        let mut current: Option<DumpbinFunc> = None;
        let mut section = "";
        for line in text.lines() {
            let trimmed = line.trim_start();
            // `  00009048 000016A0 000016E1 000067C0  rdex_catch_typed`
            if line.starts_with("  ") && !line.starts_with("    ") {
                let fields: Vec<&str> = trimmed.split_whitespace().collect();
                if fields.len() >= 4 && fields[..4].iter().all(|f| f.len() == 8 && hex(f).is_some())
                {
                    if let Some(done) = current.take()
                        && done.func_info_rva != 0
                    {
                        out.insert(done.begin, done);
                    }
                    current = Some(DumpbinFunc {
                        begin: hex(fields[1]).unwrap(),
                        end: hex(fields[2]).unwrap(),
                        ..DumpbinFunc::default()
                    });
                    section = "";
                    continue;
                }
            }
            let Some(func) = current.as_mut() else {
                continue;
            };
            if let Some(rest) = after(trimmed, "Handler:") {
                let mut parts = rest.split_whitespace();
                parts.next();
                func.handler_name = parts.next().unwrap_or("").to_string();
            } else if let Some(rest) = after(trimmed, "EH Handler Data (FH4):") {
                func.func_info_rva = hex(rest).unwrap();
                func.is_fh4 = true;
            } else if let Some(rest) = after(trimmed, "EH Handler Data:") {
                func.func_info_rva = hex(rest).unwrap();
            } else if trimmed == "Catch funclet" {
                func.is_catch_funclet = true;
            } else if trimmed == "EHs flag set" {
                func.ehs = true;
            } else if trimmed == "NoExcept flag set" {
                func.noexcept = true;
            } else if let Some(rest) = after(trimmed, "Disp of Func Frame wrt Establisher Frame:") {
                func.frame_disp = hex(rest);
            } else if trimmed
                .starts_with("IP (relative to segment or function start) to State Map:")
            {
                section = "ip";
            } else if trimmed == "IP to State Map:" {
                section = "ip";
                func.ip_absolute = true;
            } else if let Some(rest) = after(trimmed, "Max State:") {
                func.max_state = dec(rest).map(|m| m as u32);
            } else if let Some(rest) = after(trimmed, "EH Flags:") {
                let flags = hex(rest).unwrap();
                func.eh_flags = Some(flags);
                func.ehs = flags & 1 != 0;
                func.noexcept = flags & 4 != 0;
            } else if trimmed.starts_with("Unwind Map:") {
                section = "unwind";
            } else if trimmed.starts_with("Try Block Map #") {
                section = "try";
                func.try_blocks.push((0, 0, 0, Vec::new()));
            } else if trimmed.starts_with("Catch Handler #") {
                section = "catch";
                func.try_blocks
                    .last_mut()
                    .expect("a catch under a try")
                    .3
                    .push(DumpbinCatch::default());
            } else if let Some(rest) = after(trimmed, "Cookie Offset:") {
                func.gs_cookie_offset = hex(rest);
            } else if let Some(rest) = after(trimmed, "Lowest Try State:") {
                func.try_blocks.last_mut().unwrap().0 = dec(rest).unwrap();
            } else if let Some(rest) = after(trimmed, "Highest Try State:") {
                func.try_blocks.last_mut().unwrap().1 = dec(rest).unwrap();
            } else if let Some(rest) = after(trimmed, "Highest State of Associated Catches:") {
                func.try_blocks.last_mut().unwrap().2 = dec(rest).unwrap();
            } else if section == "catch" {
                let catch = func.try_blocks.last_mut().unwrap().3.last_mut().unwrap();
                if let Some(rest) = after(trimmed, "Handler Type Adjectives:") {
                    catch.adjectives = hex(rest).unwrap();
                } else if let Some(rest) = after(trimmed, "RVA to Type Descriptor:") {
                    catch.type_descriptor = hex(rest).filter(|v| *v != 0);
                } else if let Some(rest) = after(trimmed, "Frame offset of Catch Object:") {
                    catch.catch_object = hex(rest).filter(|v| *v != 0);
                } else if let Some(rest) = after(trimmed, "RVA to Catch Handler:") {
                    catch.handler = hex(rest).unwrap();
                } else if let Some(rest) = after(trimmed, "Distance Between Handler and Parent FP:")
                {
                    func.catch_frame_disps.push(hex(rest).unwrap());
                }
            } else if section == "ip" {
                // `      00000008          0 |                   8         1`
                let fields: Vec<&str> = trimmed
                    .split('|')
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .collect();
                if fields.len() == 2
                    && let (Some(ip), Some(state)) = (hex(fields[0]), dec(fields[1]))
                {
                    func.ip_map.push((ip, state));
                }
            } else if section == "unwind" {
                // `      0          -1 |    00000001     -00000001 | No unwind state`
                // `      0          -1 |    00000001     -00000001 | Dtor RVA: 0000318D`
                // FH3: `      0          -1 | 00000000` (Action RVA column)
                // FH3: `      0          -1       000031AD` (no `|`).
                let columns: Vec<&str> = trimmed.split('|').collect();
                let states: Vec<&str> = columns[0].split_whitespace().collect();
                if columns.len() == 1
                    && states.len() == 3
                    && let (Some(_current), Some(next), Some(action)) =
                        (dec(states[0]), dec(states[1]), hex(states[2]))
                {
                    // v3: every non-zero action is a funclet RVA.
                    let action = Some(action).filter(|a| *a != 0);
                    let tag = if action.is_some() {
                        ActionTag::Funclet
                    } else {
                        ActionTag::None
                    };
                    func.unwind.push((next, tag, action, None));
                } else if columns.len() > 1
                    && states.len() == 2
                    && let (Some(_current), Some(next)) = (dec(states[0]), dec(states[1]))
                {
                    let text = columns.last().map(|c| c.trim()).unwrap_or("");
                    // `Dtor RVA: 0000318D`; `Dtor with Object: RVA: 00001010
                    // Frame offset for object pointer: 00000040`; `No unwind
                    // state`.
                    let with_fields = || {
                        let rva = text
                            .split("RVA:")
                            .nth(1)
                            .and_then(|r| r.split_whitespace().next())
                            .and_then(hex);
                        let object = text.rsplit(':').next().and_then(hex);
                        (rva, object)
                    };
                    let (tag, action, object) = if let Some(rest) = text.strip_prefix("Dtor RVA:") {
                        (ActionTag::Funclet, hex(rest), None)
                    } else if text.starts_with("Dtor with Object Pointer:") {
                        let (rva, object) = with_fields();
                        (ActionTag::DtorWithPtrToObj, rva, object)
                    } else if text.starts_with("Dtor with Object:") {
                        let (rva, object) = with_fields();
                        (ActionTag::DtorWithObj, rva, object)
                    } else if text.starts_with("No unwind state") {
                        (ActionTag::None, None, None)
                    } else {
                        panic!(
                            "dumpbin prints an unwind action this parser does not know: {text:?}"
                        )
                    };
                    func.unwind.push((next, tag, action, object));
                }
            }
        }
        if let Some(done) = current.take()
            && done.func_info_rva != 0
        {
            out.insert(done.begin, done);
        }
        out
    }

    // -----------------------------------------------------------------------
    // Decoding every C++ function of an image
    // -----------------------------------------------------------------------

    /// Handler RVA -> (the kind it resolved to, whether by code shape).
    type Handlers = BTreeMap<u32, (Option<HandlerKind>, bool)>;

    /// One decoded function: the `RUNTIME_FUNCTION`, its handler kind,
    /// and its FuncInfo.
    struct Decoded {
        begin: u32,
        end: u32,
        kind: HandlerKind,
        info: CxxFuncInfo,
    }

    /// Every `.pdata` entry of `image` whose handler resolves (through
    /// `names`, then by code shape) to a C++ kind, decoded — and, when
    /// `memory` is a second memory of the same image at `base`, decoded
    /// again from it and compared. Returns the decoded list and, per
    /// handler RVA, the kind and how it was resolved.
    fn decode_all(
        image: &PeImage,
        names: &dyn Fn(u64) -> Option<String>,
        second: Option<(&dyn MemoryTrait, u64)>,
    ) -> (Vec<Decoded>, Handlers) {
        let memory = image.as_memory();
        let base = image.base();
        let mut decoded = Vec::new();
        let mut handlers: Handlers = BTreeMap::new();
        for entry in read_pe_exception_directory(image).expect("exception directory") {
            if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
                continue;
            }
            let info = read_unwind_info(&memory, base, entry.unwind_info)
                .unwrap_or_else(|error| panic!("UNWIND_INFO of {:#x}: {error}", entry.begin));
            if info.flags & UNW_FLAG_CHAININFO != 0
                || info.flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) == 0
            {
                continue;
            }
            let Some(handler_rva) = info.handler_rva else {
                continue;
            };
            let (kind, _by_shape) = handlers
                .entry(handler_rva)
                .or_insert_with(|| {
                    let by_name = names(base + u64::from(handler_rva));
                    let kind = resolve_handler_kind(&memory, base, handler_rva, names);
                    (kind, by_name.is_none())
                })
                .clone();
            let Some(kind) = kind else {
                continue;
            };
            if CxxHandlerKind::of(&kind).is_none() {
                continue;
            }
            let resolver = |_: u64| Some(kind.clone());
            let func_info = cxx_func_info_of(&memory, base, &info, entry.begin, &resolver)
                .unwrap_or_else(|error| {
                    panic!(
                        "the FuncInfo of {:#x}..{:#x} (handler {kind}): {error}",
                        entry.begin, entry.end
                    )
                })
                .expect("a C++ kind decodes");
            if let Some((other, other_base)) = second {
                let again = cxx_func_info_of(other, other_base, &info, entry.begin, &resolver)
                    .unwrap_or_else(|error| {
                        panic!(
                            "the FuncInfo of {:#x} from the loaded module: {error}",
                            entry.begin
                        )
                    })
                    .expect("a C++ kind decodes");
                assert_eq!(
                    again, func_info,
                    "the FuncInfo of {:#x} decodes differently from the loaded module than from the file",
                    entry.begin
                );
            }
            decoded.push(Decoded {
                begin: entry.begin,
                end: entry.end,
                kind,
                info: func_info,
            });
        }
        (decoded, handlers)
    }

    /// The name of the `TypeDescriptor` at `rva`: `name[]` at +16 (x64)
    /// or +8 (x86), NUL-terminated, at most 4096 bytes.
    fn type_descriptor_name(image: &PeImage, rva: u32) -> Option<String> {
        let offset = if image.is_64_bit() { 16 } else { 8 };
        let start = rva as usize + offset;
        let stop = (start + 4096).min(image.image().len());
        let bytes = image.image().get(start..stop.max(start))?;
        let len = bytes.iter().position(|b| *b == 0)?;
        Some(String::from_utf8_lossy(&bytes[..len]).into_owned())
    }

    /// The four invariants of the brief, over every decoded function of
    /// `image`; `leaf_cap` is the dated ceiling on unwind actions that lie
    /// in code but in no `RUNTIME_FUNCTION` (the relaxation of invariant
    /// (a) — fix round 1, M4). Returns `(type descriptors checked, of which
    /// .?A, unwind actions outside every RUNTIME_FUNCTION)`.
    fn hold_invariants(
        label: &str,
        image: &PeImage,
        decoded: &[Decoded],
        leaf_cap: usize,
    ) -> (usize, usize, usize) {
        let table = read_pe_exception_directory(image).expect("exception directory");
        // The primary's begin of every entry: itself, or — for a chained
        // fragment (POGO moves a function's cold part; `ucrtbase.dll`'s
        // 0x3d58 has its IP map reach 0xf1236, measured) — the entry it is
        // a fragment of, through `chain_parent`.
        let memory = image.as_memory();
        let primary_begin: Vec<u32> = (0..table.len())
            .map(
                |index| match chain_parent(&table, &memory, image.base(), index) {
                    Ok(Some(parent)) => table[parent].begin,
                    _ => table[index].begin,
                },
            )
            .collect();
        // Which RUNTIME_FUNCTIONs share a FuncInfo (FH3: the parent and its
        // catch funclets name the same one).
        let mut by_func_info: BTreeMap<u32, Vec<(u32, u32)>> = BTreeMap::new();
        for d in decoded {
            by_func_info
                .entry(d.info.rva())
                .or_default()
                .push((d.begin, d.end));
        }
        let mut descriptors = 0;
        let mut msvc_class = 0;
        let mut leaf_actions = 0;
        let mut highest_unused_top = 0i64;
        for d in decoded {
            let where_ = format!("{label} {:#x}..{:#x} ({})", d.begin, d.end, d.kind);
            let states = d.info.max_state() as i64;
            // (a) funclets and actions in code and in a RUNTIME_FUNCTION.
            for (index, entry) in d.info.unwind_map().iter().enumerate() {
                assert!(
                    i64::from(entry.to_state) < states && entry.to_state >= -1,
                    "{where_}: state {index} unwinds to {}, outside -1..{states}",
                    entry.to_state
                );
                if let Some(rva) = entry.action.action_rva() {
                    assert!(
                        image.is_code_rva(rva),
                        "{where_}: unwind action {rva:#x} is not in a code section"
                    );
                    // A destructor called directly, or a funclet, may be a
                    // leaf with no RUNTIME_FUNCTION (msvcp140.dll's
                    // 0x60a90, measured): counted and printed, never a
                    // failure — a catch funclet always has one.
                    if lookup_runtime_function(&table, rva).is_none() {
                        leaf_actions += 1;
                    }
                }
            }
            for try_block in d.info.try_blocks() {
                assert!(
                    try_block.try_low >= 0
                        && try_block.try_low <= try_block.try_high
                        && try_block.try_high < try_block.catch_high
                        && i64::from(try_block.catch_high) < states,
                    "{where_}: try block states {}..{} catch {} do not fit {states} states",
                    try_block.try_low,
                    try_block.try_high,
                    try_block.catch_high
                );
                assert!(
                    !try_block.handlers.is_empty(),
                    "{where_}: a try with no catch"
                );
                for handler in &try_block.handlers {
                    assert!(
                        image.is_code_rva(handler.handler_rva),
                        "{where_}: catch funclet {:#x} is not in a code section",
                        handler.handler_rva
                    );
                    assert!(
                        lookup_runtime_function(&table, handler.handler_rva).is_some(),
                        "{where_}: catch funclet {:#x} is in no RUNTIME_FUNCTION",
                        handler.handler_rva
                    );
                    // (b) the type descriptor names a type.
                    if handler.type_descriptor_rva != 0 {
                        let name = type_descriptor_name(image, handler.type_descriptor_rva)
                            .unwrap_or_else(|| {
                                panic!(
                                    "{where_}: type descriptor {:#x} has no name",
                                    handler.type_descriptor_rva
                                )
                            });
                        assert!(
                            name.starts_with('.'),
                            "{where_}: type descriptor {:#x} is named {name:?}, not an MSVC type",
                            handler.type_descriptor_rva
                        );
                        descriptors += 1;
                        if name.starts_with(".?A") {
                            msvc_class += 1;
                        }
                    } else {
                        assert!(
                            handler.adjectives & rdex::pe_cxx_eh::HT_IS_STD_DOT_DOT != 0
                                || handler.adjectives == 0,
                            "{where_}: a catch with no type and adjectives {:#x}",
                            handler.adjectives
                        );
                    }
                    for continuation in handler.continuations.exact().unwrap_or_default() {
                        assert!(
                            image.is_code_rva(*continuation),
                            "{where_}: continuation {continuation:#x} is not in code"
                        );
                    }
                }
            }
            // (c) the IP map is sorted and inside the function or a funclet
            // sharing its FuncInfo (per segment under isSeparated).
            let ranges = &by_func_info[&d.info.rva()];
            let segments: Vec<(usize, u32, u32)> = match &d.info {
                CxxFuncInfo::V4(v4) if v4.is_separated() => v4
                    .separated_segments
                    .iter()
                    .map(|s| {
                        let entry =
                            lookup_runtime_function(&table, s.start_rva).unwrap_or_else(|| {
                                panic!(
                                    "{where_}: separated segment {:#x} is in no RUNTIME_FUNCTION",
                                    s.start_rva
                                )
                            });
                        (s.ip_entries, entry.begin, entry.end)
                    })
                    .collect(),
                _ => vec![(d.info.ip_to_state().len(), d.begin, d.end)],
            };
            let mut cursor = 0;
            for (count, seg_begin, seg_end) in segments {
                let entries = &d.info.ip_to_state()[cursor..cursor + count];
                cursor += count;
                assert!(
                    entries.windows(2).all(|w| w[0].ip_rva <= w[1].ip_rva),
                    "{where_}: the IP map is not sorted: {entries:?}"
                );
                for ip in entries {
                    let in_a_fragment = lookup_runtime_function_index(&table, ip.ip_rva)
                        .is_some_and(|index| {
                            ranges.iter().any(|(b, _)| *b == primary_begin[index])
                        });
                    let inside = (ip.ip_rva >= seg_begin && ip.ip_rva <= seg_end)
                        || ranges
                            .iter()
                            .any(|(b, e)| ip.ip_rva >= *b && ip.ip_rva <= *e)
                        || in_a_fragment;
                    assert!(
                        inside,
                        "{where_}: IP {:#x} is outside the function and every funclet sharing its FuncInfo ({ranges:x?})",
                        ip.ip_rva
                    );
                    // (d) every state named is below the state count.
                    assert!(
                        i64::from(ip.state) < states && ip.state >= -1,
                        "{where_}: IP {:#x} names state {}, outside -1..{states}",
                        ip.ip_rva,
                        ip.state
                    );
                }
            }
            // (d), aggregated and without the tautology: `maxState` is
            // "highest state number plus one", so the highest state that
            // any map names — try blocks, unwind targets, IP entries — must
            // be below it, and the message names the function. The
            // assertion that stood here compared `unwind_map.len()` with
            // `max_state`, which the reader makes equal by construction and
            // which therefore could not fail (fix round 1, M4).
            let highest_named = d
                .info
                .unwind_map()
                .iter()
                .map(|e| e.to_state)
                .chain(d.info.ip_to_state().iter().map(|e| e.state))
                .chain(
                    d.info
                        .try_blocks()
                        .iter()
                        .flat_map(|t| [t.try_low, t.try_high, t.catch_high]),
                )
                .max()
                .unwrap_or(-1);
            assert!(
                i64::from(highest_named) < states,
                "{where_}: the maps name state {highest_named} and maxState is {states}"
            );
            // How far `maxState` sits above the highest state anything
            // names is **measured and printed, not bounded**: the host
            // refused the bound. `msvcp140.dll 0x1000` has `maxState 3`
            // while nothing names state 2 (measured 2026-09-21) — a state
            // whose unwind entry exists and which no IP range is ever in is
            // a legitimate thing a compiler emits, so a ceiling here would
            // be a red on real data. The independent witness for `maxState`
            // is `dumpbin`'s `Max State:` line, compared in the fixture leg.
            highest_unused_top = highest_unused_top.max(states - i64::from(highest_named) - 1);
        }
        assert!(
            leaf_actions <= leaf_cap,
            "{label}: {leaf_actions} unwind actions lie in code but in no RUNTIME_FUNCTION, over the dated ceiling {leaf_cap}. Invariant (a) is relaxed for actions because a destructor can be a leaf (`msvcp140.dll 0x60a90`, measured 2026-09-19) — the ceiling is what keeps the relaxation from swallowing a regression that moved every action out of .pdata (fix round 1, M4)"
        );
        eprintln!(
            "{label}: {leaf_actions} leaf unwind actions (cap {leaf_cap}); at most {highest_unused_top} state(s) of a function above everything its maps name (measured, not bounded)"
        );
        (descriptors, msvc_class, leaf_actions)
    }

    // -----------------------------------------------------------------------
    // Leg 1: the fixtures
    // -----------------------------------------------------------------------

    fn build_or_skip(source: &str, target: Target) -> Option<Built> {
        match cxx_fixture::build(source, target) {
            Ok(built) => Some(built),
            Err(skip) => {
                skip.require(REQUIRE_CXX_EH_ORACLE);
                None
            }
        }
    }

    /// The x64 fixture leg for one build: decode, hold to dumpbin, to the
    /// PDB and to the invariants; return the decoded functions by name.
    /// What one fixture leg found: the decoded functions by name, and
    /// whether the PDB names were available. [`FixtureLeg::require_names`]
    /// is how a caller asks for the source-fact comparisons, loudly
    /// (fix round 1, M3).
    struct FixtureLeg {
        by_name: BTreeMap<String, Decoded>,
        names_available: bool,
    }

    impl FixtureLeg {
        /// Whether the source-fact assertions can run: they look functions
        /// up by the PDB's names. Without the `pdb-symbols` feature this is
        /// a **named skip**, a failure under the strict variable — never a
        /// silent return (fix round 1, M3).
        fn require_names(&self, label: &str) -> bool {
            if self.names_available {
                return true;
            }
            cxx_fixture::skip_decision(
                REQUIRE_CXX_EH_ORACLE,
                crate::strict(),
                &format!(
                    "{label}: the pdb-symbols feature is off, so the PDB names the source-fact comparisons look functions up by are not available"
                ),
            );
            false
        }

        /// Every decoded `FuncInfo` of this leg.
        fn infos(&self) -> impl Iterator<Item = &CxxFuncInfo> {
            self.by_name.values().map(|d| &d.info)
        }
    }

    fn fixture_leg(
        label: &str,
        built: &Built,
        expected: CxxHandlerKind,
        leaf_cap: usize,
    ) -> FixtureLeg {
        let image = PeImage::load(&built.bytes()).expect("the fixture loads");
        let names = Names::read(built.pdb.as_deref().expect("the fixture has a PDB"));
        let imports = read_pe_imports(&image).expect("imports");
        let exports = read_pe_exports(&image).expect("exports");
        let handler_names = HandlerNames::new(&image, &imports, &exports);
        let symbols = names.resolver(image.base());
        // The PDB first, then the image's own names, then the **code
        // shape**: `__GSHandlerCheck_EH*` is statically linked into every
        // build and has no name in the file, so without the last step this
        // leg's GS comparison depends on the `pdb-symbols` feature (found
        // by the M3 fix, which made that dependency loud).
        let resolver = |va: u64| {
            handler_names
                .resolve_with(&symbols, va)
                .or_else(|| handler_names.resolve_or_identify(va))
        };
        let (decoded, handlers) = decode_all(&image, &resolver, None);
        assert!(
            !decoded.is_empty(),
            "{label}: no function with a C++ handler decoded"
        );
        for (rva, (kind, _)) in &handlers {
            if let Some(kind) = kind
                && let Some(cxx) = CxxHandlerKind::of(kind)
            {
                assert_eq!(
                    cxx, expected,
                    "{label}: the handler at {rva:#x} ({kind}) is not the {expected} the build asked for"
                );
            }
        }
        let (descriptors, msvc_class, leaf) = hold_invariants(label, &image, &decoded, leaf_cap);
        eprintln!(
            "{label}: {} C++ functions decoded ({expected}); {descriptors} type descriptors ({msvc_class} classes); {leaf} direct destructor actions outside .pdata",
            decoded.len()
        );

        // The source-fact leg needs no Microsoft tool: build the map first
        // and hand it back whatever `dumpbin` does (fix round 1, M6).
        let by_name = |decoded: Vec<Decoded>| {
            let mut by_name = BTreeMap::new();
            for d in decoded {
                let name = names
                    .at
                    .get(&d.begin)
                    .and_then(|n| n.first().cloned())
                    .unwrap_or_else(|| format!("{:#x}", d.begin));
                by_name.insert(name, d);
            }
            FixtureLeg {
                by_name,
                names_available: names.available,
            }
        };

        // Microsoft's own decoder, field for field.
        let Some(text) = dumpbin_unwindinfo(&built.dll) else {
            cxx_fixture::skip_decision(
                REQUIRE_CXX_EH_ORACLE,
                crate::strict(),
                "dumpbin.exe is not beside cl.exe",
            );
            return by_name(decoded);
        };
        let reference = parse_dumpbin(&text);
        let mut compared = 0;
        for d in &decoded {
            let Some(r) = reference.get(&d.begin) else {
                panic!(
                    "{label}: dumpbin prints no FuncInfo for {:#x} ({})",
                    d.begin,
                    names.describe(d.begin)
                );
            };
            let where_ = format!("{label} {:#x} {}", d.begin, names.describe(d.begin));
            assert_eq!(r.func_info_rva, d.info.rva(), "{where_}: FuncInfo RVA");
            assert_eq!(r.end, d.end, "{where_}: the RUNTIME_FUNCTION's end");
            assert_eq!(
                r.is_fh4,
                expected == CxxHandlerKind::Frame4,
                "{where_}: version"
            );
            assert_eq!(
                r.handler_name,
                d.kind.to_string(),
                "{where_}: dumpbin names the handler differently"
            );
            // IP map: dumpbin prints offsets from the function start.
            let ours: Vec<(u32, i32)> = d
                .info
                .ip_to_state()
                .iter()
                .map(|e| {
                    (
                        if r.ip_absolute {
                            e.ip_rva
                        } else {
                            // An IP below the function begin is the bug this
                            // comparison exists to find: let it fail the
                            // assertion, not the subtraction (L6).
                            e.ip_rva.saturating_sub(d.begin)
                        },
                        e.state,
                    )
                })
                .collect();
            assert_eq!(ours, r.ip_map, "{where_}: IP-to-state map");
            // The discriminant is in the tuple: swapping `DtorWithObj` and
            // `DtorWithPtrToObj` in the decoder is a red here, where an
            // or-pattern over the object offset alone would stay green
            // (fix round 1, H3).
            let ours: Vec<(i32, ActionTag, Option<u32>, Option<u32>)> = d
                .info
                .unwind_map()
                .iter()
                .map(|e| {
                    let object = match e.action {
                        UnwindAction::DtorWithObj { object, .. }
                        | UnwindAction::DtorWithPtrToObj { object, .. } => Some(object),
                        _ => None,
                    };
                    (
                        e.to_state,
                        ActionTag::of(&e.action),
                        e.action.action_rva(),
                        object,
                    )
                })
                .collect();
            assert_eq!(ours, r.unwind, "{where_}: unwind map");
            assert_eq!(
                d.info.try_blocks().len(),
                r.try_blocks.len(),
                "{where_}: try blocks"
            );
            for (t, (low, high, catch_high, catches)) in
                d.info.try_blocks().iter().zip(&r.try_blocks)
            {
                assert_eq!(
                    (t.try_low, t.try_high, t.catch_high),
                    (*low, *high, *catch_high),
                    "{where_}: try states"
                );
                let ours: Vec<DumpbinCatch> = t
                    .handlers
                    .iter()
                    .map(|h| DumpbinCatch {
                        adjectives: h.adjectives,
                        type_descriptor: Some(h.type_descriptor_rva).filter(|r| *r != 0),
                        catch_object: Some(h.catch_object_disp as u32).filter(|c| *c != 0),
                        handler: h.handler_rva,
                    })
                    .collect();
                assert_eq!(&ours, catches, "{where_}: catch handlers");
            }
            match &d.info {
                CxxFuncInfo::V4(v4) => {
                    assert_eq!(v4.is_catch(), r.is_catch_funclet, "{where_}: isCatch");
                    assert_eq!(v4.frame_disp, r.frame_disp, "{where_}: dispFrame");
                    assert_eq!(v4.is_ehs(), r.ehs, "{where_}: EHs");
                    assert_eq!(v4.is_noexcept(), r.noexcept, "{where_}: NoExcept");
                }
                CxxFuncInfo::V3(v3) => {
                    assert_eq!(Some(v3.flags), r.eh_flags, "{where_}: EHFlags");
                    assert_eq!(Some(v3.max_state), r.max_state, "{where_}: maxState");
                    assert_eq!(v3.flags & 1 != 0, r.ehs, "{where_}: FI_EHS_FLAG");
                    assert_eq!(v3.is_noexcept(), r.noexcept, "{where_}: FI_EHNOEXCEPT_FLAG");
                    let ours: Vec<u32> = v3
                        .try_blocks
                        .iter()
                        .flat_map(|t| t.handlers.iter())
                        .map(|h| h.frame_disp.expect("x64 v3 carries dispFrame") as u32)
                        .collect();
                    assert_eq!(ours, r.catch_frame_disps, "{where_}: dispFrame per catch");
                }
                _ => unreachable!("a version this test does not know"),
            }
            if let Some(cookie) = r.gs_cookie_offset {
                let memory = image.as_memory();
                let info = read_unwind_info(
                    &memory,
                    image.base(),
                    lookup_runtime_function(&read_pe_exception_directory(&image).unwrap(), d.begin)
                        .unwrap()
                        .unwind_info,
                )
                .unwrap();
                let gs = gs_handler_data_of(&memory, image.base(), &info, &resolver)
                    .expect("GS data reads")
                    .unwrap_or_else(|| {
                        panic!(
                            "{where_}: dumpbin prints a GS cookie, gs_handler_data_of answers None"
                        )
                    });
                assert_eq!(
                    gs.cookie_offset as u32, cookie,
                    "{where_}: GS cookie offset"
                );
                assert!(gs.is_ehandler && gs.is_uhandler, "{where_}: GS flags");
            }
            compared += 1;
        }
        assert_eq!(
            compared,
            decoded.len(),
            "{label}: every decoded function was compared with dumpbin"
        );
        let extra: Vec<u32> = reference
            .keys()
            .filter(|b| !decoded.iter().any(|d| d.begin == **b))
            .copied()
            .collect();
        assert!(
            extra.is_empty(),
            "{label}: dumpbin decodes FuncInfos this reader did not reach: {extra:x?}"
        );
        eprintln!("{label}: {compared} FuncInfos agree with dumpbin field for field");

        // The PDB: every catch funclet is a `…$catch$N` symbol, every
        // unwind funclet a `…$dtor$N` one. Absent, the skip is loud
        // (fix round 1, M3): `require_names` says so for the source facts,
        // and this block says so for the names.
        if !names.available {
            cxx_fixture::skip_decision(
                REQUIRE_CXX_EH_ORACLE,
                crate::strict(),
                &format!(
                    "{label}: the pdb-symbols feature is off, so the funclet names are not compared"
                ),
            );
        }
        if names.available {
            let mut catches = 0;
            let mut dtors = 0;
            for d in &decoded {
                for h in d.info.catch_handlers() {
                    assert!(
                        names.any_contains(h.handler_rva, "catch$"),
                        "{label}: catch funclet {:#x} of {} is named {} in the PDB, not …$catch$N",
                        h.handler_rva,
                        names.describe(d.begin),
                        names.describe(h.handler_rva)
                    );
                    catches += 1;
                }
                for e in d.info.unwind_map() {
                    if let UnwindAction::Funclet { action_rva } = e.action {
                        assert!(
                            names.any_contains(action_rva, "dtor$"),
                            "{label}: unwind funclet {action_rva:#x} of {} is named {} in the PDB, not …$dtor$N",
                            names.describe(d.begin),
                            names.describe(action_rva)
                        );
                        dtors += 1;
                    }
                }
            }
            eprintln!(
                "{label}: {catches} catch funclets and {dtors} unwind funclets carry the PDB's names"
            );
            assert!(catches >= 1, "{label}: no catch funclet at all");
        }

        // The seeds: every funclet, deduplicated, in code.
        let (seeds, diagnostics) = cxx_seeds(&image, &resolver).expect("cxx_seeds");
        let catch_seeds = seeds
            .iter()
            .filter(|s| {
                matches!(
                    s.kind,
                    EntryKind::CxxFunclet {
                        kind: CxxFuncletKind::Catch
                    }
                )
            })
            .count();
        let unique_catches: BTreeSet<u32> = decoded
            .iter()
            .flat_map(|d| d.info.catch_handlers().map(|h| h.handler_rva))
            .collect();
        assert_eq!(catch_seeds, unique_catches.len(), "{label}: catch seeds");
        assert!(
            diagnostics.degraded().is_empty(),
            "{label}: cxx_seeds degraded: {diagnostics}"
        );

        by_name(decoded)
    }

    /// The x64 target with `/d2FH4-`: `__CxxFrameHandler3`.
    const FH3: Target = Target::MSVC_X64.with_flags(&["/d2FH4-"], &[]);
    /// The x64 target with the static CRT.
    const MT: Target = Target::MSVC_X64.with_flags(&["/MT"], &[]);

    fn source_facts_hierarchy(label: &str, by_name: &BTreeMap<String, Decoded>, image: &PeImage) {
        // rdex_catch_typed: one try, five typed catches in source order.
        let typed = &by_name["rdex_catch_typed"];
        assert_eq!(
            typed.info.try_blocks().len(),
            1,
            "{label}: rdex_catch_typed try blocks"
        );
        let handlers = &typed.info.try_blocks()[0].handlers;
        let descriptors: Vec<String> = handlers
            .iter()
            .map(|h| type_descriptor_name(image, h.type_descriptor_rva).unwrap())
            .collect();
        assert_eq!(
            descriptors,
            [
                ".?AUPlainError@rdex_fixture@@",
                ".?AW4Reason@rdex_fixture@@",
                ".?AUOuter@rdex_fixture@@",
                ".H",
                ".?AVBase@rdex_fixture@@",
            ],
            "{label}: rdex_catch_typed catches"
        );
        assert!(
            handlers[0].is_by_reference()
                && handlers[2].is_by_reference()
                && handlers[4].is_by_reference()
        );
        assert!(!handlers[1].is_by_reference() && !handlers[3].is_by_reference());
        // rdex_catch_all: one catch(...), HT_IsStdDotDot.
        let all = &by_name["rdex_catch_all"];
        let handlers = &all.info.try_blocks()[0].handlers;
        assert_eq!(handlers.len(), 1);
        assert!(
            handlers[0].is_catch_all() && handlers[0].adjectives == 0x40,
            "{label}: catch(...)"
        );
        // rdex_catch_nested: two try blocks, the inner's states inside the outer's.
        let nested = &by_name["rdex_catch_nested"];
        let blocks = nested.info.try_blocks();
        assert_eq!(blocks.len(), 2, "{label}: rdex_catch_nested try blocks");
        let (inner, outer) = if blocks[0].try_low > blocks[1].try_low {
            (&blocks[0], &blocks[1])
        } else {
            (&blocks[1], &blocks[0])
        };
        assert!(inner.try_low >= outer.try_low && inner.catch_high <= outer.try_high);
        assert!(outer.handlers[0].is_catch_all() && !inner.handlers[0].is_catch_all());
    }

    fn source_facts_cxx_eh(label: &str, by_name: &BTreeMap<String, Decoded>, image: &PeImage) {
        // eh_catch_with_gs_buffer: the GS-wrapped kind.
        let gs = &by_name["eh_catch_with_gs_buffer"];
        assert!(
            matches!(
                gs.kind,
                HandlerKind::GsHandlerCheckEh | HandlerKind::GsHandlerCheckEh4
            ),
            "{label}: eh_catch_with_gs_buffer's handler is {}",
            gs.kind
        );
        assert_eq!(gs.info.try_blocks().len(), 1);
        // eh_unwind_actions: states with actions, no try at all.
        let unwind = by_name
            .iter()
            .find(|(n, _)| n.contains("eh_unwind_actions"))
            .map(|(_, d)| d)
            .expect("eh_unwind_actions decoded");
        assert!(
            unwind.info.try_blocks().is_empty(),
            "{label}: eh_unwind_actions has a try"
        );
        assert_eq!(
            unwind.info.max_state(),
            2,
            "{label}: two guards, two states"
        );
        assert!(
            unwind
                .info
                .unwind_map()
                .iter()
                .all(|e| e.action.action_rva().is_some()),
            "{label}: every state of eh_unwind_actions runs a destructor"
        );
        // eh_catch_pointer: the pointee's descriptor.
        let pointer = &by_name["eh_catch_pointer"];
        let h = &pointer.info.try_blocks()[0].handlers[0];
        assert_eq!(
            type_descriptor_name(image, h.type_descriptor_rva).unwrap(),
            ".PEAUPayload@rdex_eh@@",
            "{label}: catch (Payload*)"
        );
        // eh_noexcept: the flag.
        let noexcept = by_name
            .iter()
            .find(|(n, _)| n.contains("eh_noexcept"))
            .map(|(_, d)| d)
            .expect("eh_noexcept decoded");
        let is_noexcept = match &noexcept.info {
            CxxFuncInfo::V3(v3) => v3.is_noexcept(),
            CxxFuncInfo::V4(v4) => v4.is_noexcept(),
            _ => unreachable!("a version this test does not know"),
        };
        assert!(is_noexcept, "{label}: eh_noexcept is not flagged noexcept");
        // eh_try_in_catch: the outer function and, under FH4, its catch
        // funclet's own FuncInfo with isCatch.
        let outer = &by_name["eh_try_in_catch"];
        // Under FH4 the parent's FuncInfo has the outer try alone and the
        // catch funclet's own FuncInfo has the inner one; under FH3 the
        // funclet has no FuncInfo of its own and the parent's carries both
        // (measured: 2 try blocks with `/d2FH4-`).
        let expected_in_parent = match &outer.info {
            CxxFuncInfo::V4(_) => 1,
            _ => 2,
        };
        assert_eq!(
            outer.info.try_blocks().len(),
            expected_in_parent,
            "{label}: eh_try_in_catch's try blocks"
        );
        let outer_block = outer
            .info
            .try_blocks()
            .iter()
            .find(|t| t.handlers[0].is_catch_all())
            .expect("the outer catch(...)");
        let funclet_rva = outer_block.handlers[0].handler_rva;
        let funclet = by_name.values().find(|d| d.begin == funclet_rva);
        match &outer.info {
            CxxFuncInfo::V4(_) => {
                let funclet =
                    funclet.expect("under FH4 the catch funclet with a try has its own FuncInfo");
                let CxxFuncInfo::V4(v4) = &funclet.info else {
                    panic!()
                };
                assert!(
                    v4.is_catch(),
                    "{label}: the funclet's FuncInfo is not isCatch"
                );
                assert!(
                    v4.frame_disp.is_some(),
                    "{label}: no dispFrame on the catch funclet"
                );
                assert_eq!(v4.try_blocks.len(), 1, "{label}: the inner try");
                assert_ne!(v4.rva, outer.info.rva());
            }
            CxxFuncInfo::V3(_) => {
                let funclet =
                    funclet.expect("under FH3 the catch funclet names the parent's FuncInfo");
                assert_eq!(
                    funclet.info.rva(),
                    outer.info.rva(),
                    "{label}: FH3 funclet shares the parent's FuncInfo"
                );
            }
            _ => unreachable!("a version this test does not know"),
        }
    }

    #[test]
    fn hierarchy_fh4_x64_decodes_as_the_source_dumpbin_and_the_pdb_say() {
        let Some(built) = build_or_skip("hierarchy.cpp", Target::MSVC_X64) else {
            return;
        };
        let image = PeImage::load(&built.bytes()).unwrap();
        let leg = fixture_leg("hierarchy /EHsc x64", &built, CxxHandlerKind::Frame4, 0);
        if leg.require_names("hierarchy /EHsc x64") {
            source_facts_hierarchy("hierarchy FH4", &leg.by_name, &image);
        }
    }

    #[test]
    fn hierarchy_fh3_x64_decodes_as_the_source_dumpbin_and_the_pdb_say() {
        let Some(built) = build_or_skip("hierarchy.cpp", FH3) else {
            return;
        };
        let image = PeImage::load(&built.bytes()).unwrap();
        let leg = fixture_leg("hierarchy /d2FH4- x64", &built, CxxHandlerKind::Frame3, 0);
        if leg.require_names("hierarchy /d2FH4- x64") {
            source_facts_hierarchy("hierarchy FH3", &leg.by_name, &image);
        }
    }

    #[test]
    fn cxx_eh_fh4_x64_decodes_as_the_source_dumpbin_and_the_pdb_say() {
        let Some(built) = build_or_skip("cxx_eh.cpp", Target::MSVC_X64) else {
            return;
        };
        let image = PeImage::load(&built.bytes()).unwrap();
        let leg = fixture_leg("cxx_eh /EHsc x64", &built, CxxHandlerKind::Frame4, 0);
        if leg.require_names("cxx_eh /EHsc x64") {
            source_facts_cxx_eh("cxx_eh FH4", &leg.by_name, &image);
            assert_eq!(
                leg.by_name["eh_catch_with_gs_buffer"].kind,
                HandlerKind::GsHandlerCheckEh4
            );
        }
    }

    #[test]
    fn cxx_eh_fh3_x64_decodes_as_the_source_dumpbin_and_the_pdb_say() {
        let Some(built) = build_or_skip("cxx_eh.cpp", FH3) else {
            return;
        };
        let image = PeImage::load(&built.bytes()).unwrap();
        let leg = fixture_leg("cxx_eh /d2FH4- x64", &built, CxxHandlerKind::Frame3, 0);
        if leg.require_names("cxx_eh /d2FH4- x64") {
            source_facts_cxx_eh("cxx_eh FH3", &leg.by_name, &image);
            assert_eq!(
                leg.by_name["eh_catch_with_gs_buffer"].kind,
                HandlerKind::GsHandlerCheckEh
            );
        }
    }

    /// `/O2` is where the optimiser turns destructor calls into
    /// `UnwindMapEntry4` types 1 and 2 (at `/Od` every action is a funclet),
    /// so it is the only host evidence for the `DtorWithObj` and
    /// `DtorWithPtrToObj` branches — both asserted present here, and both
    /// compared with `dumpbin`'s own word for the type (fix round 1, H3).
    #[test]
    fn cxx_eh_fh4_x64_o2_decodes_as_dumpbin_says() {
        let Some(built) = build_or_skip("cxx_eh.cpp", Target::MSVC_X64.optimized()) else {
            return;
        };
        // `/O2` inlines `eh_throw` into its callers, which leaves a
        // destructor to run from a function that has no `RUNTIME_FUNCTION`
        // of its own: the dated leaf ceiling (fix round 1, M4).
        let leg = fixture_leg("cxx_eh /EHsc /O2 x64", &built, CxxHandlerKind::Frame4, 4);
        let mut with_obj = 0;
        let mut with_ptr_to_obj = 0;
        for info in leg.infos() {
            for entry in info.unwind_map() {
                match entry.action {
                    UnwindAction::DtorWithObj { .. } => with_obj += 1,
                    UnwindAction::DtorWithPtrToObj { .. } => with_ptr_to_obj += 1,
                    _ => {}
                }
            }
        }
        eprintln!(
            "cxx_eh /EHsc /O2 x64: {with_obj} DtorWithObj and {with_ptr_to_obj} DtorWithPtrToObj unwind actions, each compared with dumpbin's own name for the type"
        );
        assert!(
            with_obj > 0,
            "no DtorWithObj action decoded: the type-1 branch has no host evidence"
        );
        assert!(
            with_ptr_to_obj > 0,
            "no DtorWithPtrToObj action decoded: the type-2 branch has no host evidence. `eh_partially_constructed` in cxx_eh.cpp exists to produce one (measured 2026-09-21 at /O2); if the compiler stopped emitting it, say so here rather than deleting the assertion"
        );
    }

    /// A separate optimized translation unit, with the PDB used only for the
    /// expected identity. Equality for *every* handler reference checks both
    /// directions: a real FH4 cannot disappear and another kind cannot become FH4.
    #[test]
    fn optimized_static_fixture_identifies_only_the_pdb_named_frame_handler4() {
        let Some(built) = build_or_skip("cxx_eh.cpp", MT.optimized()) else {
            return;
        };
        let names = Names::read(built.pdb.as_deref().expect("PDB"));
        if !names.available {
            cxx_fixture::skip_decision(
                REQUIRE_CXX_EH_ORACLE,
                crate::strict(),
                "the optimized static fixture needs pdb-symbols for its reference identity",
            );
            return;
        }
        let expected = names
            .rva_of("__CxxFrameHandler4")
            .expect("fixture must link FH4");
        let image = PeImage::load(&built.bytes()).unwrap();
        let targets = rdex::read_pe_seh_targets(&image).unwrap();
        let mut positives = 0;
        for function in &targets.functions {
            let is_fh4 = function.handler_rva == expected;
            assert_eq!(
                function.handler_kind == Some(HandlerKind::CxxFrameHandler4),
                is_fh4,
                "handler identity differs from the optimized fixture's PDB"
            );
            positives += usize::from(is_fh4);
        }
        assert!(
            positives > 0 && positives < targets.functions.len(),
            "fixture must exercise FH4 and other handlers"
        );
    }

    /// The `/MT` build: every CRT handler is statically linked and nameless
    /// without the PDB. The PDB is the ground truth; the shape
    /// identification is held to it with the PDB withheld.
    #[test]
    fn a_static_crt_build_has_its_handlers_identified_by_code_shape() {
        let Some(built) = build_or_skip("hierarchy.cpp", MT) else {
            return;
        };
        let image = PeImage::load(&built.bytes()).unwrap();
        let names = Names::read(built.pdb.as_deref().expect("PDB"));
        if !names.available {
            // The PDB *is* the ground truth of this leg: without it the
            // shape identification is compared with nothing (fix round 1,
            // M3).
            cxx_fixture::skip_decision(
                REQUIRE_CXX_EH_ORACLE,
                crate::strict(),
                "the pdb-symbols feature is off, so the /MT build's handler names — the ground truth the code-shape identification is held to — are not available",
            );
            return;
        }
        let imports = read_pe_imports(&image).unwrap();
        let exports = read_pe_exports(&image).unwrap();
        let handler_names = HandlerNames::new(&image, &imports, &exports);
        let memory = image.as_memory();
        let base = image.base();
        // Every distinct handler RVA the .pdata names, with the PDB's name.
        let mut handlers: BTreeMap<u32, usize> = BTreeMap::new();
        for entry in read_pe_exception_directory(&image).unwrap() {
            if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
                continue;
            }
            let info = read_unwind_info(&memory, base, entry.unwind_info).unwrap();
            if info.flags & UNW_FLAG_CHAININFO != 0 {
                continue;
            }
            if let Some(rva) = info.handler_rva {
                *handlers.entry(rva).or_default() += 1;
            }
        }
        let mut recovered = 0;
        let mut unknown = Vec::new();
        let mut table = Vec::new();
        for (rva, functions) in &handlers {
            let truth = names.describe(*rva);
            assert!(
                handler_names.resolve(base + u64::from(*rva)).is_none(),
                "the /MT build's handler at {rva:#x} ({truth}) has a name without the PDB; the test would prove nothing"
            );
            let by_code = identify_handler_by_code(&memory, base, *rva);
            let combined = handler_names.resolve_or_identify(base + u64::from(*rva));
            let expected = HandlerKind::from_name(&truth);
            match (&by_code, &expected) {
                (Some(kind), HandlerKind::Other(_)) if !expected.has_scope_table() => {
                    panic!("{rva:#x} is {truth} in the PDB and the shape says {kind}")
                }
                (Some(kind), expected) => {
                    assert_eq!(kind, expected, "{rva:#x} ({truth})");
                    assert_eq!(combined.as_deref(), Some(kind.to_string().as_str()));
                    if truth == "__C_specific_handler_noexcept" {
                        // Keep the measured wrapper bytes unchanged but contradict
                        // its delegate identity. The shape alone must not suffice.
                        let reject_delegate =
                            |va| (va != base + u64::from(*rva)).then(|| "unrelated".to_owned());
                        assert_eq!(
                            resolve_handler_kind(&memory, base, *rva, &reject_delegate),
                            None
                        );
                    }
                    recovered += functions;
                }
                (None, HandlerKind::Other(_)) if !expected.has_scope_table() => {}
                (None, expected) => unknown.push(format!(
                    "{rva:#x} {truth} ({expected}), {functions} functions"
                )),
            }
            table.push(format!(
                "  {rva:#x} {truth}: {}",
                by_code
                    .map(|k| k.to_string())
                    .unwrap_or_else(|| "not identified".into())
            ));
        }
        eprintln!(
            "/MT hierarchy.dll handlers by code shape:\n{}",
            table.join("\n")
        );
        // And the seeds with the PDB withheld equal the seeds with it.
        let with_pdb = {
            let symbols = names.resolver(base);
            let resolver = |va: u64| handler_names.resolve_with(&symbols, va);
            cxx_seeds(&image, &resolver).unwrap().0
        };
        let (without_pdb, diagnostics) =
            cxx_seeds(&image, &|va| handler_names.resolve_or_identify(va)).unwrap();
        // cxx_seeds returns sorted, deduplicated lists. Compare their members,
        // not just their lengths: a missing and an extra entry could cancel.
        let missing = with_pdb
            .iter()
            .filter(|s| without_pdb.binary_search(s).is_err())
            .count();
        let unexpected = without_pdb
            .iter()
            .filter(|s| with_pdb.binary_search(s).is_err())
            .count();
        eprintln!(
            "C++ metadata coverage: matched PDB={}, without PDB={}, missing={missing}, unexpected={unexpected}, degraded without PDB={}",
            with_pdb.len(),
            without_pdb.len(),
            diagnostics.degraded().len()
        );
        assert!(
            unknown.is_empty(),
            "CRT handlers the PDB names and no shape identifies:\n{}",
            unknown.join("\n")
        );
        let named: usize = handlers.values().sum();
        eprintln!(
            "/MT hierarchy.dll: {recovered} of {named} handler-bearing functions have their handler identified by code shape ({} distinct handlers)",
            handlers.len()
        );
        assert!(
            recovered >= 190,
            "recovered {recovered}, floor 190 (measured 193 on 2026-09-19)"
        );

        assert_eq!(without_pdb, with_pdb, "cxx_seeds without the PDB");
        assert!(with_pdb.len() >= 8, "{} funclet seeds", with_pdb.len());
        // `resolve_or_identify` answers a name, so cxx_seeds' own shape
        // note is written by the reader that identified it — none here,
        // the resolver did.
        assert!(diagnostics.degraded().is_empty(), "{diagnostics}");
        eprintln!(
            "/MT hierarchy.dll: {} C++ funclet seeds, with and without the PDB",
            with_pdb.len()
        );
    }

    /// x86: `FuncInfo` with absolute pointers, reached through the PDB's
    /// `__ehfuncinfo$` symbols (there is no `.pdata` to reach it from).
    fn x86_leg(label: &str, built: &Built) -> BTreeMap<String, rdex::pe_cxx_eh::FuncInfo3> {
        let image = PeImage::load(&built.bytes()).expect("the x86 fixture loads");
        assert!(!image.is_64_bit());
        let names = Names::read(built.pdb.as_deref().expect("PDB"));
        if !names.available {
            // x86 has no `.pdata`: the PDB's `__ehhandler$` labels are the
            // only way into a FuncInfo here, so without them this leg
            // compares nothing (fix round 1, M3).
            cxx_fixture::skip_decision(
                REQUIRE_CXX_EH_ORACLE,
                crate::strict(),
                "the pdb-symbols feature is off, so the x86 __ehhandler$ thunks this leg reads the FuncInfo through are not available",
            );
            return BTreeMap::new();
        }
        let memory = image.as_memory();
        let base = image.base();
        let imports = read_pe_imports(&image).expect("imports");
        let exports = read_pe_exports(&image).expect("exports");
        let handler_names = HandlerNames::new(&image, &imports, &exports);
        let mut decoded = BTreeMap::new();
        // The PDB names no `__ehfuncinfo$` data symbol (measured: the x86
        // PDB carries `__ehhandler$<f>` and `__catch$<f>$N` procedures, and
        // the FuncInfo symbol stays in the .obj), so the FuncInfo is reached
        // the way the CRT reaches it: through the thunk's `mov eax, imm32`.
        for (rva, name) in names.with_prefix("__ehhandler$") {
            let thunk = x86_eh_thunk(&memory, base, rva)
                .unwrap_or_else(|| panic!("{label}: {name} at {rva:#x} is not a mov/jmp thunk"));
            let target = handler_names
                .resolve(base + u64::from(thunk.jump_target_rva))
                .unwrap_or_else(|| {
                    panic!(
                        "{label}: {name} jumps to {:#x}, which no import or export names",
                        thunk.jump_target_rva
                    )
                });
            assert_eq!(
                HandlerKind::from_name(&target),
                HandlerKind::CxxFrameHandler3,
                "{label}: {name} jumps to {target}"
            );
            let info = read_func_info3(&memory, base, thunk.func_info_rva, Layout::X86Absolute)
                .unwrap_or_else(|error| {
                    panic!(
                        "{label}: {name} -> FuncInfo at {:#x}: {error}",
                        thunk.func_info_rva
                    )
                });
            assert!(info.ip_to_state.is_empty(), "{label}: x86 has no IP map");
            assert!(info.unwind_help_disp.is_none());
            for handler in info.try_blocks.iter().flat_map(|t| t.handlers.iter()) {
                assert!(
                    image.is_code_rva(handler.handler_rva),
                    "{label}: {name}: catch funclet {:#x} not in code",
                    handler.handler_rva
                );
                assert!(
                    names.any_contains(handler.handler_rva, "catch$"),
                    "{label}: {name}: catch funclet {:#x} is {} in the PDB",
                    handler.handler_rva,
                    names.describe(handler.handler_rva)
                );
                if handler.type_descriptor_rva != 0 {
                    let td = type_descriptor_name(&image, handler.type_descriptor_rva).unwrap();
                    assert!(td.starts_with('.'), "{label}: {td:?}");
                }
            }
            for entry in &info.unwind_map {
                if let Some(action) = entry.action.action_rva() {
                    assert!(
                        image.is_code_rva(action),
                        "{label}: {name}: action {action:#x} not in code"
                    );
                }
            }
            decoded.insert(
                name.trim_start_matches("__ehhandler$")
                    .trim_start_matches('_')
                    .to_string(),
                info,
            );
        }
        assert!(
            !decoded.is_empty(),
            "{label}: the PDB names no __ehhandler$; it names {} symbols, e.g. {:?}",
            names.at.values().map(Vec::len).sum::<usize>(),
            names
                .at
                .values()
                .flatten()
                .filter(|n| n.contains("handler") || n.contains("catch"))
                .take(8)
                .collect::<Vec<_>>()
        );
        // No __CxxFrameHandler4 anywhere in an x86 image.
        assert!(
            !image
                .image()
                .to_flat()
                .windows(19)
                .any(|w| w == b"__CxxFrameHandler4\0"),
            "{label}: an x86 image names __CxxFrameHandler4"
        );
        assert!(
            names.rva_of("___CxxFrameHandler3").is_some()
                || image
                    .image()
                    .to_flat()
                    .windows(19)
                    .any(|w| w == b"__CxxFrameHandler3\0"),
            "{label}: no __CxxFrameHandler3 in the x86 image"
        );
        eprintln!(
            "{label}: {} x86 FuncInfos decoded through the PDB's __ehhandler$ thunks",
            decoded.len()
        );
        decoded
    }

    #[test]
    fn x86_func_info_holds_absolute_pointers_and_names_no_frame_handler_4() {
        let Some(built) = build_or_skip("hierarchy.cpp", Target::MSVC_X86) else {
            return;
        };
        let decoded = x86_leg("hierarchy x86", &built);
        if decoded.is_empty() {
            return;
        }
        let typed = &decoded["rdex_catch_typed"];
        assert_eq!(typed.layout, Layout::X86Absolute);
        assert_eq!(typed.try_blocks.len(), 1);
        assert_eq!(typed.try_blocks[0].handlers.len(), 5);
        assert!(
            typed.try_blocks[0]
                .handlers
                .iter()
                .all(|h| h.frame_disp.is_none())
        );
        assert_eq!(decoded["rdex_catch_nested"].try_blocks.len(), 2);
        let Some(built) = build_or_skip("cxx_eh.cpp", Target::MSVC_X86) else {
            return;
        };
        let decoded = x86_leg("cxx_eh x86", &built);
        let unwind = decoded
            .iter()
            .find(|(n, _)| n.contains("eh_unwind_actions"))
            .map(|(_, d)| d)
            .unwrap();
        assert!(unwind.try_blocks.is_empty());
        assert_eq!(unwind.max_state, 2);
        let noexcept = decoded
            .iter()
            .find(|(n, _)| n.contains("eh_noexcept"))
            .map(|(_, d)| d)
            .unwrap();
        assert!(noexcept.is_noexcept());
    }

    // -----------------------------------------------------------------------
    // Leg 2: the shipped CRT images, really loaded
    // -----------------------------------------------------------------------

    /// Functions decoded per version, measured 2026-09-19 on the modules
    /// named (Windows 11 26100, vcruntime 14.51.36247): dated floors.
    ///
    /// The brief expected `vcruntime140.dll`'s own functions on
    /// `__CxxFrameHandler3` (its export); measured, the CRT is itself built
    /// with FH4 — one function of `vcruntime140.dll` uses a private,
    /// nameless `__CxxFrameHandler4` copy at `0x1b910` (identified by
    /// shape), `vcruntime140_1.dll` has no C++ function at all, `msvcp140.dll`
    /// has 525 on the imported `__CxxFrameHandler4` (91 of them through the
    /// nameless `__GSHandlerCheck_EH4`), and `ucrtbase.dll` 58 on its
    /// exported `__CxxFrameHandler3` (6 through `__GSHandlerCheck_EH`).
    /// None of the four has a typed catch: invariant (b)'s leg is the
    /// fixtures'.
    /// The dated ceiling on unwind actions that lie in code but in no
    /// `RUNTIME_FUNCTION`, per module — the ratchet under the relaxation of
    /// invariant (a) (fix round 1, M4). **Measured 2026-09-19/21**:
    /// `vcruntime140.dll` 1, `vcruntime140_1.dll` 0, `msvcp140.dll` 894,
    /// `ucrtbase.dll` 2. The caps are the measurements with no slack: a
    /// regression that moved actions out of `.pdata` is a red, and a CRT
    /// update that legitimately moves one is a one-line re-measurement in
    /// the commit that observes it.
    const CRT_LEAF_ACTION_CAPS: &[(&str, usize)] = &[
        ("vcruntime140.dll", 1),
        ("vcruntime140_1.dll", 0),
        ("msvcp140.dll", 894),
        ("ucrtbase.dll", 2),
    ];

    const CRT_FLOORS: &[(&str, CxxHandlerKind, usize)] = &[
        ("vcruntime140.dll", CxxHandlerKind::Frame4, 1),
        ("msvcp140.dll", CxxHandlerKind::Frame4, 500),
        ("ucrtbase.dll", CxxHandlerKind::Frame3, 50),
    ];

    #[test]
    fn the_crt_images_func_infos_agree_with_themselves_loaded_and_on_disk() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let mut totals: BTreeMap<(String, CxxHandlerKind), usize> = BTreeMap::new();
        for (path, name) in REFERENCE_MODULES {
            let bytes = crate::host_files::read_or_panic(path);
            let image = PeImage::load(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
            let loaded = Loaded::load(path);
            let loaded_memory = loaded.memory();
            // The file image is at its preferred base; the loaded module
            // at the host's. Every RVA is base-independent, so the two
            // decodes must be equal — but the second memory has to be read
            // at its own base, so decode there separately through an image
            // remapped at that base.
            let image_at_loaded = PeImage::load_at(&bytes, loaded.base()).unwrap();
            let imports = read_pe_imports(&image).unwrap();
            let exports = read_pe_exports(&image).unwrap();
            let handler_names = HandlerNames::new(&image, &imports, &exports);
            let resolver = |va: u64| handler_names.resolve(va);
            let (decoded, handlers) = decode_all(&image, &resolver, None);
            // The same at the loaded base, from the loaded module's bytes.
            let names_at_loaded = HandlerNames::new(&image_at_loaded, &imports, &exports);
            let resolver_at_loaded = |va: u64| names_at_loaded.resolve(va);
            let (from_loaded, _) = decode_all(
                &image_at_loaded,
                &resolver_at_loaded,
                Some((&loaded_memory, loaded.base())),
            );
            assert_eq!(
                decoded.len(),
                from_loaded.len(),
                "{name}: decoded count on disk vs loaded"
            );
            for (a, b) in decoded.iter().zip(&from_loaded) {
                assert_eq!(a.begin, b.begin);
                assert_eq!(
                    a.info, b.info,
                    "{name}: {:#x} differs loaded vs on disk",
                    a.begin
                );
            }
            let leaf_cap = CRT_LEAF_ACTION_CAPS
                .iter()
                .find(|(module, _)| module == name)
                .map(|(_, cap)| *cap)
                .unwrap_or_else(|| panic!("{name} has no dated leaf-action ceiling"));
            let (descriptors, msvc_class, leaf) = hold_invariants(name, &image, &decoded, leaf_cap);
            let mut per_kind: BTreeMap<CxxHandlerKind, usize> = BTreeMap::new();
            for d in &decoded {
                *per_kind.entry(d.info.kind()).or_default() += 1;
                *totals.entry((name.to_string(), d.info.kind())).or_default() += 1;
            }
            let mut how: Vec<String> = handlers
                .iter()
                .map(|(rva, (kind, by_shape))| {
                    format!(
                        "    {rva:#x}: {} ({})",
                        kind.as_ref()
                            .map(|k| k.to_string())
                            .unwrap_or_else(|| "unresolved".into()),
                        if *by_shape {
                            "by code shape"
                        } else {
                            "by name"
                        }
                    )
                })
                .collect();
            how.sort();
            eprintln!(
                "{name}: {} C++ functions ({per_kind:?}); {descriptors} type descriptors, {msvc_class} of them .?A classes; {leaf} direct destructor actions in no RUNTIME_FUNCTION; handlers:\n{}",
                decoded.len(),
                how.join("\n")
            );
            let (seeds, diagnostics) = cxx_seeds(&image, &resolver).unwrap();
            assert!(diagnostics.degraded().is_empty(), "{name}: {diagnostics}");
            eprintln!(
                "{name}: {} funclet seeds; notes:\n{diagnostics}",
                seeds.len()
            );
        }
        for (module, kind, floor) in CRT_FLOORS {
            let count = totals
                .get(&(module.to_string(), *kind))
                .copied()
                .unwrap_or(0);
            assert!(
                count >= *floor,
                "{module}: {count} {kind} functions decoded, floor {floor}"
            );
        }
        eprintln!("CRT images: {totals:?}");
    }

    /// The nameless handlers of `ucrtbase.dll` are identified by shape:
    /// Windows' own CRT build carries the 14.44 layout.
    #[test]
    fn ucrtbase_nameless_handlers_are_identified_by_their_14_44_shape() {
        if !crate::host_can_run_the_oracle() {
            return;
        }
        let bytes = crate::host_files::read_or_panic("C:\\Windows\\System32\\ucrtbase.dll");
        let image = PeImage::load(&bytes).unwrap();
        let imports = read_pe_imports(&image).unwrap();
        let exports = read_pe_exports(&image).unwrap();
        let handler_names = HandlerNames::new(&image, &imports, &exports);
        let memory = image.as_memory();
        let base = image.base();
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut handlers: BTreeMap<u32, usize> = BTreeMap::new();
        for entry in read_pe_exception_directory(&image).unwrap() {
            if entry.unwind_info & RUNTIME_FUNCTION_INDIRECT != 0 {
                continue;
            }
            let info = read_unwind_info(&memory, base, entry.unwind_info).unwrap();
            if info.flags & UNW_FLAG_CHAININFO != 0 {
                continue;
            }
            if let Some(rva) = info.handler_rva {
                *handlers.entry(rva).or_default() += 1;
            }
        }
        let mut identified_functions = 0;
        let mut named = 0;
        for (rva, functions) in &handlers {
            let kind = identify_handler_by_code(&memory, base, *rva);
            if matches!(&kind, Some(HandlerKind::Other(name)) if name == "__GSHandlerCheck_SEH_noexcept")
            {
                // Same real wrapper, contradicted delegate. A byte match alone
                // must not grant the scope/GS layout to an unrelated handler.
                let reject = |va| (va != base + u64::from(*rva)).then(|| "unrelated".to_owned());
                assert_eq!(resolve_handler_kind(&memory, base, *rva, &reject), None);
            }
            // ucrtbase.dll exports `__CxxFrameHandler3` and
            // `__C_specific_handler` (measured — the brief expected them
            // nameless): where a name exists, the shape must agree with it,
            // a relation between the export table and the code.
            if let Some(name) = handler_names.resolve(base + u64::from(*rva)) {
                named += 1;
                let by_name = HandlerKind::from_name(&name);
                if !matches!(by_name, HandlerKind::Other(_)) {
                    assert_eq!(
                        kind.as_ref(),
                        Some(&by_name),
                        "ucrtbase.dll: {rva:#x} is exported as {name} and its shape says otherwise"
                    );
                }
            }
            *kinds
                .entry(
                    kind.as_ref()
                        .map(|k| k.to_string())
                        .unwrap_or_else(|| "not identified".into()),
                )
                .or_default() += functions;
            if kind.is_some() {
                identified_functions += functions;
            }
        }
        eprintln!(
            "ucrtbase.dll handler-bearing functions by identified kind: {kinds:?} ({named} of {} handlers have an export name)",
            handlers.len()
        );
        for kind in [
            "__C_specific_handler",
            "__GSHandlerCheck",
            "__CxxFrameHandler3",
            "__GSHandlerCheck_EH",
            "__GSHandlerCheck_SEH",
        ] {
            assert!(
                kinds.get(kind).is_some_and(|n| *n > 0),
                "ucrtbase.dll: no function identified as {kind}"
            );
        }
        let total: usize = handlers.values().sum();
        assert!(
            identified_functions * 10 >= total * 9,
            "{identified_functions} of {total} identified"
        );
        assert!(
            kinds.get("__CxxFrameHandler3").copied().unwrap_or(0) >= 50,
            "measured 52 on 2026-09-19"
        );
    }
}
