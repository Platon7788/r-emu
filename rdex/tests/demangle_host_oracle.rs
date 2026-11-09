//! Wave 6, Task 0 (audit decision D1): `rdex::demangle` — three canonical
//! crates behind one door — held to the **host's own demanglers** and to the
//! **source the fixtures were compiled from**.
//!
//! # The layer this compares — a failure here is not an `Engine` bug
//!
//! The reference is the host machine layer (`dbghelp`) and the checked-in
//! C++ sources; what is compared is a *string transformation*. A red case is
//! a demangler defect (the crate's or, measurably, the host's) or a wrapper
//! defect in `rdex/src/demangle/mod.rs`. Nothing here executes an
//! instruction.
//!
//! # Three legs, three references
//!
//! * **MSVC.** Every `.?AV…@@` / `.?AU…@@` / `.?AW4…@@` type-descriptor
//!   string in [`SAMPLE_MODULES`] (shipped System32 DLLs with real C++ in
//!   them) and in the compiled `hierarchy.dll`, plus that DLL's `?…` exports,
//!   through `rdex::demangle::msvc` (`rdex-undname`) against
//!   `UnDecorateSymbolName` on the same name spelled as its `??_R0…@8`
//!   descriptor symbol, compared exactly: rdex's default style writes
//!   dbghelp's text, so only the host's ` __ptr64` tokens are dropped
//!   (task DEMANGLE-UNDNAME, phase C). Beside them, a 49,992-name sample of
//!   DEMANGLE-EVAL's corpus, digest-pinned (`demangle_oracle/`), with every
//!   name that is not exact named in `known.tsv`, with who is right and the
//!   digest of rdex's answer. For `hierarchy.dll`
//!   the *source* is the second reference: `cxx_fixture::HIERARCHY_TYPE_DESCRIPTORS`
//!   says what each name means because we wrote the class.
//! * **Rust.** Every `_ZN…E` (legacy) and `_R…` (v0) public symbol of this
//!   test binary's own PDB, and of a small program compiled at test time with
//!   `-C symbol-mangling-version=v0` (`demangle_fixture/v0_names.rs`),
//!   through `rustc-demangle` against what dbghelp prints for the same symbol
//!   under `SYMOPT_UNDNAME` — dbghelp has carried a Rust demangler since
//!   Windows 10 2004, which is the only host reference a Rust name has.
//! * **Itanium.** Every `_ZTS` typeinfo-name export of the clang-built
//!   `itanium_rtti.dll` through `cpp_demangle` against
//!   `cxx_fixture::ITANIUM_TYPEINFO_NAMES` (the source is the reference —
//!   there is no `__cxa_demangle` on a stock Windows), and every other
//!   `_Z…` export of that DLL must at least demangle.
//! * **`llvm-cxxfilt`** (fix round 1, M4): LLVM's demangler ships beside
//!   the clang the fixture builder finds, demangles Rust v0 (its own
//!   implementation, since LLVM 13) and Itanium names in libiberty's
//!   spelling, and is the one host-resident reference the Rust and Itanium
//!   legs have. Every v0 name of the fixture object and of this binary's
//!   PDB through `rustc-demangle`, and every `_Z` export of
//!   `itanium_rtti.dll` through `cpp_demangle`, must equal its output
//!   exactly — no normalisation; a spelling difference is a named, counted
//!   entry in [`KNOWN_DISAGREEMENTS`] (today: the two construction vtables
//!   `cpp_demangle` prints with its operands swapped; the two post-fixes in
//!   `rdex::demangle::itanium` are what made the 17 thunk and 15 vtable
//!   rows agree). Absent tool: a named skip, loud under the strict
//!   variable.
//!
//! # A demangler bug is a finding, not a red
//!
//! The point of D1 is that these crates are better than anything written
//! here, and the oracle's job is to *find their gaps* and file them, not to
//! fail the gate on them. So a crate/host disagreement is red **only when it
//! is unnamed**: [`KNOWN_DISAGREEMENTS`] lists every input the oracle has
//! seen disagree, with the reason, and every entry there is a row in the
//! "demangler gaps" subsection of `docs/VECTRE-REQUESTS-STATUS.md`. An entry
//! that stops disagreeing is reported too, so the allowlist cannot grow
//! stale.
//!
//! # Floors
//!
//! Each leg asserts a floor on the names it compared, taken from the
//! measured count on 2026-09-19 and set below it, so a leg that found
//! nothing to compare (an empty section, a PDB that failed to load, a
//! fixture that did not build) is red rather than trivially green.
//!
//! # Host requirements
//!
//! Windows on x86-64, `dbghelp`, and the compilers `cxx_fixture` finds.
//! `RDEX_REQUIRE_DEMANGLE_ORACLE=1` turns every skip into a failure naming
//! this variable; `cargo xtask gate` sets it.
//!
//! # `unsafe`
//!
//! `rdex/src` is `#![deny(unsafe_code)]` and this changes nothing about that;
//! `tests/` is a separate crate. The FFI here is dbghelp, called under one
//! process-wide lock because dbghelp is not thread-safe.

mod cxx_fixture;
mod host_files;
mod pe_fixture;
mod rtti_fixture;
#[path = "demangle_oracle/spelling.rs"]
mod spelling;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The strict-mode variable this file answers to.
const REQUIRE_DEMANGLE_ORACLE: &str = "RDEX_REQUIRE_DEMANGLE_ORACLE";

/// Shipped DLLs with real C++ RTTI in them: the MSVC leg's population beyond
/// the fixture. Chosen by measurement on 2026-09-19 — most inbox DLLs strip
/// RTTI (`mshtml.dll` keeps 5 descriptors in 24 MB, `combase.dll` 4), and
/// these ten are the ones with the most: `uiautomationcore.dll` 448,
/// `Windows.UI.Xaml.dll` 415, `InputHost.dll` 126, `dbgeng.dll` 112, then
/// 79, 33, 41, 37, 16, 4.
const SAMPLE_MODULES: &[&str] = &[
    "C:\\Windows\\System32\\uiautomationcore.dll",
    "C:\\Windows\\System32\\Windows.UI.Xaml.dll",
    "C:\\Windows\\System32\\InputHost.dll",
    "C:\\Windows\\System32\\dbgeng.dll",
    "C:\\Windows\\System32\\TextInputFramework.dll",
    "C:\\Windows\\System32\\dbghelp.dll",
    "C:\\Windows\\System32\\windows.storage.dll",
    "C:\\Windows\\System32\\propsys.dll",
    "C:\\Windows\\System32\\d3d11.dll",
    "C:\\Windows\\System32\\combase.dll",
    // Wave 6 task 6, fix round 1 (review M2 and §4): the brief's step 1
    // asked for the shipped DLLs' descriptor names, and the richest C++
    // RTTI population on this host is MFC — 907 descriptors on x64, 920 on
    // x86, and the three disagreements below live nowhere else. Both
    // widths, because the x86 twin is where the `/MERGE:.rdata=.text`
    // scan is exercised. Optional: a host without MFC installed has
    // neither, and the floor decides whether enough remains.
    "C:\\Windows\\System32\\mfc140u.dll",
    "C:\\Windows\\SysWOW64\\mfc140u.dll",
];

/// Every crate/host disagreement this oracle has seen, by the exact mangled
/// input, with the reason. A row here is a row in
/// `docs/VECTRE-REQUESTS-STATUS.md` ("demangler gaps"). An unnamed
/// disagreement is red; a named one that no longer disagrees is reported
/// so the list can shrink.
const KNOWN_DISAGREEMENTS: &[(&str, &str)] = &[
    // cpp_demangle 0.5.1 prints a construction vtable (`_ZTC <type> <offset>
    // _ <base>`) as `<type>-in-<base>`; the Itanium ABI's reading, and what
    // libiberty and llvm-cxxfilt print, is `<base>-in-<type>` — the vtable
    // used while constructing the `Left` subobject of a `Diamond`. Found by
    // the llvm-cxxfilt leg on the two construction vtables of the fixture's
    // diamond. Not post-fixed: nothing in rdex names construction vtables
    // yet, and a rewrite around `-in-` is a guess about names that could
    // contain it.
    (
        "_ZTCN12rdex_fixture7DiamondE0_NS_4LeftE",
        "cpp_demangle: construction vtable operands swapped (`Diamond-in-Left` for `Left-in-Diamond`)",
    ),
    (
        "_ZTCN12rdex_fixture7DiamondE8_NS_5RightE",
        "same construction-vtable defect",
    ),
];

/// Floors on names compared per leg — measured 2026-09-19 and set below the
/// measurement (see the module doc).
// The population grew in fix round 1: 2,165 measured (the ten System32
// modules, `mfc140u.dll` at both widths, `hierarchy.dll`). The floor was
// lowered to 300 in that round on wrong arithmetic — 1,796 counts MFC's
// descriptors at both widths *before* the population dedupes them, and
// `mfc140u.dll` in fact contributes 967 distinct names, so a host without
// MFC compares 1,198, not 369 (re-review R1, which measured it by deleting
// the two rows). A floor is set below the measurement that the host
// running the gate makes, and the smallest such measurement here is the
// no-MFC 1,198: the floor goes back to 1,000, where it was.
const MSVC_DESCRIPTOR_FLOOR: usize = 1000;
const MSVC_HIERARCHY_EXPORT_FLOOR: usize = 2;
/// Wave 6 task 6: the RTTI symbol shapes — `??_7`, `??_R0`..`??_R4` — the
/// blind fixtures state and the reader computes on `hierarchy.dll` (both
/// widths), through `rdex::demangle::msvc` against `UnDecorateSymbolName`.
/// Measured 2026-09-19: 279 distinct shapes.
const MSVC_RTTI_SHAPE_FLOOR: usize = 250;
const RUST_SELF_FLOOR: usize = 40;
const RUST_V0_FLOOR: usize = 150;
const ITANIUM_OTHER_FLOOR: usize = 40;
/// `llvm-cxxfilt` legs: v0 names from the fixture object (measured 195),
/// v0 names from this binary's PDB (48), `_Z` exports of `itanium_rtti.dll`
/// (129).
const CXXFILT_V0_FLOOR: usize = 150;
const CXXFILT_SELF_FLOOR: usize = 40;
const CXXFILT_ITANIUM_FLOOR: usize = 100;

static ORACLE_SKIPPED: AtomicUsize = AtomicUsize::new(0);

#[cfg_attr(all(windows, target_arch = "x86_64"), allow(dead_code))]
fn host_can_run_the_oracle() -> bool {
    oracle_check(
        cfg!(all(windows, target_arch = "x86_64")),
        std::env::var(REQUIRE_DEMANGLE_ORACLE).as_deref() == Ok("1"),
    )
}

/// Whether strict mode is on, for the skips that are not about the host's
/// architecture (a fixture that did not build).
fn strict() -> bool {
    std::env::var(REQUIRE_DEMANGLE_ORACLE).as_deref() == Ok("1")
}

/// The decision behind [`host_can_run_the_oracle`]; the same shape as every
/// other host oracle here.
fn oracle_check(host_is_windows_x86_64: bool, strict: bool) -> bool {
    if host_is_windows_x86_64 {
        return true;
    }
    ORACLE_SKIPPED.fetch_add(1, Ordering::Relaxed);
    if strict {
        panic!(
            "{REQUIRE_DEMANGLE_ORACLE}=1 but this host is not Windows on x86-64: there is no dbghelp to hold the demanglers to, so the comparisons did not run and this test verified nothing"
        );
    }
    eprintln!(
        "skipping: this host is not Windows on x86-64, so it has no dbghelp to hold rdex::demangle to"
    );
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

/// The allowlist names inputs, and every input it names must be one the
/// oracle would look at — a typo there is a finding nobody can find.
#[test]
fn every_known_disagreement_is_a_mangled_name() {
    for (input, reason) in KNOWN_DISAGREEMENTS {
        assert!(
            input.starts_with(".?A")
                || input.starts_with('?')
                || input.starts_with("_Z")
                || input.starts_with("_R"),
            "`{input}` in KNOWN_DISAGREEMENTS is not a mangled name ({reason})"
        );
        assert!(!reason.is_empty(), "`{input}` needs a reason");
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[test]
fn the_oracle_is_skipped_here() {
    assert!(!host_can_run_the_oracle());
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod compare {
    use super::*;
    use std::ffi::c_void;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Mutex, OnceLock};

    #[allow(non_snake_case)]
    mod dbghelp {
        use std::ffi::c_void;
        use std::path::{Path, PathBuf};
        use std::sync::OnceLock;

        pub type Handle = *mut c_void;

        /// `SYMBOL_INFOW`, with a one-character name the callback reads past
        /// through `NameLen`.
        #[repr(C)]
        pub struct SymbolInfoW {
            pub size_of_struct: u32,
            pub type_index: u32,
            pub reserved: [u64; 2],
            pub index: u32,
            pub size: u32,
            pub mod_base: u64,
            pub flags: u32,
            pub value: u64,
            pub address: u64,
            pub register: u32,
            pub scope: u32,
            pub tag: u32,
            pub name_len: u32,
            pub max_name_len: u32,
            pub name: [u16; 1],
        }

        pub type EnumCallback =
            unsafe extern "system" fn(*const SymbolInfoW, u32, *mut c_void) -> i32;

        pub const SYMOPT_UNDNAME: u32 = 0x0000_0002;
        pub const SYMOPT_DEFERRED_LOADS: u32 = 0x0000_0004;
        pub const SYMOPT_NO_PROMPTS: u32 = 0x0008_0000;
        pub const SYMOPT_IGNORE_NT_SYMPATH: u32 = 0x0000_1000;
        pub const UNDNAME_COMPLETE: u32 = 0;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            pub fn GetCurrentProcess() -> Handle;
            pub fn GetLastError() -> u32;
            fn LoadLibraryW(name: *const u16) -> Handle;
            fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
        }

        /// The dbghelp this oracle binds, **by full path**, chosen at run
        /// time: the Windows SDK's Debuggers copy when one is installed, else
        /// the inbox `System32` one. They differ in what they can do — the
        /// inbox 10.0.26100 on this host strips the `_` off a Rust v0 name
        /// and stops, the SDK's 10.0.28000 is what WinDbg ships — and the
        /// oracle prints which one answered so a result names its reference.
        pub type SymInitializeWFn = unsafe extern "system" fn(Handle, *const u16, i32) -> i32;
        pub type SymCleanupFn = unsafe extern "system" fn(Handle) -> i32;
        pub type SymSetOptionsFn = unsafe extern "system" fn(u32) -> u32;
        pub type SymLoadModuleExWFn = unsafe extern "system" fn(
            Handle,
            Handle,
            *const u16,
            *const u16,
            u64,
            u32,
            *mut c_void,
            u32,
        ) -> u64;
        pub type SymUnloadModule64Fn = unsafe extern "system" fn(Handle, u64) -> i32;
        pub type SymEnumSymbolsWFn =
            unsafe extern "system" fn(Handle, u64, *const u16, EnumCallback, *mut c_void) -> i32;
        pub type UnDecorateSymbolNameWFn =
            unsafe extern "system" fn(*const u16, *mut u16, u32, u32) -> u32;

        pub struct Dbghelp {
            pub path: PathBuf,
            pub SymInitializeW: SymInitializeWFn,
            pub SymCleanup: SymCleanupFn,
            pub SymSetOptions: SymSetOptionsFn,
            pub SymLoadModuleExW: SymLoadModuleExWFn,
            pub SymUnloadModule64: SymUnloadModule64Fn,
            pub SymEnumSymbolsW: SymEnumSymbolsWFn,
            pub UnDecorateSymbolNameW: UnDecorateSymbolNameWFn,
        }

        /// Where a dbghelp may live, newest first.
        fn candidates() -> Vec<PathBuf> {
            let mut out = Vec::new();
            if let Some(explicit) = std::env::var_os("RDEX_DBGHELP") {
                out.push(PathBuf::from(explicit));
            }
            for kits in ["ProgramFiles(x86)", "ProgramFiles"] {
                if let Some(root) = std::env::var_os(kits) {
                    out.push(
                        Path::new(&root)
                            .join("Windows Kits")
                            .join("10")
                            .join("Debuggers")
                            .join("x64")
                            .join("dbghelp.dll"),
                    );
                }
            }
            if let Some(windir) = std::env::var_os("SystemRoot") {
                out.push(Path::new(&windir).join("System32").join("dbghelp.dll"));
            }
            out
        }

        fn wide(s: &str) -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        }

        /// Load `path` and bind the seven entry points, or say which one is
        /// missing.
        fn bind(path: &Path) -> Result<Dbghelp, String> {
            let name = wide(&path.to_string_lossy());
            // SAFETY: `LoadLibraryW` on a NUL-terminated path; `GetProcAddress`
            // on that module with NUL-terminated names; each pointer is
            // transmuted to the signature dbghelp documents for that export.
            unsafe {
                let module = LoadLibraryW(name.as_ptr());
                if module.is_null() {
                    return Err(format!(
                        "LoadLibraryW({}) failed: GetLastError = {}",
                        path.display(),
                        GetLastError()
                    ));
                }
                macro_rules! entry {
                    ($name:literal, $ty:ty) => {{
                        let p = GetProcAddress(module, concat!($name, "\0").as_ptr());
                        if p.is_null() {
                            return Err(format!("{} has no {}", path.display(), $name));
                        }
                        std::mem::transmute::<*const c_void, $ty>(p)
                    }};
                }
                Ok(Dbghelp {
                    path: path.to_path_buf(),
                    SymInitializeW: entry!("SymInitializeW", SymInitializeWFn),
                    SymCleanup: entry!("SymCleanup", SymCleanupFn),
                    SymSetOptions: entry!("SymSetOptions", SymSetOptionsFn),
                    SymLoadModuleExW: entry!("SymLoadModuleExW", SymLoadModuleExWFn),
                    SymUnloadModule64: entry!("SymUnloadModule64", SymUnloadModule64Fn),
                    SymEnumSymbolsW: entry!("SymEnumSymbolsW", SymEnumSymbolsWFn),
                    UnDecorateSymbolNameW: entry!("UnDecorateSymbolNameW", UnDecorateSymbolNameWFn),
                })
            }
        }

        static BOUND: OnceLock<Result<Dbghelp, String>> = OnceLock::new();

        /// The bound dbghelp, first candidate that loads.
        pub fn get() -> Result<&'static Dbghelp, String> {
            BOUND
                .get_or_init(|| {
                    let mut failures = Vec::new();
                    for candidate in candidates() {
                        if !candidate.is_file() {
                            continue;
                        }
                        match bind(&candidate) {
                            Ok(bound) => return Ok(bound),
                            Err(why) => failures.push(why),
                        }
                    }
                    Err(format!(
                        "no dbghelp.dll could be bound: {}",
                        failures.join("; ")
                    ))
                })
                .as_ref()
                .map_err(Clone::clone)
        }

        /// `FileVersion` of a PE on disk, from its `VS_FIXEDFILEINFO` — the
        /// four-part number the file properties dialog shows. Read with
        /// `rdex`'s own resource reader so the printout that names the
        /// reference needs no `version.dll`.
        pub fn file_version(path: &Path) -> Option<String> {
            let bytes = std::fs::read(path).ok()?;
            let image = rdex::pe_image::PeImage::load(&bytes).ok()?;
            let resources = rdex::pe_resources::read_pe_resources(&image).ok()?;
            let version = resources
                .iter()
                .find(|r| matches!(r.kind, rdex::pe_resources::ResourceId::Id(16)))?;
            let data = image.image().get(
                version.data_rva as usize
                    ..(version.data_rva as usize).checked_add(version.size as usize)?,
            )?;
            // VS_FIXEDFILEINFO starts at its 0xFEEF04BD signature; the file
            // version follows the signature and the structure version.
            let at = memchr::memmem::find(&data, &0xFEEF_04BDu32.to_le_bytes())?;
            let ms = u32::from_le_bytes(data.get(at + 8..at + 12)?.try_into().ok()?);
            let ls = u32::from_le_bytes(data.get(at + 12..at + 16)?.try_into().ok()?);
            Some(format!(
                "{}.{}.{}.{}",
                ms >> 16,
                ms & 0xFFFF,
                ls >> 16,
                ls & 0xFFFF
            ))
        }
    }

    /// dbghelp is not thread-safe, and `SymInitialize` is per process: one
    /// lock over every call in this file.
    static DBGHELP: Mutex<()> = Mutex::new(());

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// `UnDecorateSymbolName(name, UNDNAME_COMPLETE)`, or `None` when the
    /// host refuses the name (returns 0).
    fn host_undecorate(name: &str) -> Option<String> {
        let input = wide(name);
        let mut out = vec![0u16; 8192];
        // SAFETY: both buffers are valid for the lengths given; the function
        // writes at most `out_len` UTF-16 units into `out`.
        let lib = dbghelp::get().unwrap_or_else(|why| panic!("{why}"));
        let written = unsafe {
            (lib.UnDecorateSymbolNameW)(
                input.as_ptr(),
                out.as_mut_ptr(),
                out.len() as u32,
                dbghelp::UNDNAME_COMPLETE,
            )
        };
        if written == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&out[..written as usize]))
    }

    /// A public symbol dbghelp enumerated: its address and its name as
    /// dbghelp printed it under the options in force.
    struct EnumState {
        names: BTreeMap<u64, String>,
    }

    unsafe extern "system" fn collect(
        info: *const dbghelp::SymbolInfoW,
        _size: u32,
        context: *mut c_void,
    ) -> i32 {
        // SAFETY: dbghelp hands a valid `SYMBOL_INFOW` whose `name` field is
        // followed by `name_len` more UTF-16 units; `context` is the
        // `EnumState` this thread passed and nothing else touches it.
        unsafe {
            let state = &mut *(context as *mut EnumState);
            let info = &*info;
            // `NameLen` is documented as excluding the terminator, and
            // `SymEnumSymbolsW` counts it in anyway (measured: every name
            // came back one unit long with a trailing NUL) — so the name is
            // taken up to the first NUL inside `NameLen`.
            let len = info.name_len as usize;
            let name = std::slice::from_raw_parts(info.name.as_ptr(), len);
            let end = name.iter().position(|&u| u == 0).unwrap_or(len);
            state
                .names
                .insert(info.address, String::from_utf16_lossy(&name[..end]));
        }
        1
    }

    /// Every public symbol of `module` (an image file on disk with a PDB its
    /// RSDS record names), as `address -> (mangled, host-undecorated)`.
    ///
    /// Two passes: one with `SYMOPT_UNDNAME` off, one with it on, the module
    /// unloaded and reloaded between them so the option is in force from the
    /// load. Joined by address, which is the one thing both passes agree on.
    fn host_symbols(module: &Path) -> Result<BTreeMap<u64, (String, String)>, String> {
        let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
        let lib = dbghelp::get()?;
        // SAFETY: plain dbghelp calls with valid arguments; the handle is the
        // current-process pseudo-handle, which `SymInitializeW` accepts as an
        // identifier when it is not asked to invade.
        unsafe {
            let process = dbghelp::GetCurrentProcess();
            if (lib.SymInitializeW)(process, std::ptr::null(), 0) == 0 {
                return Err(format!(
                    "SymInitializeW failed: GetLastError = {}",
                    dbghelp::GetLastError()
                ));
            }
            let base_options = dbghelp::SYMOPT_DEFERRED_LOADS
                | dbghelp::SYMOPT_NO_PROMPTS
                | dbghelp::SYMOPT_IGNORE_NT_SYMPATH;
            let mut passes: Vec<BTreeMap<u64, String>> = Vec::new();
            let mut failure = None;
            for undname in [false, true] {
                (lib.SymSetOptions)(if undname {
                    base_options | dbghelp::SYMOPT_UNDNAME
                } else {
                    base_options
                });
                let image = wide(&module.to_string_lossy());
                let base = (lib.SymLoadModuleExW)(
                    process,
                    std::ptr::null_mut(),
                    image.as_ptr(),
                    std::ptr::null(),
                    0,
                    0,
                    std::ptr::null_mut(),
                    0,
                );
                if base == 0 {
                    failure = Some(format!(
                        "SymLoadModuleExW({}) failed: GetLastError = {}",
                        module.display(),
                        dbghelp::GetLastError()
                    ));
                    break;
                }
                let mut state = EnumState {
                    names: BTreeMap::new(),
                };
                let mask = wide("*");
                let ok = (lib.SymEnumSymbolsW)(
                    process,
                    base,
                    mask.as_ptr(),
                    collect,
                    (&mut state as *mut EnumState).cast(),
                );
                let error = dbghelp::GetLastError();
                (lib.SymUnloadModule64)(process, base);
                if ok == 0 {
                    failure = Some(format!(
                        "SymEnumSymbolsW({}) failed: GetLastError = {error}",
                        module.display()
                    ));
                    break;
                }
                passes.push(state.names);
            }
            (lib.SymCleanup)(process);
            if let Some(failure) = failure {
                return Err(failure);
            }
            let undecorated = passes.pop().expect("two passes");
            let mangled = passes.pop().expect("two passes");
            Ok(mangled
                .into_iter()
                .filter_map(|(address, name)| {
                    undecorated
                        .get(&address)
                        .map(|shown| (address, (name, shown.clone())))
                })
                .collect())
        }
    }

    /// Which dbghelp answered, for every printout that names the reference.
    fn reference_line() -> String {
        match dbghelp::get() {
            Ok(lib) => format!(
                "dbghelp: {} (FileVersion {})",
                lib.path.display(),
                dbghelp::file_version(&lib.path).unwrap_or_else(|| "unknown".into())
            ),
            Err(why) => format!("dbghelp: none bound ({why})"),
        }
    }

    /// A disagreement seen, for the report.
    #[derive(Debug)]
    struct Disagreement {
        input: String,
        crate_says: String,
        host_says: String,
    }

    /// Sort disagreements into the named (allowed) and the unnamed (red),
    /// and report the named ones that no longer disagree.
    /// Which mangling family a name belongs to, so a leg's absent
    /// allowlist entries are the ones it *could* have re-judged.
    fn family(input: &str) -> &'static str {
        if input.starts_with("_R") {
            "rust"
        } else if input.starts_with("_Z") {
            "itanium"
        } else {
            "msvc"
        }
    }

    /// Sort disagreements into the named (allowed) and the unnamed (red);
    /// red on a named entry that is in `population` and no longer disagrees
    /// (the crate or the host moved: close the finding, do not carry it —
    /// fix round 2, R4: this used to be the MSVC leg's private check, and
    /// the `_ZTC` entries could have gone stale unseen); print by name the
    /// entries of this leg's family that are not in its population and so
    /// could not be re-judged.
    fn judge(
        leg: &str,
        seen: Vec<Disagreement>,
        population: &BTreeSet<String>,
        compared: usize,
        floor: usize,
    ) {
        let named: BTreeSet<&str> = KNOWN_DISAGREEMENTS.iter().map(|(i, _)| *i).collect();
        let disagreeing: BTreeSet<&str> = seen.iter().map(|d| d.input.as_str()).collect();
        let families: BTreeSet<&str> = population.iter().map(|n| family(n)).collect();
        let stale: Vec<&str> = KNOWN_DISAGREEMENTS
            .iter()
            .map(|(input, _)| *input)
            .filter(|input| population.contains(*input) && !disagreeing.contains(input))
            .collect();
        let absent: Vec<&str> = KNOWN_DISAGREEMENTS
            .iter()
            .map(|(input, _)| *input)
            .filter(|input| families.contains(family(input)) && !population.contains(*input))
            .collect();
        if !absent.is_empty() {
            eprintln!(
                "{leg}: {} KNOWN_DISAGREEMENTS entries of this leg's family are not in its population (a different Windows build, or a different leg's names) and could not be re-judged:",
                absent.len()
            );
            for input in &absent {
                eprintln!("  absent: `{input}`");
            }
        }
        let (allowed, unnamed): (Vec<_>, Vec<_>) = seen
            .into_iter()
            .partition(|d| named.contains(d.input.as_str()));
        eprintln!(
            "{leg}: {compared} names compared (floor {floor}), {} named disagreement(s), {} unnamed",
            allowed.len(),
            unnamed.len()
        );
        for d in &allowed {
            eprintln!(
                "  named: `{}` crate `{}` host `{}`",
                d.input, d.crate_says, d.host_says
            );
        }
        assert!(
            compared >= floor,
            "{leg}: only {compared} names compared, below the floor of {floor}; the population this leg reads has shrunk or failed to load, and a floor under it is the difference between measured and assumed"
        );
        assert!(
            stale.is_empty(),
            "{leg}: {} KNOWN_DISAGREEMENTS entries no longer disagree — the crate or the host moved; close the finding in docs/VECTRE-REQUESTS-STATUS.md and remove them:\n{}",
            stale.len(),
            stale
                .iter()
                .map(|s| format!("  `{s}`"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        assert!(
            unnamed.is_empty(),
            "{leg}: {} unnamed crate/host disagreement(s). Each is a finding: add the input to KNOWN_DISAGREEMENTS with its reason and a row under \"demangler gaps\" in docs/VECTRE-REQUESTS-STATUS.md, or fix the wrapper in rdex/src/demangle/mod.rs if it is ours.\n{}",
            unnamed.len(),
            unnamed
                .iter()
                .map(|d| format!(
                    "  `{}`\n    crate: `{}`\n    host:  `{}`",
                    d.input, d.crate_says, d.host_says
                ))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    // -----------------------------------------------------------------
    // MSVC
    // -----------------------------------------------------------------

    /// Every `.?AV…@@` / `.?AU…@@` / `.?AW4…@@` string in `bytes`, once.
    fn type_descriptor_names(bytes: &[u8]) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        let finder = memchr::memmem::Finder::new(b".?A");
        for start in finder.find_iter(bytes) {
            let rest = &bytes[start..];
            let Some(end) = memchr::memchr(0, rest) else {
                continue;
            };
            let candidate = &rest[..end];
            let kind_ok = candidate.starts_with(b".?AV")
                || candidate.starts_with(b".?AU")
                || candidate.starts_with(b".?AW4");
            if !kind_ok
                || !candidate.ends_with(b"@@")
                || candidate.len() > 4096
                || !candidate.iter().all(|b| b.is_ascii_graphic())
            {
                continue;
            }
            names.insert(String::from_utf8_lossy(candidate).into_owned());
        }
        names
    }

    /// What the host prints for a type descriptor: the keyword and the
    /// type's name followed by `` `RTTI Type Descriptor'``. The suffix is
    /// dropped; keyword and name are what is compared — **with the host's
    /// ` __ptr64` annotations removed**. dbghelp writes ` __ptr64` after
    /// every 64-bit pointer and reference inside a template argument;
    /// LLVM's demangler, which `rdex-undname` ports, never writes it. It is a systematic rendering difference, not a demangling
    /// one, and is normalised here rather than listed 23 times.
    fn host_type_name(descriptor: &str) -> Option<String> {
        let symbol = format!("??_R0{}@8", &descriptor[1..]);
        let full = host_undecorate(&symbol)?;
        Some(
            full.strip_suffix(" `RTTI Type Descriptor'")
                .unwrap_or(&full)
                .replace(" __ptr64", ""),
        )
    }

    /// Whether the crate wrote dbghelp's text exactly: its default style
    /// (`undname::OutputStyle::Dbghelp`, task DEMANGLE-UNDNAME phase C) is
    /// dbghelp's spelling, so only the host's ` __ptr64` tokens are dropped.
    fn same_text(host: &str, ours: &str) -> bool {
        spelling::exact_reference(host) == ours
    }

    /// What the crate prints for the same descriptor: the keyword and the
    /// name, exactly as the host prints it (`struct ns::Foo`) — measured on
    /// dbghelp 10.0.28000, which keeps the `class`/`struct`/`enum` keyword
    /// in a type descriptor's undecoration.
    fn crate_type_name(descriptor: &str) -> Result<String, String> {
        rdex::demangle::msvc(descriptor).map_err(|e| e.to_string())
    }

    #[test]
    fn msvc_type_descriptors_agree_with_undecoratesymbolname() {
        if !host_can_run_the_oracle() {
            return;
        }
        let mut population: BTreeMap<String, String> = BTreeMap::new();
        for path in SAMPLE_MODULES {
            // An absent sample is a different Windows build, not a red: it
            // is skipped by name and the floor below judges what is left.
            let bytes = match crate::host_files::read(path) {
                Ok(bytes) => bytes,
                Err(error) if error.is_absent() => {
                    eprintln!(
                        "skipping `{path}`: {error} (the floor decides whether enough remains)"
                    );
                    continue;
                }
                Err(error) => panic!("this host cannot read {error}"),
            };
            let names = type_descriptor_names(&bytes);
            eprintln!("{path}: {} type descriptors", names.len());
            for name in names {
                population.entry(name).or_insert_with(|| path.to_string());
            }
        }
        if let Ok(built) = cxx_fixture::build("hierarchy.cpp", cxx_fixture::Target::MSVC_X64) {
            let names = type_descriptor_names(&built.bytes());
            eprintln!("hierarchy.dll: {} type descriptors", names.len());
            for name in names {
                population
                    .entry(name)
                    .or_insert_with(|| "hierarchy.dll".to_string());
            }
        } else if strict() {
            panic!(
                "{REQUIRE_DEMANGLE_ORACLE}=1 but hierarchy.cpp did not build here, so the fixture half of the MSVC leg did not run"
            );
        }

        let mut compared = 0usize;
        let mut host_refused = Vec::new();
        let mut seen = Vec::new();
        {
            let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
            for (name, from) in &population {
                let Some(host) = host_type_name(name) else {
                    host_refused.push(format!("{name} ({from})"));
                    continue;
                };
                compared += 1;
                match crate_type_name(name) {
                    // Phase C: exactly the host's text.
                    Ok(ours) if same_text(&host, &ours) => {}
                    Ok(ours) => seen.push(Disagreement {
                        input: name.clone(),
                        crate_says: ours,
                        host_says: host,
                    }),
                    Err(error) => seen.push(Disagreement {
                        input: name.clone(),
                        crate_says: format!("(rejected: {error})"),
                        host_says: host,
                    }),
                }
            }
        }
        eprintln!(
            "MSVC type descriptors: population {}, host refused {}; {}",
            population.len(),
            host_refused.len(),
            reference_line()
        );
        for refused in host_refused.iter().take(10) {
            eprintln!("  host refused: {refused}");
        }
        judge(
            "MSVC type descriptors",
            seen,
            &population.keys().cloned().collect(),
            compared,
            MSVC_DESCRIPTOR_FLOOR,
        );
    }

    /// The fixture's classes: the source is the reference here, exactly.
    #[test]
    fn hierarchy_type_descriptors_mean_what_the_source_says() {
        if !host_can_run_the_oracle() {
            return;
        }
        let built = match cxx_fixture::build("hierarchy.cpp", cxx_fixture::Target::MSVC_X64) {
            Ok(built) => built,
            Err(skip) => {
                skip.require(REQUIRE_DEMANGLE_ORACLE);
                return;
            }
        };
        let names = type_descriptor_names(&built.bytes());
        let mut compared = 0;
        for (descriptor, expected) in cxx_fixture::HIERARCHY_TYPE_DESCRIPTORS {
            assert!(
                names.contains(*descriptor),
                "hierarchy.dll carries no `{descriptor}`"
            );
            let ours = rdex::demangle::msvc(descriptor)
                .unwrap_or_else(|error| panic!("`{descriptor}`: {error}"));
            assert_eq!(
                ours, *expected,
                "`{descriptor}`: rdex says `{ours}`, the source says `{expected}`"
            );
            let any = rdex::demangle::any(descriptor).expect("routes to MSVC");
            assert_eq!(any.flavor, rdex::demangle::Flavor::Msvc);
            assert_eq!(any.name, *expected);
            compared += 1;
        }
        eprintln!("hierarchy.dll: {compared} descriptors match the source");
        assert_eq!(compared, cxx_fixture::HIERARCHY_TYPE_DESCRIPTORS.len());
    }

    /// The `?…` exports of `hierarchy.dll`, full signatures, crate against
    /// host, exactly: the default style writes dbghelp's text, so only the
    /// host's ` __ptr64` tokens are dropped (task DEMANGLE-UNDNAME, phase C).
    #[test]
    fn hierarchy_mangled_exports_agree_with_undecoratesymbolname() {
        if !host_can_run_the_oracle() {
            return;
        }
        let built = match cxx_fixture::build("hierarchy.cpp", cxx_fixture::Target::MSVC_X64) {
            Ok(built) => built,
            Err(skip) => {
                skip.require(REQUIRE_DEMANGLE_ORACLE);
                return;
            }
        };
        let image = rdex::pe_image::PeImage::load(&built.bytes()).expect("loads");
        let exports = rdex::pe_exports::read_pe_exports(&image).expect("exports");
        let mut compared = 0;
        let mut seen = Vec::new();
        let mut looked = BTreeSet::new();
        let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
        for export in &exports {
            let Some(name) = export.name.as_deref() else {
                continue;
            };
            if !name.starts_with('?') {
                continue;
            }
            looked.insert(name.to_string());
            let host = host_undecorate(name).unwrap_or_else(|| panic!("host refused `{name}`"));
            let ours = rdex::demangle::msvc(name).unwrap_or_else(|e| panic!("`{name}`: {e}"));
            compared += 1;
            eprintln!("  `{name}`\n    crate `{ours}`\n    host  `{host}`");
            if !same_text(&host, &ours) {
                seen.push(Disagreement {
                    input: name.to_string(),
                    crate_says: ours,
                    host_says: host,
                });
            }
        }
        judge(
            "hierarchy.dll ?-exports",
            seen,
            &looked,
            compared,
            MSVC_HIERARCHY_EXPORT_FLOOR,
        );
    }

    /// Task R28 (VectRE): input after the end of a mangled name. dbghelp
    /// refuses it, answering the input unchanged (10.0.28000 and the inbox
    /// 10.0.26100, measured 2026-10-03); rdex answers the text of the name
    /// alone, which is dbghelp's text for the name without the suffix, and
    /// says what it left over (`MsvcStructured::unconsumed`). If dbghelp
    /// starts rendering these, this is red and the decision is revisited.
    #[test]
    fn input_after_the_name_is_refused_by_undecoratesymbolname() {
        if !host_can_run_the_oracle() {
            return;
        }
        let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
        for (name, rest) in [
            ("?Tick@AController@@UAEHMW4ELevelTick@@@Z", "_SEH"),
            ("?Tick@AController@@UAEHMW4ELevelTick@@@Z", "_1"),
            ("?Tick@AController@@UAEHMW4ELevelTick@@@Z", "@"),
            ("?x@@3HA", "xyz"),
            ("?f@@YAXXZ", "$0"),
            ("??_7A@@6B@", "zz"),
        ] {
            let host = host_undecorate(name).unwrap_or_else(|| panic!("host refused `{name}`"));
            let ours = rdex::demangle::msvc(name).unwrap_or_else(|e| panic!("`{name}`: {e}"));
            assert!(
                same_text(&host, &ours),
                "`{name}`: host `{host}`, rdex `{ours}`"
            );
            let input = format!("{name}{rest}");
            let host = host_undecorate(&input);
            assert!(
                host.as_deref().is_none_or(|h| h == input),
                "`{input}`: dbghelp rendered it as `{host:?}`; it refused such inputs when task R28 measured it"
            );
            let answer = rdex::demangle::msvc_structured(&input)
                .unwrap_or_else(|e| panic!("`{input}`: {e}"));
            assert_eq!(answer.name, ours, "`{input}`");
            assert_eq!(answer.unconsumed, rest, "`{input}`");
        }
    }

    /// Task R28 (VectRE): the misreading behind the request. dbghelp prints
    /// `* const` for `?m_pLastAttrName@FL2XMLNode@@0PB_WB`, which cl.exe
    /// (x86) gives `static const wchar_t* m_pLastAttrName` (a pointer that is
    /// not const), and the same for `…@@0QB_WB`, which it gives
    /// `static const wchar_t* const`: the two declarations get one text.
    /// rdex follows the compiler (`vendor/undname/tests/witness`, rows
    /// `m30` and `c30` for x64). Red if dbghelp stops misreading it.
    #[test]
    fn dbghelp_reads_a_pointer_variables_trailing_cv_as_the_pointers() {
        if !host_can_run_the_oracle() {
            return;
        }
        let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
        let both = "private: static wchar_t const * const FL2XMLNode::m_pLastAttrName";
        for (name, ours) in [
            (
                "?m_pLastAttrName@FL2XMLNode@@0PB_WB",
                "private: static wchar_t const * FL2XMLNode::m_pLastAttrName",
            ),
            ("?m_pLastAttrName@FL2XMLNode@@0QB_WB", both),
        ] {
            assert_eq!(host_undecorate(name).as_deref(), Some(both), "`{name}`");
            assert_eq!(rdex::demangle::msvc(name).as_deref(), Ok(ours), "`{name}`");
        }
    }

    /// Wave 6 task 6: every RTTI symbol shape — `??_7…6B<path>@`,
    /// `??_R0…@8`, `??_R1<numbers>…8`, `??_R2`, `??_R3`, `??_R4…6B<path>@` —
    /// that the blind fixtures state (both widths, the diamond, the
    /// repeated base, the private base, `mdisp`/`pdisp`/`vdisp` encodings)
    /// and that the reader computes on `hierarchy.dll` (x64 and x86, with
    /// the linker's back-references), through `rdex::demangle::msvc` against
    /// `UnDecorateSymbolName`, exactly, like the exports leg.
    /// The reader's computed names are the ones a consumer sees where no
    /// PDB exists, so they are held to the host's undecorator here and to
    /// the PDB's spelling in `rtti_host_oracle.rs`.
    #[test]
    fn rtti_symbol_shapes_agree_with_undecoratesymbolname() {
        if !host_can_run_the_oracle() {
            return;
        }
        let mut population: BTreeSet<String> = BTreeSet::new();
        for image in rtti_fixture::all_images() {
            if image.abi != rtti_fixture::ExpectedAbi::Msvc {
                continue;
            }
            for class in &image.classes {
                for object in &class.rtti_objects {
                    population.insert(object.symbol.clone());
                }
            }
            for vtable in &image.vtables {
                population.insert(vtable.symbol.clone());
                population.insert(vtable.locator_symbol.clone());
            }
        }
        for target in [cxx_fixture::Target::MSVC_X64, cxx_fixture::Target::MSVC_X86] {
            match cxx_fixture::build("hierarchy.cpp", target) {
                Ok(built) => {
                    let image = rdex::pe_image::PeImage::load(&built.bytes()).expect("loads");
                    let info = rdex::rtti::recover_types(&image, None).expect("recovers");
                    for vtable in &info.vtables {
                        population.extend(vtable.symbol.clone());
                    }
                    for class in &info.classes {
                        for object in &class.rtti_objects {
                            population.insert(object.symbol.clone());
                        }
                    }
                }
                Err(skip) => skip.require(REQUIRE_DEMANGLE_ORACLE),
            }
        }
        let mut compared = 0;
        let mut seen = Vec::new();
        let mut refused = Vec::new();
        let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
        for symbol in &population {
            let Some(host) = host_undecorate(symbol) else {
                refused.push(symbol.clone());
                continue;
            };
            let ours = match rdex::demangle::msvc(symbol) {
                Ok(ours) => ours,
                Err(error) => {
                    seen.push(Disagreement {
                        input: symbol.clone(),
                        crate_says: format!("(rejected: {error})"),
                        host_says: host,
                    });
                    continue;
                }
            };
            compared += 1;
            if !same_text(&host, &ours) {
                seen.push(Disagreement {
                    input: symbol.clone(),
                    crate_says: ours,
                    host_says: host,
                });
            }
        }
        eprintln!(
            "RTTI symbol shapes: population {}, compared {compared}, host refused {}; {}",
            population.len(),
            refused.len(),
            reference_line()
        );
        for symbol in refused.iter().take(10) {
            eprintln!("  host refused: {symbol}");
        }
        judge(
            "RTTI symbol shapes",
            seen,
            &population,
            compared,
            MSVC_RTTI_SHAPE_FLOOR,
        );
    }

    // -----------------------------------------------------------------
    // MSVC: the eval sample (task DEMANGLE-UNDNAME, phases B and C)
    // -----------------------------------------------------------------

    /// `demangle_oracle/sample.names`: 49,992 names drawn from DEMANGLE-EVAL's
    /// 1,221,711-name corpus by `examples/demangle_eval.rs --write-sample`,
    /// stratified: every row of the full run that differs from dbghelp's text
    /// or that rdex refuses, up to 300 of each other kind (dbghelp refuses,
    /// both refuse) per label, and the exact rows spread over the constructs
    /// they carry.
    const EVAL_SAMPLE: &str = include_str!("demangle_oracle/sample.names");
    /// The named entry for every sample name that is not dbghelp's text
    /// exactly: `kind \t label \t digest \t name`.
    const EVAL_KNOWN: &str = include_str!("demangle_oracle/known.tsv");
    /// FNV-1a 64 of `sample.names`, so a changed sample is a reviewed change.
    const EVAL_SAMPLE_FNV1A: u64 = 0xdafe_53c3_c1fa_8ae5;
    const EVAL_SAMPLE_FLOOR: usize = 49_000;

    /// `UNDNAME_COMPLETE` the way DEMANGLE-EVAL measured it: a buffer large
    /// enough for the longest rendering, and an input handed back unchanged
    /// read as a refusal (dbghelp's "not decorated").
    fn host_undecorate_eval(name: &str) -> Option<String> {
        let input = wide(name);
        let mut out = vec![0u16; 1 << 17];
        let lib = dbghelp::get().unwrap_or_else(|why| panic!("{why}"));
        // SAFETY: both buffers are valid for the lengths given; the function
        // writes at most `out_len` UTF-16 units into `out`.
        let written = unsafe {
            (lib.UnDecorateSymbolNameW)(
                input.as_ptr(),
                out.as_mut_ptr(),
                out.len() as u32,
                dbghelp::UNDNAME_COMPLETE,
            )
        };
        if written == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&out[..written as usize]);
        (s != name).then_some(s)
    }

    /// The host's answer in the shape `rdex::demangle::msvc` answers: a
    /// `.?A…` descriptor through its `??_R0…@8` symbol, the suffix dropped.
    fn host_eval_answer(name: &str) -> Option<String> {
        if let Some(descriptor) = name.strip_prefix(".?A") {
            let full = host_undecorate_eval(&format!("??_R0?A{descriptor}@8"))?;
            return Some(
                full.strip_suffix(" `RTTI Type Descriptor'")
                    .map(str::to_string)
                    .unwrap_or(full),
            );
        }
        host_undecorate_eval(name)
    }

    fn fnv1a(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    }

    /// One line of `known.tsv`: a sample name that is not dbghelp's text
    /// exactly, what kind of row it is, who is right, and the digest of what
    /// rdex answers.
    #[derive(Debug, PartialEq, Eq)]
    struct KnownEntry<'a> {
        kind: &'a str,
        label: &'a str,
        digest: &'a str,
    }

    /// `known.tsv` read strictly (review M2): four tab-separated fields, a
    /// label that says who is right (review M3), no name twice, no name the
    /// sample does not hold. Every problem is returned by line.
    fn parse_known<'a>(
        text: &'a str,
        sample: &BTreeSet<&str>,
    ) -> (BTreeMap<&'a str, KnownEntry<'a>>, Vec<String>) {
        let mut known = BTreeMap::new();
        let mut problems = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.splitn(4, '\t').collect();
            let [kind, label, digest, name] = fields[..] else {
                problems.push(format!(
                    "known.tsv:{}: not `kind \\t label \\t digest \\t name`",
                    i + 1
                ));
                continue;
            };
            if !spelling::LABEL_VERDICTS
                .iter()
                .any(|v| label.starts_with(v))
            {
                problems.push(format!(
                    "known.tsv:{}: the label of `{name}` does not say who is right ({:?}): `{label}`",
                    i + 1,
                    spelling::LABEL_VERDICTS
                ));
            }
            if !sample.contains(name) {
                problems.push(format!(
                    "known.tsv:{}: `{name}` is not in sample.names, so nothing checks it",
                    i + 1
                ));
            }
            let entry = KnownEntry {
                kind,
                label,
                digest,
            };
            if known.insert(name, entry).is_some() {
                problems.push(format!("known.tsv:{}: `{name}` is named twice", i + 1));
            }
        }
        (known, problems)
    }

    /// The gate's MSVC oracle (task DEMANGLE-UNDNAME, phase C): every name of
    /// the sample through `rdex::demangle::msvc` and through dbghelp, compared
    /// **exactly**: rdex's default style writes dbghelp's text, so the only
    /// thing taken out of the host's answer is its ` __ptr64` tokens, which
    /// rdex does not write. A name that is not exact must be in `known.tsv`
    /// with its kind, a label saying who is right, and the FNV-1a digest of
    /// what rdex answers, so a changed rendering of a known name is red too
    /// (review M1); an entry whose name is now exact is stale; an entry
    /// twice, or for a name the sample does not hold, is red (review M2).
    /// The full corpus is `cargo xtask demangle-eval` (off-line).
    #[test]
    fn msvc_eval_sample_agrees_with_undecoratesymbolname() {
        if !host_can_run_the_oracle() {
            return;
        }
        assert_eq!(
            fnv1a(EVAL_SAMPLE.as_bytes()),
            EVAL_SAMPLE_FNV1A,
            "demangle_oracle/sample.names is not the pinned sample: regenerate it with `cargo xtask demangle-eval --write-sample` and update EVAL_SAMPLE_FNV1A in the same reviewed commit"
        );
        let sample: BTreeSet<&str> = EVAL_SAMPLE.lines().filter(|l| !l.is_empty()).collect();
        let (known, mut problems) = parse_known(EVAL_KNOWN, &sample);
        let start = std::time::Instant::now();
        let mut compared = 0usize;
        let mut exact = 0usize;
        let mut matched = 0usize;
        let mut stale = Vec::new();
        {
            let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
            for &name in &sample {
                compared += 1;
                let host = host_eval_answer(name);
                let ours = rdex::demangle::msvc(name).map_err(|e| match e {
                    rdex::demangle::DemangleError::Rejected { reason, .. } => reason,
                    other => other.to_string(),
                });
                if spelling::is_exact(host.as_deref(), &ours) {
                    exact += 1;
                    if known.contains_key(name) {
                        stale.push(name.to_string());
                    }
                    continue;
                }
                let kind = spelling::residual_kind(host.as_deref(), &ours);
                let digest = spelling::rendering_digest(&ours);
                // Review round 2, minor 4: the label is the one the
                // recognisers give now, not only one with a verdict prefix.
                let label = spelling::residual_label(name, host.as_deref(), &ours);
                match known.get(name) {
                    Some(entry)
                        if entry.kind == kind && entry.digest == digest && entry.label == label =>
                    {
                        matched += 1
                    }
                    entry => problems.push(format!(
                        "  `{name}`: {kind}, digest {digest} (known.tsv: {entry:?})\n    rdex:  {ours:?}\n    host:  {:?}\n    label: {label}",
                        host.as_deref().map(spelling::exact_reference),
                    )),
                }
            }
        }
        let took = start.elapsed();
        eprintln!(
            "MSVC eval sample: {compared} names in {:.1} s, {exact} exact ({:.3}%), {matched} named, {} problems, {} stale; {}",
            took.as_secs_f64(),
            100.0 * exact as f64 / compared.max(1) as f64,
            problems.len(),
            stale.len(),
            reference_line()
        );
        assert!(
            compared >= EVAL_SAMPLE_FLOOR,
            "only {compared} sample names, below the floor of {EVAL_SAMPLE_FLOOR}"
        );
        assert!(
            stale.is_empty(),
            "{} known.tsv entries are now dbghelp's text exactly; remove them (and their row in docs/VECTRE-REQUESTS-STATUS.md):\n{}",
            stale.len(),
            stale.join("\n")
        );
        assert!(
            problems.is_empty(),
            "{} problems: a sample name that is not dbghelp's text without a matching known.tsv entry (kind, label and rendering digest), or a malformed, duplicate or orphan entry. Each is a finding: fix it, or name it in demangle_oracle/known.tsv with who is right, in a reviewed diff.\n{}",
            problems.len(),
            problems.join("\n")
        );
    }

    /// Reviews M1, M2 and M3 as unit tests of `known.tsv`'s reader and the
    /// digest, so a lax reader is red without a host.
    #[test]
    fn a_known_entry_is_read_strictly() {
        let sample: BTreeSet<&str> = ["?a@@3HA", "?b@@3HA"].into_iter().collect();
        let good = "# header\ndiffers\trdex right: x\t0123456789abcdef\t?a@@3HA\n";
        let (known, problems) = parse_known(good, &sample);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(known.len(), 1);
        let twice = format!("{good}differs\trdex right: x\t0123456789abcdef\t?a@@3HA\n");
        assert!(
            parse_known(&twice, &sample)
                .1
                .iter()
                .any(|p| p.contains("named twice"))
        );
        let orphan = "differs\trdex right: x\t0123456789abcdef\t?c@@3HA\n";
        assert!(
            parse_known(orphan, &sample)
                .1
                .iter()
                .any(|p| p.contains("not in sample.names"))
        );
        let unlabelled = "differs\tcv on a pointer\t0123456789abcdef\t?b@@3HA\n";
        assert!(
            parse_known(unlabelled, &sample)
                .1
                .iter()
                .any(|p| p.contains("who is right"))
        );
        assert_ne!(
            spelling::rendering_digest(&Ok("int * x".into())),
            spelling::rendering_digest(&Ok("int *x".into())),
            "a one-blank change of a rendering changes its digest"
        );
    }

    // -----------------------------------------------------------------
    // Rust
    // -----------------------------------------------------------------

    /// What dbghelp did with a Rust name, measured rather than assumed.
    #[derive(Debug, Default)]
    struct HostRustRecord {
        /// `SYMOPT_UNDNAME` handed the name back minus its leading `_` (the C
        /// `__cdecl` rule applied to a name that is not C), and
        /// `UnDecorateSymbolName` handed it back unchanged: no Rust support.
        unsupported: usize,
        /// The host printed something else, and it was compared.
        compared: usize,
    }

    /// Every `_R…` / legacy `_ZN…E` public symbol of `module`'s PDB through
    /// dbghelp, recording what the host did with each and comparing where it
    /// did anything at all.
    ///
    /// **Measured 2026-09-19 on both dbghelps this host has** (inbox
    /// 10.0.26100.5074 and the SDK Debuggers' 10.0.28000.2526): neither
    /// demangles a v0 name — `SYMOPT_UNDNAME` strips the `_` and stops,
    /// `UnDecorateSymbolName` returns the input. So on this host the record
    /// says `unsupported == total`, the comparison count is zero, and the
    /// leg's reference is the **source** (`rust_v0_names_mean_what_the_source_says`
    /// below). The day a dbghelp starts answering, `compared` goes non-zero
    /// here and every disagreement is a finding, with nothing to rewrite.
    /// A *mixed* answer — some names demangled, some not — is red, because
    /// it is a host behaviour nobody has measured.
    fn rust_pdb_leg(leg: &str, module: &Path, floor: usize) -> HostRustRecord {
        let symbols = host_symbols(module).unwrap_or_else(|error| {
            panic!("dbghelp could not enumerate {}: {error}", module.display())
        });
        let mut record = HostRustRecord::default();
        let mut seen = Vec::new();
        let mut looked = BTreeSet::new();
        let mut rust_names = 0;
        let mut samples = 0;
        let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
        for (mangled, host) in symbols.values() {
            if !looks_rust(mangled) {
                continue;
            }
            looked.insert(mangled.clone());
            rust_names += 1;
            let ours = match rdex::demangle::rust(mangled) {
                Ok(ours) => ours,
                Err(error) => {
                    seen.push(Disagreement {
                        input: mangled.clone(),
                        crate_says: format!("(rejected: {error})"),
                        host_says: host.clone(),
                    });
                    continue;
                }
            };
            let direct = host_undecorate(mangled);
            let stripped_underscore = mangled.strip_prefix('_') == Some(host.as_str());
            let unchanged = direct.as_deref() == Some(mangled.as_str());
            if samples < 3 {
                eprintln!(
                    "  `{mangled}`\n    crate `{ours}`\n    host  `{host}` (UnDecorateSymbolName: {direct:?})"
                );
                samples += 1;
            }
            if (stripped_underscore || host == mangled) && unchanged {
                record.unsupported += 1;
                continue;
            }
            record.compared += 1;
            if strip_legacy_hash(host) != ours {
                seen.push(Disagreement {
                    input: mangled.clone(),
                    crate_says: ours,
                    host_says: host.clone(),
                });
            }
        }
        eprintln!(
            "{leg}: {} public symbols, {rust_names} Rust; dbghelp answered {} and had no Rust demangler for {}; {}",
            symbols.len(),
            record.compared,
            record.unsupported,
            reference_line()
        );
        assert!(
            rust_names >= floor,
            "{leg}: only {rust_names} Rust public symbols, below the floor of {floor}; the PDB did not load or the binary stopped being Rust"
        );
        assert!(
            record.compared == 0 || record.unsupported == 0,
            "{leg}: dbghelp demangled {} Rust name(s) and left {} alone — a host behaviour nobody has measured; look at which names and say what it is",
            record.compared,
            record.unsupported
        );
        judge(leg, seen, &looked, rust_names, floor);
        record
    }

    /// A Rust symbol by its prefix: v0 is `_R` followed by a path start —
    /// `C` (crate root), `M`/`X`/`Y` (impls and traits), `N` (nested), `I`
    /// (generic args), `B` (back-reference) or a decimal disambiguator —
    /// which is what tells `_RNvC…` from the CRT's `_RTC_Initialize`
    /// (measured: two of those sit in this test binary's publics); legacy is
    /// `_ZN…E` with a hash, which only `rustc-demangle` can vouch for.
    fn looks_rust(mangled: &str) -> bool {
        if let Some(rest) = mangled.strip_prefix("_R") {
            return rest
                .bytes()
                .next()
                .is_some_and(|b| b"CMXYNIB".contains(&b) || b.is_ascii_digit());
        }
        mangled.starts_with("_ZN") && rustc_demangle::try_demangle(mangled).is_ok()
    }

    /// `foo::bar::h0123456789abcdef` → `foo::bar`.
    fn strip_legacy_hash(name: &str) -> String {
        if let Some(at) = name.rfind("::h")
            && name.len() == at + 3 + 16
            && name[at + 3..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return name[..at].to_string();
        }
        name.to_string()
    }

    #[test]
    fn rust_names_in_this_binary_through_dbghelp() {
        if !host_can_run_the_oracle() {
            return;
        }
        let exe = std::env::current_exe().expect("this test binary has a path");
        rust_pdb_leg("Rust (this binary's PDB)", &exe, RUST_SELF_FLOOR);
    }

    static V0_OBJECT: OnceLock<Result<PathBuf, String>> = OnceLock::new();

    /// `demangle_fixture/v0_names.rs` as one COFF object file with every
    /// function in its symbol table, generic instantiations and closures
    /// included — which a PDB's publics leave out (measured: a `bin` build
    /// exposed 33 `_R` publics, none of them the fixture's own).
    fn v0_object() -> Result<PathBuf, String> {
        V0_OBJECT
            .get_or_init(|| {
                let source = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests")
                    .join("demangle_fixture")
                    .join("v0_names.rs");
                let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("demangle-oracle");
                std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
                let object = dir.join("v0_names.o");
                let output = Command::new("rustc")
                    .args(["--edition", "2024"])
                    .args(["--crate-type", "lib"])
                    .args(["--crate-name", "v0_names"])
                    .args(["--emit", "obj"])
                    .args(["-C", "symbol-mangling-version=v0"])
                    .args(["-C", "opt-level=0"])
                    .args(["-C", "codegen-units=1"])
                    .arg(&source)
                    .arg("-o")
                    .arg(&object)
                    .output()
                    .map_err(|error| format!("rustc could not be run: {error}"))?;
                if !output.status.success() {
                    return Err(format!(
                        "rustc could not build v0_names.rs: {}\n{}",
                        output.status,
                        String::from_utf8_lossy(&output.stderr)
                    ));
                }
                Ok(object)
            })
            .clone()
    }

    /// Every symbol name in a COFF object, through `object`.
    fn coff_symbol_names(path: &Path) -> Vec<String> {
        use object::read::{Object, ObjectSymbol};
        let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let file =
            object::read::coff::CoffFile::<&[u8], object::pe::ImageFileHeader>::parse(&*bytes)
                .unwrap_or_else(|e| panic!("{} is not a COFF object: {e}", path.display()));
        file.symbols()
            .filter_map(|symbol| symbol.name().ok().map(str::to_string))
            .collect()
    }

    /// Items `v0_names.rs` defines, as `rustc-demangle` spells them: the
    /// ground truth for the v0 leg, because we wrote the source. The
    /// spelling of generics (`::<u16>`), closures (`{closure#0}`) and impls
    /// (`<T as Trait>::f`) is rustc-demangle's — it *is* rustc's — and what
    /// is asserted is that each item is there under its name.
    const EXPECTED_V0_NAMES: &[&str] = &[
        "v0_names::entry",
        "v0_names::show_all::<u16>",
        "v0_names::show_all::<&str>",
        "v0_names::apply_twice::<v0_names::entry::{closure#0}>",
        "<v0_names::outer::inner::Deep<u8>>::duplicate",
        "<u32 as v0_names::outer::inner::Describe>::describe",
        "<v0_names::outer::inner::Deep<&str> as v0_names::outer::inner::Describe>::describe",
        "<v0_names::Matrix<3>>::trace",
        "<v0_names::Shape>::area",
        "v0_names::boxed_describer",
    ];

    #[test]
    fn rust_v0_names_mean_what_the_source_says() {
        if !host_can_run_the_oracle() {
            return;
        }
        let object = match v0_object() {
            Ok(object) => object,
            Err(reason) => {
                if strict() {
                    panic!(
                        "{REQUIRE_DEMANGLE_ORACLE}=1 but the v0 fixture did not build: {reason}"
                    );
                }
                eprintln!("skipping the v0 leg: {reason}");
                return;
            }
        };
        let names = coff_symbol_names(&object);
        let mut demangled = BTreeSet::new();
        let mut seen = Vec::new();
        let mut looked = BTreeSet::new();
        let mut v0 = 0;
        for name in &names {
            if !looks_rust(name) {
                continue;
            }
            looked.insert(name.clone());
            v0 += 1;
            match rdex::demangle::rust(name) {
                Ok(ours) => {
                    let any = rdex::demangle::any(name).expect("routes to Rust");
                    assert_eq!(any.flavor, rdex::demangle::Flavor::Rust, "`{name}`");
                    assert_eq!(any.name, ours, "`{name}`");
                    demangled.insert(ours);
                }
                Err(error) => seen.push(Disagreement {
                    input: name.clone(),
                    crate_says: format!("(rejected: {error})"),
                    host_says: "(the source: this is a Rust symbol rustc emitted)".into(),
                }),
            }
        }
        eprintln!(
            "Rust (v0 object): {} symbols, {v0} v0 names, {} distinct demangled",
            names.len(),
            demangled.len()
        );
        for expected in EXPECTED_V0_NAMES {
            assert!(
                demangled.contains(*expected),
                "the v0 object has no symbol demangling to `{expected}`; the source defines it. Names seen:\n{}",
                demangled
                    .iter()
                    .filter(|n| n.contains("v0_names"))
                    .map(|n| format!("  {n}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
        }
        // Every v0 name in the object is a path: `::` somewhere, or a bare
        // crate-root item, never the mangled input handed back.
        for name in &demangled {
            assert!(
                !name.starts_with("_R") && !name.starts_with("RN"),
                "`{name}` came back mangled"
            );
        }
        judge("Rust (v0 object)", seen, &looked, v0, RUST_V0_FLOOR);
    }

    // -----------------------------------------------------------------
    // llvm-cxxfilt: the host reference for the Rust and Itanium legs
    // -----------------------------------------------------------------

    /// `llvm-cxxfilt`, found the way the fixture builder finds clang, or a
    /// named skip (loud under the strict variable).
    fn cxxfilt() -> Option<(PathBuf, String)> {
        match cxx_fixture::find_llvm_tool("llvm-cxxfilt.exe") {
            Ok(found) => Some(found),
            Err(skip) => {
                skip.require(REQUIRE_DEMANGLE_ORACLE);
                None
            }
        }
    }

    /// `names` through one `llvm-cxxfilt` process, one per line; the
    /// tool echoes a name it cannot demangle, so the answer is one line per
    /// input and the count is asserted.
    fn cxxfilt_all(tool: &Path, names: &[String]) -> Vec<String> {
        use std::io::Write as _;
        use std::process::Stdio;
        let mut child = Command::new(tool)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{}: {e}", tool.display()));
        let mut stdin = child.stdin.take().expect("piped stdin");
        // Both pipes can exceed the Windows pipe buffer. Drain stdout and
        // stderr while a writer feeds stdin; closing it also delivers EOF.
        let output = std::thread::scope(|scope| {
            let writer = scope.spawn(move || {
                for name in names {
                    writeln!(stdin, "{name}").expect("write to llvm-cxxfilt");
                }
            });
            let output = child.wait_with_output().expect("llvm-cxxfilt exits");
            writer.join().expect("llvm-cxxfilt writer exits");
            output
        });
        assert!(
            output.status.success(),
            "llvm-cxxfilt exited {}",
            output.status
        );
        let lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|l| l.trim_end().to_string())
            .collect();
        assert_eq!(
            lines.len(),
            names.len(),
            "llvm-cxxfilt answered {} lines for {} names",
            lines.len(),
            names.len()
        );
        lines
    }

    #[test]
    fn cxxfilt_drains_output_while_sending_more_than_a_pipe_buffer() {
        let Some(tool) = cxxfilt() else { return };
        let names: Vec<_> = (0..16_384)
            .map(|i| format!("invented_symbol_{i:08}_{}", "x".repeat(64)))
            .collect();
        assert_eq!(cxxfilt_all(&tool.0, &names), names);
    }

    /// One `llvm-cxxfilt` leg: every name through `ours`, compared exactly
    /// with the tool's line; disagreements through [`judge`].
    fn cxxfilt_leg(
        leg: &str,
        tool: &(PathBuf, String),
        names: &[String],
        ours: fn(&str) -> Result<String, rdex::demangle::DemangleError>,
        floor: usize,
    ) {
        let host = cxxfilt_all(&tool.0, names);
        let mut seen = Vec::new();
        let mut compared = 0;
        let mut echoed = 0;
        for (name, host) in names.iter().zip(&host) {
            if host == name {
                // The tool handed the name back: it has no demangler for it
                // either, which is a fact about the tool and not a
                // comparison. Counted and printed, never silently dropped.
                echoed += 1;
                continue;
            }
            compared += 1;
            match ours(name) {
                Ok(ours) if &ours == host => {}
                Ok(ours) => seen.push(Disagreement {
                    input: name.clone(),
                    crate_says: ours,
                    host_says: host.clone(),
                }),
                Err(error) => seen.push(Disagreement {
                    input: name.clone(),
                    crate_says: format!("(rejected: {error})"),
                    host_says: host.clone(),
                }),
            }
        }
        eprintln!(
            "{leg}: {} names, {echoed} echoed back by the tool; llvm-cxxfilt: {} ({})",
            names.len(),
            tool.0.display(),
            tool.1
        );
        judge(leg, seen, &names.iter().cloned().collect(), compared, floor);
    }

    #[test]
    fn rust_v0_names_agree_with_llvm_cxxfilt() {
        if !host_can_run_the_oracle() {
            return;
        }
        let Some(tool) = cxxfilt() else { return };
        let object = match v0_object() {
            Ok(object) => object,
            Err(reason) => {
                if strict() {
                    panic!(
                        "{REQUIRE_DEMANGLE_ORACLE}=1 but the v0 fixture did not build: {reason}"
                    );
                }
                eprintln!("skipping: {reason}");
                return;
            }
        };
        let names: Vec<String> = coff_symbol_names(&object)
            .into_iter()
            .filter(|n| looks_rust(n))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        cxxfilt_leg(
            "Rust v0 (fixture object) vs llvm-cxxfilt",
            &tool,
            &names,
            rdex::demangle::rust,
            CXXFILT_V0_FLOOR,
        );
    }

    #[test]
    fn rust_names_in_this_binary_agree_with_llvm_cxxfilt() {
        if !host_can_run_the_oracle() {
            return;
        }
        let Some(tool) = cxxfilt() else { return };
        let exe = std::env::current_exe().expect("this test binary has a path");
        let symbols = host_symbols(&exe).unwrap_or_else(|error| {
            panic!("dbghelp could not enumerate {}: {error}", exe.display())
        });
        let names: Vec<String> = symbols
            .values()
            .map(|(mangled, _)| mangled.clone())
            .filter(|n| looks_rust(n))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        cxxfilt_leg(
            "Rust (this binary's PDB) vs llvm-cxxfilt",
            &tool,
            &names,
            rdex::demangle::rust,
            CXXFILT_SELF_FLOOR,
        );
    }

    #[test]
    fn itanium_exports_agree_with_llvm_cxxfilt() {
        if !host_can_run_the_oracle() {
            return;
        }
        let Some(tool) = cxxfilt() else { return };
        let built = match cxx_fixture::build("itanium_rtti.cpp", cxx_fixture::Target::CLANG_GNU_X64)
        {
            Ok(built) => built,
            Err(skip) => {
                skip.require(REQUIRE_DEMANGLE_ORACLE);
                return;
            }
        };
        let image = rdex::pe_image::PeImage::load(&built.bytes()).expect("loads");
        let exports = rdex::pe_exports::read_pe_exports(&image).expect("exports");
        let names: Vec<String> = exports
            .iter()
            .filter_map(|e| e.name.clone())
            .filter(|n| n.starts_with("_Z"))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        cxxfilt_leg(
            "Itanium (itanium_rtti.dll exports) vs llvm-cxxfilt",
            &tool,
            &names,
            rdex::demangle::itanium,
            CXXFILT_ITANIUM_FLOOR,
        );
    }

    // -----------------------------------------------------------------
    // Itanium
    // -----------------------------------------------------------------

    #[test]
    fn itanium_typeinfo_names_mean_what_the_source_says() {
        if !host_can_run_the_oracle() {
            return;
        }
        let built = match cxx_fixture::build("itanium_rtti.cpp", cxx_fixture::Target::CLANG_GNU_X64)
        {
            Ok(built) => built,
            Err(skip) => {
                skip.require(REQUIRE_DEMANGLE_ORACLE);
                return;
            }
        };
        let image = rdex::pe_image::PeImage::load(&built.bytes()).expect("loads");
        let exports = rdex::pe_exports::read_pe_exports(&image).expect("exports");
        let names: BTreeSet<String> = exports
            .iter()
            .filter_map(|e| e.name.clone())
            .filter(|n| n.starts_with("_Z"))
            .collect();

        // The listed classes, three symbols each, against the source.
        let mut compared = 0;
        for (typeinfo_name, class) in cxx_fixture::ITANIUM_TYPEINFO_NAMES {
            let stem = &typeinfo_name["_ZTS".len()..];
            for (prefix, meaning) in [
                ("_ZTS", "typeinfo name for"),
                ("_ZTI", "typeinfo for"),
                ("_ZTV", "vtable for"),
            ] {
                let symbol = format!("{prefix}{stem}");
                assert!(
                    names.contains(&symbol),
                    "itanium_rtti.dll does not export `{symbol}`"
                );
                let ours = rdex::demangle::itanium(&symbol)
                    .unwrap_or_else(|error| panic!("`{symbol}`: {error}"));
                let expected = format!("{meaning} {class}");
                assert_eq!(
                    ours, expected,
                    "`{symbol}`: cpp_demangle says `{ours}`, the source says `{expected}`"
                );
                let any = rdex::demangle::any(&symbol).expect("routes to Itanium");
                assert_eq!(any.flavor, rdex::demangle::Flavor::Itanium, "`{symbol}`");
                compared += 1;
            }
        }
        eprintln!("itanium_rtti.dll: {compared} typeinfo/vtable symbols match the source");
        assert_eq!(compared, 3 * cxx_fixture::ITANIUM_TYPEINFO_NAMES.len());

        // Everything else `_Z` must demangle, and there is a floor on it.
        let listed: BTreeSet<String> = cxx_fixture::ITANIUM_TYPEINFO_NAMES
            .iter()
            .flat_map(|(n, _)| {
                let stem = &n["_ZTS".len()..];
                ["_ZTS", "_ZTI", "_ZTV"].map(|p| format!("{p}{stem}"))
            })
            .collect();
        let mut others = 0;
        let mut rejected = Vec::new();
        for name in names.iter().filter(|n| !listed.contains(*n)) {
            match rdex::demangle::itanium(name) {
                Ok(_) => others += 1,
                Err(error) => rejected.push(error.to_string()),
            }
        }
        eprintln!(
            "itanium_rtti.dll: {others} other _Z exports demangle, {} rejected",
            rejected.len()
        );
        assert!(
            rejected.is_empty(),
            "cpp_demangle rejected {} export(s) of a clang-built DLL:\n{}",
            rejected.len(),
            rejected.join("\n")
        );
        assert!(
            others >= ITANIUM_OTHER_FLOOR,
            "only {others} other _Z exports, below the floor of {ITANIUM_OTHER_FLOOR}"
        );
    }

    // ── Task DEMANGLE-SIG: the structure against dbghelp ────────────────────

    /// `UNDNAME_NAME_ONLY`: the qualified name alone.
    const UNDNAME_NAME_ONLY: u32 = 0x1000;

    /// `UnDecorateSymbolNameW(name, flags)`, `None` when it refuses.
    fn host_undecorate_with(name: &str, flags: u32) -> Option<String> {
        let input = wide(name);
        let mut out = vec![0u16; 1 << 17];
        let lib = dbghelp::get().unwrap_or_else(|why| panic!("{why}"));
        // SAFETY: both buffers are valid for the lengths given; the function
        // writes at most `out_len` UTF-16 units into `out`.
        let written = unsafe {
            (lib.UnDecorateSymbolNameW)(input.as_ptr(), out.as_mut_ptr(), out.len() as u32, flags)
        };
        if written == 0 {
            return None;
        }
        let s = String::from_utf16_lossy(&out[..written as usize]);
        (s != name).then_some(s)
    }

    /// What dbghelp's text says of a function, read without rdex: the
    /// calling convention before the name, the parameter count of the list
    /// after it, and the scope of the name (`UNDNAME_NAME_ONLY`'s answer
    /// without its last `::` component) when the text says it is a member.
    #[derive(Debug, PartialEq, Eq)]
    struct HostSignature {
        convention: String,
        parameters: usize,
        class: Option<String>,
    }

    const CONVENTIONS: &[&str] = &[
        "__cdecl",
        "__stdcall",
        "__thiscall",
        "__fastcall",
        "__vectorcall",
        "__clrcall",
        "__pascal",
        "__eabi",
        "__swift_1",
        "__swift_3",
        // dbghelp's reading of convention `C` (rdex: `__pascal`; known.tsv).
        "__preserve_none",
    ];

    /// Whether the end of `prefix` is outside every `<>` and every
    /// `` ` `` … `'` quote: a calling convention there is a symbol's or a
    /// function pointer's, not one inside a template argument or a local
    /// scope's name.
    fn top_level(prefix: &str) -> bool {
        let (mut angle, mut quote) = (0i32, 0i32);
        for b in prefix.bytes() {
            match b {
                b'<' => angle += 1,
                b'>' => angle -= 1,
                b'`' => quote += 1,
                b'\'' if quote > 0 => quote -= 1,
                _ => {}
            }
        }
        angle == 0 && quote == 0
    }

    /// The top-level `::` pieces of a name (outside `<>`, `()` and the
    /// `` ` `` … `'` quotes dbghelp writes).
    fn split_scope(name: &str) -> Vec<&str> {
        let (mut angle, mut paren, mut quote) = (0i32, 0i32, 0i32);
        let (mut pieces, mut start) = (Vec::new(), 0);
        let bytes = name.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            // An operator's symbols and a conversion's type are the rest
            // of the last piece (`operator-><T>`, `operator struct A::B`).
            if i == start && name[i..].starts_with("operator") {
                break;
            }
            match bytes[i] {
                b'<' => angle += 1,
                b'>' => angle -= 1,
                b'(' => paren += 1,
                b')' => paren -= 1,
                b'`' => quote += 1,
                b'\'' if quote > 0 => quote -= 1,
                b':' if angle == 0
                    && paren == 0
                    && quote == 0
                    && bytes.get(i + 1) == Some(&b':') =>
                {
                    pieces.push(&name[start..i]);
                    start = i + 2;
                    i += 1;
                }
                _ => {}
            }
            i += 1;
        }
        pieces.push(&name[start..]);
        pieces
    }

    /// The parameter count of the list that opens at `text[at]` (`(`):
    /// top-level commas plus one, `(void)` none, `...` one.
    fn count_parameters(text: &str, at: usize) -> Option<usize> {
        let bytes = text.as_bytes();
        if bytes.get(at) != Some(&b'(') {
            return None;
        }
        let (mut angle, mut paren, mut quote, mut commas) = (0i32, 0i32, 0i32, 0usize);
        for (i, &b) in bytes.iter().enumerate().skip(at) {
            match b {
                b'<' => angle += 1,
                b'>' => angle -= 1,
                b'(' => paren += 1,
                b')' => {
                    paren -= 1;
                    if paren == 0 {
                        let inside = &text[at + 1..i];
                        return Some(if inside == "void" || inside.is_empty() {
                            0
                        } else {
                            commas + 1
                        });
                    }
                }
                b'`' => quote += 1,
                b'\'' if quote > 0 => quote -= 1,
                b',' if paren == 1 && angle == 0 && quote == 0 => commas += 1,
                _ => {}
            }
        }
        None
    }

    /// The name that follows a calling convention at `text[at..]`, up to
    /// its parameter list's `(` (or a thunk's adjustment): the byte where it
    /// ends. An operator's own symbols (`operator()`, `operator<<`) are part
    /// of the name, not brackets.
    fn name_end(text: &str, at: usize) -> Option<usize> {
        const OPERATORS: &[&str] = &[
            "->*", "<=>", "<<=", ">>=", "()", "[]", "->", "++", "--", "<<", ">>", "<=", ">=", "==",
            "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "+", "-", "*", "/",
            "%", "^", "&", "|", "~", "!", "=", "<", ">", ",",
        ];
        let bytes = text.as_bytes();
        let (mut angle, mut paren, mut quote) = (0i32, 0i32, 0i32);
        let mut i = at;
        while i < bytes.len() {
            if text[at..i].ends_with("operator")
                && let Some(op) = OPERATORS.iter().find(|op| text[i..].starts_with(**op))
            {
                i += op.len();
                continue;
            }
            match bytes[i] {
                b'<' => angle += 1,
                b'>' => angle -= 1,
                b'`' if angle == 0
                    && paren == 0
                    && quote == 0
                    && i > at
                    && (text[i..].starts_with("`adjustor{")
                        || text[i..].starts_with("`vtordisp")) =>
                {
                    return Some(i);
                }
                b'`' => quote += 1,
                b'\'' if quote > 0 => quote -= 1,
                // A name has no blank outside its brackets, but for a
                // conversion operator's `operator <type>`, `operator new`
                // and `operator delete`.
                b' ' if angle == 0
                    && paren == 0
                    && quote == 0
                    && !split_scope(&text[at..i])
                        .last()
                        .is_some_and(|p| p.starts_with("operator")) =>
                {
                    return None;
                }
                b'(' if angle == 0 && quote == 0 && paren == 0 => return (i > at).then_some(i),
                b'(' => paren += 1,
                b')' if paren == 0 && quote == 0 => return None,
                b')' => paren -= 1,
                _ => {}
            }
            i += 1;
        }
        None
    }

    fn host_signature(name: &str) -> Option<HostSignature> {
        let full = spelling::exact_reference(&host_undecorate_eval(name)?);
        // The symbol's own convention: the first, in the text's order, that
        // is outside every template argument and quote and is followed by a
        // blank and a name (a function pointer's is followed by `*` or by a
        // class and `::*`).
        let mut conventions: Vec<(usize, &str)> = CONVENTIONS
            .iter()
            .flat_map(|cc| full.match_indices(cc))
            .collect();
        conventions.sort_unstable();
        let (convention, name_at, end) = conventions.into_iter().find_map(|(at, cc)| {
            let after = at + cc.len();
            if full.as_bytes().get(after) != Some(&b' ') || !top_level(&full[..at]) {
                return None;
            }
            let end = name_end(&full, after + 1)?;
            Some((cc.to_string(), after + 1, end))
        })?;
        let qualified = &full[name_at..end];
        let rest = &full[end..];
        let list = if rest.starts_with('`') {
            end + rest.find("' (")? + 2
        } else {
            end
        };
        let parameters = count_parameters(&full, list)?;
        let member = full.starts_with("public: ")
            || full.starts_with("protected: ")
            || full.starts_with("private: ")
            || full.starts_with("[thunk]:public: ")
            || full.starts_with("[thunk]:protected: ")
            || full.starts_with("[thunk]:private: ");
        let pieces = split_scope(qualified);
        let class = (member && pieces.len() > 1).then(|| pieces[..pieces.len() - 1].join("::"));
        Some(HostSignature {
            convention,
            parameters,
            class,
        })
    }

    fn rdex_signature(name: &str) -> Result<HostSignature, String> {
        use rdex::demangle::msvc_signature::{CallingConvention as C, MsvcSymbol};
        let answer = rdex::demangle::msvc_structured(name).map_err(|e| e.to_string())?;
        let f = match answer.structure {
            Ok(MsvcSymbol::Function(f)) => f,
            Ok(_) => return Err("a variable".into()),
            Err(e) => return Err(e.to_string()),
        };
        let convention = match f.signature.calling_convention {
            C::Cdecl => "__cdecl",
            C::Stdcall => "__stdcall",
            C::Thiscall => "__thiscall",
            C::Fastcall => "__fastcall",
            C::Vectorcall => "__vectorcall",
            C::Clrcall => "__clrcall",
            C::Pascal => "__pascal",
            C::Eabi => "__eabi",
            C::Swift => "__swift_1",
            C::SwiftAsync => "__swift_3",
            _ => "?",
        };
        Ok(HostSignature {
            convention: convention.to_string(),
            parameters: f.signature.parameters.len() + usize::from(f.signature.variadic),
            class: f.this_class().map(|c| c.to_string()),
        })
    }

    /// `structure_known.tsv`: `kind \t label \t name` for every function of
    /// the sample where dbghelp's text, read as above, and rdex's structure
    /// disagree on the convention, the parameter count or the class, or
    /// where the text cannot be read; the label says who is right.
    const STRUCTURE_KNOWN: &str = include_str!("demangle_oracle/structure_known.tsv");
    /// The functions compared, so a leg that compared nothing is red.
    const STRUCTURE_FLOOR: usize = 20_000;

    /// Task DEMANGLE-SIG's host leg: the second-choice oracle for every
    /// function of the sample (the first choice, the PDB's type records, is
    /// `tests/demangle_structure.rs`'s recorded leg; the sample's names come
    /// mostly from PDBs that carry no types). dbghelp's own text, read with
    /// `UNDNAME_NAME_ONLY` for the name, gives the calling convention, the
    /// parameter count and the class; rdex's structure must agree, or the
    /// name is in `structure_known.tsv` with who is right.
    #[test]
    fn msvc_structure_agrees_with_undecoratesymbolname() {
        if !host_can_run_the_oracle() {
            return;
        }
        let sample: BTreeSet<&str> = EVAL_SAMPLE.lines().filter(|l| !l.is_empty()).collect();
        let mut known = BTreeMap::new();
        let mut problems = Vec::new();
        for (i, line) in STRUCTURE_KNOWN.lines().enumerate() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.splitn(3, '\t').collect();
            let [kind, label, name] = fields[..] else {
                problems.push(format!(
                    "structure_known.tsv:{}: not `kind \\t label \\t name`",
                    i + 1
                ));
                continue;
            };
            if !spelling::LABEL_VERDICTS
                .iter()
                .any(|v| label.starts_with(v))
            {
                problems.push(format!(
                    "structure_known.tsv:{}: the label does not say who is right: `{label}`",
                    i + 1
                ));
            }
            if !sample.contains(name) {
                problems.push(format!(
                    "structure_known.tsv:{}: `{name}` is not in sample.names",
                    i + 1
                ));
            }
            if known.insert(name, (kind, label)).is_some() {
                problems.push(format!(
                    "structure_known.tsv:{}: `{name}` is named twice",
                    i + 1
                ));
            }
        }
        let (mut compared, mut agree, mut matched) = (0usize, 0usize, 0usize);
        let mut stale = Vec::new();
        {
            let _guard = DBGHELP.lock().unwrap_or_else(|p| p.into_inner());
            for &name in &sample {
                if !name.starts_with('?') {
                    continue;
                }
                let Ok(ours) = rdex_signature(name) else {
                    continue;
                };
                compared += 1;
                let kind = match host_signature(name) {
                    None => "unread".to_string(),
                    Some(host) if host == ours => {
                        agree += 1;
                        if known.contains_key(name) {
                            stale.push(name.to_string());
                        }
                        continue;
                    }
                    Some(host) => {
                        let mut differ = Vec::new();
                        if host.convention != ours.convention {
                            differ.push("convention");
                        }
                        if host.parameters != ours.parameters {
                            differ.push("parameters");
                        }
                        if host.class != ours.class {
                            differ.push("class");
                        }
                        differ.join("+")
                    }
                };
                match known.get(name) {
                    Some((k, _)) if *k == kind => matched += 1,
                    entry => problems.push(format!(
                        "  `{name}`: {kind} (structure_known.tsv: {entry:?})\n    rdex: {ours:?}\n    host: {:?}\n    text: {:?}\n    name: {:?}",
                        host_signature(name),
                        host_eval_answer(name),
                        host_undecorate_with(name, UNDNAME_NAME_ONLY)
                    )),
                }
            }
        }
        eprintln!(
            "MSVC structure against dbghelp's text: {compared} functions, {agree} agree on convention, parameter count and class, {matched} named, {} problems, {} stale; {}",
            problems.len(),
            stale.len(),
            reference_line()
        );
        assert!(
            compared >= STRUCTURE_FLOOR,
            "only {compared} functions compared, below {STRUCTURE_FLOOR}"
        );
        assert!(
            stale.is_empty(),
            "structure_known.tsv entries that now agree:\n{}",
            stale.join("\n")
        );
        assert!(
            problems.is_empty(),
            "{} problems: a function whose structure disagrees with dbghelp's text without a matching structure_known.tsv entry, or a malformed entry. Each is a finding: fix it, or name it with who is right.\n{}",
            problems.len(),
            problems
                .iter()
                .take(60)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}
